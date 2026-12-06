"""Tests for live_rekor_ci.py, the live Rekor workflow's preflight.

No network: fetch() is replaced with canned responses. The positive cases use
the two shapes Rekor's API produces for /api/v1/log/publicKey (the PEM text,
or the PEM as a JSON string when the client asks for JSON). Run 47645054152
received the JSON shape and failed with InvalidByte(0, 92); that body is
reproduced here as a regression case.
"""
import base64, hashlib, importlib.util, json, os, shutil, tempfile, unittest
from pathlib import Path
from unittest import mock
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('live_rekor_ci', HERE / 'live_rekor_ci.py')
lr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lr)

# The real rekor.sigstore.dev key, as pinned in gie-live-rekor.yml.
REAL_B64 = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw=='
REAL_LOG_ID = 'c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d'
REAL_DER = base64.b64decode(REAL_B64)


def der(k):
    return k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pem(k):
    return k.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def go_json(text):
    """What go-openapi's JSONProducer writes for a string: JSON plus a newline."""
    return (json.dumps(text) + '\n').encode()


REAL_PEM = pem(serialization.load_der_public_key(REAL_DER))
OTHER_PEM = pem(ec.generate_private_key(ec.SECP256R1()).public_key())


class ServedKeyFormats(unittest.TestCase):
    def accept(self, body, shape):
        got_shape, got = lr.served_key_der(body)
        self.assertEqual(got_shape, shape)
        self.assertEqual(got, REAL_DER)

    def refuse(self, body):
        with self.assertRaises(lr.Refused):
            lr.served_key_der(body)

    def test_pinned_constants_agree(self):
        self.assertEqual(hashlib.sha256(REAL_DER).hexdigest(), REAL_LOG_ID)

    def test_pem_as_served_for_x_pem_file(self):
        self.accept(REAL_PEM, 'pem')

    def test_pem_without_trailing_newline(self):
        self.accept(REAL_PEM.rstrip(b'\n'), 'pem')

    def test_json_string_as_served_for_application_json(self):
        body = go_json(REAL_PEM.decode())
        self.assertTrue(body.startswith(b'"-----BEGIN PUBLIC KEY-----\\nMFkw'))
        self.accept(body, 'json-string')

    def test_json_string_without_trailing_newline(self):
        self.accept(json.dumps(REAL_PEM.decode()).encode(), 'json-string')

    def test_run_47645054152_body_fails_the_old_parser(self):
        # The old helper handed this body straight to load_pem_public_key.
        with self.assertRaises(ValueError):
            serialization.load_pem_public_key(go_json(REAL_PEM.decode()))

    def test_refuses_double_encoded_json(self):
        self.refuse(go_json(json.dumps(REAL_PEM.decode())))

    def test_refuses_json_object(self):
        self.refuse(go_json({'publicKey': REAL_PEM.decode()}))
        self.refuse(b'{"publicKey": ' + json.dumps(REAL_PEM.decode()).encode() + b'}')

    def test_refuses_json_with_trailing_data(self):
        self.refuse(json.dumps(REAL_PEM.decode()).encode() + b' x')
        self.refuse(go_json(REAL_PEM.decode()) + b'\n')

    def test_refuses_text_around_pem(self):
        self.refuse(b'key:\n' + REAL_PEM)
        self.refuse(REAL_PEM + b'trailing\n')
        self.refuse(REAL_PEM + b'\n')

    def test_refuses_two_blocks(self):
        self.refuse(REAL_PEM + OTHER_PEM)
        self.refuse(go_json((REAL_PEM + OTHER_PEM).decode()))

    def test_refuses_crlf(self):
        self.refuse(REAL_PEM.replace(b'\n', b'\r\n'))

    def test_refuses_other_pem_types(self):
        priv = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self.refuse(priv)
        self.refuse(REAL_PEM.replace(b'PUBLIC KEY', b'CERTIFICATE'))
        self.refuse(REAL_PEM.replace(b'PUBLIC KEY', b'EC PUBLIC KEY'))

    def test_refuses_bad_base64(self):
        self.refuse(REAL_PEM.replace(b'MFkw', b'MF!w'))
        self.refuse(REAL_PEM.replace(b'RYtw==', b'RYtw='))
        lines = REAL_PEM.split(b'\n')
        self.refuse(b'\n'.join([lines[0], lines[1] + lines[2]] + lines[3:]))  # line over 64

    def test_refuses_garbage(self):
        for body in (b'', b'\n', b'null\n', b'"', b'"abc"', b'<html>error</html>', b'\xff\xfe\x00',
                     b'"' + b'\xff' * 10 + b'"', b'A' * (lr.KEY_LIMIT + 1)):
            with self.subTest(body=body[:20]):
                self.refuse(body)

    def test_decoded_but_different_key_is_returned_unequal(self):
        shape, got = lr.served_key_der(OTHER_PEM)
        self.assertEqual(shape, 'pem')
        self.assertNotEqual(got, REAL_DER)


class Preflight(unittest.TestCase):
    """The whole pins step against fake responses, with a throwaway log key."""

    def setUp(self):
        self.log = ec.generate_private_key(ec.SECP256R1())
        self.other = ec.generate_private_key(ec.SECP256R1())
        self.log_id = hashlib.sha256(der(self.log.public_key())).hexdigest()
        self.dir = Path(tempfile.mkdtemp())
        self.out = self.dir / 'live-rekor'
        self.env = mock.patch.dict(os.environ, {
            'REKOR_URL': 'https://rekor.sigstore.dev',
            'REKOR_LOG_ID': self.log_id,
            'REKOR_PUBLIC_KEY_B64': base64.b64encode(der(self.log.public_key())).decode(),
            'REKOR_KEY_SOURCE': 'test key generated in setUp',
            'GITHUB_STEP_SUMMARY': str(self.dir / 'summary.md'),
            'GITHUB_OUTPUT': str(self.dir / 'outputs.txt')})
        self.env.start()
        self.requests = []

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.dir)

    def sth(self, signkey=None, hintkey=None, origin='rekor.sigstore.dev - 1193050959916656506',
            tree_id='1193050959916656506', size=123456, name='rekor.sigstore.dev', extra=()):
        signkey, hintkey = signkey or self.log, hintkey or self.log
        text = f'{origin}\n{size}\n{base64.b64encode(b"r" * 32).decode()}\nTimestamp: 1765000000000000000\n'
        sig = signkey.sign(text.encode(), ec.ECDSA(hashes.SHA256()))
        hint = hashlib.sha256(der(hintkey.public_key())).digest()[:4]
        lines = ''.join(x + '\n' for x in extra) + f'— {name} {base64.b64encode(hint + sig).decode()}\n'
        return {'rootHash': '00' * 32, 'signedTreeHead': text + '\n' + lines, 'treeID': tree_id,
                'treeSize': size, 'inactiveShards': []}

    def run_pins(self, key_body=None, info=None, key_status=200):
        key_body = pem(self.log.public_key()) if key_body is None else key_body
        info = self.sth() if info is None else info

        def fake_fetch(url, accept, limit=lr.LIMIT):
            self.requests.append((url, accept))
            if url.endswith('/api/v1/log/publicKey'):
                return lr.Response(key_status, accept, key_body)
            if url.endswith('/api/v1/log'):
                return lr.Response(200, 'application/json', json.dumps(info).encode())
            raise AssertionError('unexpected URL ' + url)

        with mock.patch.object(lr, 'fetch', fake_fetch), mock.patch('builtins.print'):
            try:
                lr.pins(str(self.out))
                code = 0
            except SystemExit as e:
                code = e.code
        diag = json.loads((self.out / 'preflight.json').read_text())
        return code, diag

    def outputs(self):
        p = self.dir / 'outputs.txt'
        return p.read_text().split('\n') if p.exists() else []

    def passes(self, **kw):
        code, diag = self.run_pins(**kw)
        self.assertEqual(code, 0, diag.get('error'))
        self.assertEqual(diag['status'], 'passed')
        self.assertIn('origin=rekor.sigstore.dev - 1193050959916656506', self.outputs())
        self.assertIn('signer=rekor.sigstore.dev', self.outputs())
        self.assertTrue((self.out / 'rekor.pem').exists())
        return diag

    def fails(self, reason, **kw):
        code, diag = self.run_pins(**kw)
        self.assertEqual(code, 1)
        self.assertEqual(diag['status'], 'failed')
        self.assertIn(reason, diag['error'])
        self.assertEqual(self.outputs(), [])
        self.assertFalse((self.out / 'rekor.pem').exists())
        self.assertFalse((self.out / 'pins.json').exists())
        return diag

    def test_asks_for_pem_then_json(self):
        self.passes()
        self.assertEqual(self.requests, [
            ('https://rekor.sigstore.dev/api/v1/log/publicKey', 'application/x-pem-file'),
            ('https://rekor.sigstore.dev/api/v1/log', 'application/json')])

    def test_records_the_starting_tree_head_and_key_source(self):
        self.passes()
        pins = json.loads((self.out / 'pins.json').read_text())
        self.assertEqual(pins['tree_size'], 123456)
        self.assertEqual(pins['root'], (b'r' * 32).hex())
        self.assertEqual(pins['key_source'], 'test key generated in setUp')
        self.assertIn('tree_size=123456', self.outputs())
        self.assertIn('root=' + (b'r' * 32).hex(), self.outputs())

    def test_refuses_without_a_key_source(self):
        for value in ('', '   ', 'two\nlines'):
            with self.subTest(value=value), mock.patch.dict(os.environ, {'REKOR_KEY_SOURCE': value}):
                self.fails('REKOR_KEY_SOURCE')
                self.assertEqual(self.requests, [])

    def test_passes_with_pem_body(self):
        diag = self.passes()
        self.assertEqual(diag['steps'][1]['format'], 'pem')

    def test_passes_with_json_string_body(self):
        diag = self.passes(key_body=go_json(pem(self.log.public_key()).decode()))
        self.assertEqual(diag['steps'][1]['format'], 'json-string')

    def test_passes_with_foreign_signature_line_first(self):
        self.passes(info=self.sth(extra=['— other.example abcd']))

    def test_served_key_rotated(self):
        self.fails('serves a different key', key_body=pem(self.other.public_key()))
        self.fails('serves a different key', key_body=go_json(pem(self.other.public_key()).decode()))

    def test_served_key_not_p256(self):
        self.fails('serves a different key', key_body=pem(ed25519.Ed25519PrivateKey.generate().public_key()))

    def test_served_key_garbage_keeps_diagnostics(self):
        diag = self.fails('could not decode the served public key', key_body=b'<html>oops</html>')
        step = diag['steps'][-1]
        self.assertEqual(step['step'], 'served key')
        self.assertEqual(step['result'], 'refused')
        self.assertEqual(step['starts_with'], '<html>oops</html>')
        self.assertEqual((self.out / 'served-public-key.txt').read_bytes(), b'<html>oops</html>')

    def test_served_key_http_error(self):
        self.fails('HTTP 503', key_status=503, key_body=b'unavailable')

    def test_checkpoint_signed_by_other_key_with_pinned_hint(self):
        self.fails('did not verify', info=self.sth(signkey=self.other))

    def test_checkpoint_signed_by_other_key(self):
        self.fails('no valid signature', info=self.sth(signkey=self.other, hintkey=self.other))

    def test_checkpoint_origin_wrong_host(self):
        self.fails('checkpoint origin', info=self.sth(origin='evil.example - 1193050959916656506'))

    def test_checkpoint_origin_newline_injection(self):
        self.fails('signed tree head', info=self.sth(origin='rekor.sigstore.dev - 1\nx=y', tree_id='1'))

    def test_checkpoint_tree_id_mismatch(self):
        self.fails('does not match the treeID', info=self.sth(tree_id='99'))

    def test_checkpoint_signer_name_mismatch(self):
        self.fails('no valid signature', info=self.sth(name='rekor.example'))

    def test_pin_hash_mismatch(self):
        with mock.patch.dict(os.environ, {'REKOR_LOG_ID': '0' * 64}):
            diag = self.fails('does not hash to the pinned log ID')
        self.assertEqual(self.requests, [])
        self.assertEqual(diag['steps'], [])

    def test_unexpected_error_is_recorded(self):
        def broken(url, accept, limit=lr.LIMIT):
            raise OSError('connection reset')
        with mock.patch.object(lr, 'fetch', broken), mock.patch('builtins.print'):
            with self.assertRaises(SystemExit):
                lr.pins(str(self.out))
        diag = json.loads((self.out / 'preflight.json').read_text())
        self.assertEqual(diag['status'], 'failed')
        self.assertIn('OSError: connection reset', diag['error'])
        self.assertIs(diag['publishes'], False)


class Summary(unittest.TestCase):
    def run_report(self, text):
        d = Path(tempfile.mkdtemp())
        try:
            (d / 'out.txt').write_text(text)
            with mock.patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(d / 's.md')}):
                try:
                    lr.report(str(d / 'out.txt'))
                    code = 0
                except SystemExit as e:
                    code = e.code
            return code, (d / 's.md').read_text()
        finally:
            shutil.rmtree(d)

    def test_passed(self):
        row = json.dumps({'seq': 1, 'uuid': 'ab' * 32, 'index': 7, 'integrated_time': 1765030000, 'size': 9, 'root': '00'})
        code, text = self.run_report(row + '\nTESTED: public publish, fetch, inclusion, consistency, restart and exact retry\n')
        self.assertEqual(code, 0)
        self.assertIn('passed', text)
        self.assertIn('https://rekor.sigstore.dev/api/v1/log/entries/' + 'ab' * 32, text)

    def test_unfinished_fails(self):
        code, text = self.run_report('Traceback (most recent call last):\n')
        self.assertEqual(code, 1)
        self.assertIn('did not finish', text)


if __name__ == '__main__':
    unittest.main()
