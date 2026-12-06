"""Evidence retention for the live Rekor test, against an offline fake Rekor.

The harness runs in a child process, as in the workflow, so these tests see
only what survived that process. The verifier is the standalone
evidence/verify_live_rekor.py, run both in-process and with python -I.
"""
import base64, contextlib, hashlib, importlib.util, io, json, os, re, shutil, subprocess, sys, tempfile, unittest
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / 'evidence' / 'verify_live_rekor.py'
WORKFLOW = ROOT / '.github' / 'workflows' / 'gie-live-rekor.yml'

spec = importlib.util.spec_from_file_location('verify_live_rekor', VERIFIER)
vl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vl)

from gie.kernel import Denied
from gie.live_evidence import Evidence
from gie import live_rekor04
from test_transparency import tree, path
from live_fake import subproof

FLAGS = ['-O'] if sys.flags.optimize else []
ENV = {**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'}
ENV.pop('GITHUB_STEP_SUMMARY', None)


def child(workdir, mode='ok', count=0):
    """Run the harness against the fake in its own process; return its exit code and the archive."""
    archive = Path(workdir) / 'archive'
    r = subprocess.run([sys.executable, *FLAGS, str(ROOT / 'tests' / 'live_fake.py'), str(archive), mode, str(count)],
                       cwd=ROOT, env=ENV, capture_output=True, text=True, timeout=600)
    return r.returncode, archive, r.stdout + r.stderr


def verify(mode, archive, key):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = vl.main([mode, str(archive), '--log-key', str(key)])
    return code, out.getvalue()


def files_of(archive):
    return sorted(p.relative_to(archive).as_posix() for p in Path(archive).rglob('*') if p.is_file())


class LiveEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.tmp.name)
        code, cls.archive, cls.log = child(cls.base / 'ok')
        if code != 0:
            raise AssertionError('harness failed against the fake:\n' + cls.log[-3000:])
        cls.key = cls.base / 'ok' / 'fixture-log-key.pem'
        cls.sealed = cls.base / 'sealed'
        shutil.copytree(cls.archive, cls.sealed)
        code, out = verify('seal', cls.sealed, cls.key)
        if code != 0:
            raise AssertionError('seal failed on a good archive: ' + out)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def copy(self):
        d = Path(tempfile.mkdtemp(dir=self.base)) / 'a'
        shutil.copytree(self.sealed, d)
        return d

    def refused(self, archive, reason, mode='check'):
        code, out = verify(mode, archive, self.key)
        self.assertEqual(code, 1, out)
        self.assertIn('REFUSED', out)
        self.assertIn(reason, out)

    def chain(self, archive):
        return json.loads((archive / 'evidence' / 'chain.json').read_text())

    def rewrite_chain(self, archive, chain):
        (archive / 'evidence' / 'chain.json').write_text(json.dumps(chain, indent=2, sort_keys=True) + '\n')

    def reseal(self, archive):
        """An attacker who edits files can also rewrite the manifest."""
        files = vl.inventory(archive)
        (archive / 'SHA256SUMS').write_bytes(vl.manifest_text(files))

    def rehash(self, archive, rel):
        """...and the hashes in chain.json, so the deeper checks are what refuse."""
        chain = self.chain(archive)
        digest = hashlib.sha256((archive / 'evidence' / rel).read_bytes()).hexdigest()
        for item in chain['items']:
            for k in ('preimage', 'body', 'entry'):
                if item[k] == rel:
                    item[k + '_sha256'] = digest
        for link in chain['consistency']:
            if link['proof'] == rel:
                link['proof_sha256'] = digest
        self.rewrite_chain(archive, chain)
        self.reseal(archive)

    # What survives the run ---------------------------------------------------
    def test_evidence_survives_the_process(self):
        names = files_of(self.archive)
        chain = self.chain(self.archive)
        self.assertEqual(chain['status'], 'complete')
        self.assertEqual(len(chain['items']), 5)
        for i in range(1, 6):
            for kind in ('preimages', 'bodies', 'entries'):
                self.assertIn('evidence/%s/%04d.json' % (kind, i), names)
        for name in ('evidence/publisher.pem', 'evidence/trust.json', 'evidence/transcript/index.jsonl', 'evidence/chain.json'):
            self.assertIn(name, names)
        self.assertGreaterEqual(len(chain['consistency']), 1)
        self.assertTrue(all(not n.endswith('.part') for n in names))
        self.assertIn('TESTED: public publish', (self.archive / 'live-rekor-output.txt').read_text())

    def test_preimages_recompute_every_published_hash(self):
        # Done here without the verifier: the archive alone is enough.
        for item in self.chain(self.archive)['items']:
            ev = self.archive / 'evidence'
            preimage = (ev / item['preimage']).read_bytes()
            body = (ev / item['body']).read_bytes()
            entry = json.loads((ev / item['entry']).read_bytes())[item['uuid']]
            self.assertEqual(json.loads(body)['spec']['data']['hash']['value'], hashlib.sha256(preimage).hexdigest())
            self.assertEqual(base64.b64decode(entry['body']), body)
            self.assertTrue(item['uuid'].endswith(hashlib.sha256(b'\x00' + body).hexdigest()))

    def test_batches_chain_by_preimage_hash(self):
        items = self.chain(self.archive)['items']
        previous = None
        for item in items:
            preimage = (self.archive / 'evidence' / item['preimage']).read_bytes()
            payload = json.loads(preimage)['payload']
            self.assertEqual(payload['prev_checkpoint_hash'], None if previous is None else 'sha256:' + hashlib.sha256(previous).hexdigest())
            previous = preimage

    def test_no_private_key_material_and_publisher_key_is_public(self):
        for name in files_of(self.archive):
            self.assertNotIn(b'PRIVATE KEY', (self.archive / name).read_bytes(), name)
        key = serialization.load_pem_public_key((self.archive / 'evidence' / 'publisher.pem').read_bytes())
        self.assertEqual(key.curve.name, 'secp256r1')

    def test_transcript_accounts_for_every_exchange(self):
        index = (self.archive / 'evidence' / 'transcript' / 'index.jsonl').read_text().splitlines()
        self.assertEqual(len(index), self.chain(self.archive)['exchanges'])
        self.assertEqual([json.loads(l)['n'] for l in index], list(range(1, len(index) + 1)))
        posts = [json.loads(l) for l in index if json.loads(l)['method'] == 'POST']
        self.assertEqual(len(posts), 5)

    # Seal and check ----------------------------------------------------------
    def test_seal_and_check_run_standalone(self):
        d = Path(tempfile.mkdtemp(dir=self.base))
        shutil.copytree(self.archive, d / 'a')
        script = d / 'elsewhere' / 'verify_live_rekor.py'
        script.parent.mkdir()
        shutil.copy(VERIFIER, script)
        run = lambda *a: subprocess.run([sys.executable, *FLAGS, '-I', str(script), *a], cwd=d / 'elsewhere',
                                        env=ENV, capture_output=True, text=True, timeout=120)
        r = run('seal', str(d / 'a'), '--log-key', str(self.key))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('SEALED: 5 published commitments', r.stdout)
        r = run('check', str(d / 'a'), '--log-key', str(self.key))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('VERIFIED: 5 published commitments', r.stdout)
        r = run('check', str(d / 'a'))  # the default trust anchor is Sigstore's key, not the fixture's
        self.assertEqual(r.returncode, 1)
        self.assertIn('not the pinned Rekor log key', r.stdout)

    def test_verifier_imports_nothing_from_the_repository(self):
        source = VERIFIER.read_text()
        self.assertIsNone(re.search(r'^\s*(from|import)\s+(gie|tests)\b', source, re.M))
        self.assertNotIn('assert ', source)

    def test_manifest_lists_every_file(self):
        lines = (self.sealed / 'SHA256SUMS').read_text().splitlines()
        listed = {l.split('  ', 1)[1]: l.split('  ', 1)[0] for l in lines}
        self.assertEqual(sorted(listed), [n for n in files_of(self.sealed) if n != 'SHA256SUMS'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((self.sealed / name).read_bytes()).hexdigest(), digest)

    def test_unsealed_archive_is_refused_by_check(self):
        self.refused(self.archive, 'never sealed')

    def test_seal_refuses_a_sealed_archive(self):
        self.refused(self.copy(), 'already sealed', mode='seal')

    def test_seal_refuses_missing_evidence_and_writes_no_manifest(self):
        for rel in ('evidence/bodies/0003.json', 'evidence/entries/0005.json', 'evidence/preimages/0001.json',
                    'evidence/chain.json', 'evidence/trust.json', 'rekor.pem', 'pins.json', 'log-info.json'):
            with self.subTest(rel=rel):
                d = Path(tempfile.mkdtemp(dir=self.base)) / 'a'
                shutil.copytree(self.archive, d)
                (d / rel).unlink()
                code, out = verify('seal', d, self.key)
                self.assertEqual(code, 1, out)
                self.assertFalse((d / 'SHA256SUMS').exists())

    # Tampering ---------------------------------------------------------------
    def test_any_changed_byte_breaks_the_manifest(self):
        for rel in ('evidence/preimages/0002.json', 'evidence/transcript/index.jsonl', 'live-rekor-output.txt'):
            with self.subTest(rel=rel):
                d = self.copy()
                data = bytearray((d / rel).read_bytes())
                data[len(data) // 2] ^= 1
                (d / rel).write_bytes(bytes(data))
                self.refused(d, 'SHA256SUMS mismatch')

    def test_edited_preimage_fails_the_published_hash(self):
        from gie.kernel import canonical
        d = self.copy()
        p = d / 'evidence' / 'preimages' / '0002.json'
        batch = json.loads(p.read_bytes())
        batch['payload']['state_digest'] = 'sha256:' + '0' * 64
        p.write_bytes(canonical(batch))
        self.rehash(d, 'preimages/0002.json')
        self.refused(d, 'item 2: published hash is not the SHA-256 of the preimage')

    def test_swapped_preimages_are_refused(self):
        d = self.copy()
        a, b = d / 'evidence' / 'preimages' / '0001.json', d / 'evidence' / 'preimages' / '0002.json'
        x, y = a.read_bytes(), b.read_bytes()
        a.write_bytes(y)
        b.write_bytes(x)
        self.rehash(d, 'preimages/0001.json')
        self.rehash(d, 'preimages/0002.json')
        self.refused(d, 'item 1')

    def test_tampered_entry_timestamp_signature(self):
        d = self.copy()
        p = d / 'evidence' / 'entries' / '0003.json'
        top = json.loads(p.read_bytes())
        (uid, e), = top.items()
        sig = bytearray(base64.b64decode(e['verification']['signedEntryTimestamp']))
        sig[-1] ^= 1
        e['verification']['signedEntryTimestamp'] = base64.b64encode(bytes(sig)).decode()
        p.write_bytes(json.dumps(top).encode())
        self.rehash(d, 'entries/0003.json')
        self.refused(d, 'signed entry timestamp does not verify')

    def test_tampered_inclusion_proof(self):
        d = self.copy()
        p = d / 'evidence' / 'entries' / '0004.json'
        top = json.loads(p.read_bytes())
        (uid, e), = top.items()
        e['verification']['inclusionProof']['hashes'][0] = '0' * 64
        p.write_bytes(json.dumps(top).encode())
        self.rehash(d, 'entries/0004.json')
        self.refused(d, 'inclusion proof does not reach the stated root')

    def test_tampered_consistency_proof(self):
        d = self.copy()
        link = self.chain(d)['consistency'][-1]
        p = d / 'evidence' / link['proof']
        proof = json.loads(p.read_bytes())
        proof['hashes'][-1] = '0' * 64
        p.write_bytes(json.dumps(proof).encode())
        self.rehash(d, link['proof'])
        self.refused(d, 'tree heads are not consistent')

    def test_entry_not_from_the_transcript_is_refused(self):
        d = self.copy()
        p = d / 'evidence' / 'entries' / '0001.json'
        p.write_bytes(json.dumps(json.loads(p.read_bytes()), indent=1).encode())   # same content, new bytes
        self.rehash(d, 'entries/0001.json')
        self.refused(d, 'not a response recorded in the transcript')

    def test_unexpected_files_and_links_are_refused(self):
        for name, make in (('evidence/notes.txt', lambda p: p.write_text('x')),
                           ('evidence/bodies/0001.json.part', lambda p: p.write_text('x')),
                           ('evidence/extra', lambda p: p.mkdir()),
                           ('evidence/entries/0009.json', lambda p: p.symlink_to('0001.json'))):
            with self.subTest(name=name):
                d = self.copy()
                make(d / name)
                code, out = verify('check', d, self.key)
                self.assertEqual(code, 1, out)
                self.assertTrue('unexpected' in out or 'symbolic link' in out, out)

    def test_oversize_file_is_refused(self):
        d = self.copy()
        with open(d / 'live-rekor-output.txt', 'ab') as f:
            f.write(b'x' * (vl.FILE_LIMIT + 1))
        self.refused(d, 'file too large')

    def test_private_key_material_is_refused(self):
        d = self.copy()
        with open(d / 'live-rekor-output.txt', 'a') as f:
            f.write('-----BEGIN EC PRIVATE KEY-----\n')
        self.reseal(d)
        self.refused(d, 'private key material')

    def test_path_traversal_in_chain_is_refused(self):
        for ref in ('../pins.json', '/etc/passwd', 'preimages/../../pins.json', 'preimages/0002.json'):
            with self.subTest(ref=ref):
                d = self.copy()
                chain = self.chain(d)
                chain['items'][0]['preimage'] = ref
                self.rewrite_chain(d, chain)
                self.reseal(d)
                self.refused(d, 'item 1')

    def test_duplicate_json_keys_are_refused(self):
        d = self.copy()
        p = d / 'evidence' / 'chain.json'
        p.write_text(p.read_text().replace('"status": "complete"', '"status": "complete", "status": "complete"'))
        self.reseal(d)
        self.refused(d, 'duplicate JSON key')

    def test_incomplete_status_is_refused(self):
        d = self.copy()
        chain = self.chain(d)
        chain['status'] = 'incomplete'
        self.rewrite_chain(d, chain)
        self.reseal(d)
        self.refused(d, 'did not finish')

    def test_wrong_pinned_key_is_refused(self):
        d = self.copy()
        other = Path(tempfile.mkdtemp(dir=self.base)) / 'other.pem'
        from cryptography.hazmat.primitives.asymmetric import ec
        other.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        code, out = verify('check', d, other)
        self.assertEqual(code, 1)
        self.assertIn('not the pinned Rekor log key', out)


class Failures(unittest.TestCase):
    """What a run that dies keeps, and that it is never sealed."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_killed_process_keeps_the_preimages_it_posted(self):
        code, archive, log = child(self.base, 'kill-after-post', 2)
        self.assertEqual(code, 9, log[-2000:])
        ev = archive / 'evidence'
        self.assertFalse((ev / 'chain.json').exists())
        posted = sorted((ev / 'transcript').glob('*.req'))
        self.assertEqual(len(posted), 2)
        for i, req in enumerate(posted, 1):
            preimage = (ev / 'preimages' / ('%04d.json' % i)).read_bytes()
            self.assertEqual(json.loads(req.read_bytes())['spec']['data']['hash']['value'], hashlib.sha256(preimage).hexdigest())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vl.main(['seal', str(archive), '--log-key', str(self.base / 'fixture-log-key.pem')]), 1)
        self.assertIn('REFUSED', out.getvalue())
        self.assertFalse((archive / 'SHA256SUMS').exists())

    def test_failure_after_post_records_an_incomplete_chain(self):
        code, archive, log = child(self.base, 'raise-after-post', 3)
        self.assertEqual(code, 1, log[-2000:])
        ev = archive / 'evidence'
        chain = json.loads((ev / 'chain.json').read_text())
        self.assertEqual(chain['status'], 'incomplete')
        self.assertTrue(chain['error'].startswith('Denied: '), chain['error'])
        self.assertIn('simulated failure after Rekor accepted post 3', log)
        self.assertEqual([i['seq'] for i in chain['items']], [1, 2, 3])
        for i in (1, 2, 3):
            preimage = (ev / 'preimages' / ('%04d.json' % i)).read_bytes()
            body = json.loads((ev / 'bodies' / ('%04d.json' % i)).read_bytes())
            self.assertEqual(body['spec']['data']['hash']['value'], hashlib.sha256(preimage).hexdigest())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vl.main(['seal', str(archive), '--log-key', str(self.base / 'fixture-log-key.pem')]), 1)
        self.assertIn('did not finish', out.getvalue())
        self.assertFalse((archive / 'SHA256SUMS').exists())

    def test_harness_requires_a_new_evidence_directory(self):
        d = self.base / 'used'
        d.mkdir()
        (d / 'old.txt').write_text('x')
        with self.assertRaises(Denied):
            Evidence(d)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            live_rekor04.parse(['--log-key', 'k.pem', '--origin', 'o - 1', '--signer', 'o', '--publish',
                                '--start-size', '1', '--start-root', '0' * 64])
        with self.assertRaises(Denied):
            live_rekor04.parse(['--log-key', 'k.pem', '--origin', 'o - 1', '--signer', 'o', '--publish', '--evidence', 'e',
                                '--start-size', '0', '--start-root', '0' * 64])

    def test_evidence_files_are_written_once(self):
        ev = Evidence(self.base / 'ev')
        ev.keep('trust.json', b'{}')
        ev.keep('trust.json', b'{}')
        with self.assertRaises(Denied):
            ev.keep('trust.json', b'{"x":1}')
        with self.assertRaises(Denied):
            ev.public_material('-----BEGIN PRIVATE KEY-----\n', '00' * 32, {}, {})


class Workflow(unittest.TestCase):
    """The workflow keeps the evidence in the uploaded folder and seals it before upload."""
    def setUp(self):
        self.text = WORKFLOW.read_text()

    def step(self, name):
        m = re.search(r'\n      - name: ' + re.escape(name) + r'\n(.*?)(?=\n      - name: |\n      # |\Z)', self.text, re.S)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def test_evidence_lands_in_the_uploaded_folder(self):
        live = self.step('Publish throwaway entries and verify them')
        self.assertIn('--evidence "$RUNNER_TEMP/live-rekor/evidence"', live)
        self.assertIn('--start-size "$START_SIZE" --start-root "$START_ROOT"', live)
        upload = self.step('Upload results')
        self.assertIn('path: ${{ runner.temp }}/live-rekor/', upload)
        self.assertIn('if: always()', upload)
        self.assertIn('retention-days: 90', upload)

    def test_seal_runs_before_upload_and_fails_closed(self):
        names = re.findall(r'\n      - name: (.*)', self.text)
        self.assertLess(names.index('Publish throwaway entries and verify them'), names.index('Check and seal the evidence'))
        self.assertLess(names.index('Check and seal the evidence'), names.index('Upload results'))
        seal = self.step('Check and seal the evidence')
        self.assertIn("if: always() && inputs.publish && steps.pins.outcome == 'success'", seal)
        self.assertIn('python -I evidence/verify_live_rekor.py seal "$RUNNER_TEMP/live-rekor"', seal)
        self.assertNotIn('continue-on-error', self.text)

    def test_no_write_permissions(self):
        self.assertRegex(self.text, r'\npermissions:\n  contents: read\n')
        self.assertNotIn('write', re.sub(r'#.*', '', self.text))
        self.assertNotIn('secrets.', self.text)

    def test_verifier_pins_the_same_key_as_the_workflow(self):
        key = re.search(r'REKOR_PUBLIC_KEY_B64: (\S+)', self.text).group(1)
        log_id = re.search(r'REKOR_LOG_ID: ([0-9a-f]{64})', self.text).group(1)
        self.assertEqual(vl.SIGSTORE_REKOR_KEY_B64, key)
        self.assertEqual(hashlib.sha256(base64.b64decode(key)).hexdigest(), log_id)
        self.assertRegex(self.text, r'REKOR_KEY_SOURCE: ".+"')


class MerkleProofs(unittest.TestCase):
    """The verifier's own RFC 9162 code, against an independent proof generator."""
    def test_inclusion_all_positions(self):
        xs = [bytes([i]) * 3 for i in range(33)]
        for n in range(1, 34):
            root = tree(xs[:n])
            for i in range(n):
                self.assertEqual(vl.inclusion_root(vl.leaf(xs[i]), i, n, path(xs[:n], i), 't'), root)
                bad = path(xs[:n], i)
                if bad:
                    bad[0] = '0' * 64
                    self.assertNotEqual(vl.inclusion_root(vl.leaf(xs[i]), i, n, bad, 't'), root)
            with self.assertRaises(vl.Refused):
                vl.inclusion_root(vl.leaf(xs[0]), n, n, [], 't')

    def test_consistency_all_prefix_pairs(self):
        xs = [bytes([i]) * 2 for i in range(33)]
        for n in range(1, 34):
            for m in range(1, n + 1):
                proof = subproof(m, xs[:n]) if m != n else []
                vl.consistent(m, n, tree(xs[:m]), tree(xs[:n]), proof, 't')
                if proof:
                    with self.assertRaises(vl.Refused):
                        vl.consistent(m, n, tree(xs[:m]), tree(xs[:n]), ['0' * 64] + proof[1:], 't')
                    with self.assertRaises(vl.Refused):
                        vl.consistent(m, n, tree(xs[:m]), tree(xs[:n]), proof + ['0' * 64], 't')
        for m, n, p in ((3, 2, []), (0, 2, []), (1, 1, ['0' * 64])):
            with self.assertRaises(vl.Refused):
                vl.consistent(m, n, b'\0' * 32, b'\0' * 32, p, 't')


if __name__ == '__main__':
    unittest.main()
