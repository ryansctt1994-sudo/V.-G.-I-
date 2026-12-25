"""Offline tests for verify_rekor_entries.py.

A synthetic Rekor-like log is built here from the RFC 6962 definitions
(MTH, PATH, SUBPROOF), with its own ECDSA P-256 log key, a sharded tree id,
a global index offset and other people's entries mixed in. The proofs are
generated recursively, a different method from the iterative verifier.
Nothing here touches the network except a local HTTP server on 127.0.0.1.
"""

import base64
import datetime
import hashlib
import http.server
import json
import os
import shutil
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import verify_rekor_entries as V  # noqa: E402
TREE_ID = 1193050959916656506
ORIGIN = f'rekor.example - {TREE_ID}'
OFFSET = 4000000000
T0 = int(datetime.datetime(2026, 12, 6, 12, 0, tzinfo=datetime.timezone.utc).timestamp())


def H(b):
    return hashlib.sha256(b).digest()


def mth(leaves):
    n = len(leaves)
    if n == 1:
        return H(b'\x00' + leaves[0])
    k = 1 << ((n - 1).bit_length() - 1)
    return H(b'\x01' + mth(leaves[:k]) + mth(leaves[k:]))


def path(m, leaves):
    n = len(leaves)
    if n == 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if m < k:
        return path(m, leaves[:k]) + [mth(leaves[k:])]
    return path(m - k, leaves[k:]) + [mth(leaves[:k])]


def subproof(m, leaves, b):
    n = len(leaves)
    if m == n:
        return [] if b else [mth(leaves)]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return subproof(m, leaves[:k], b) + [mth(leaves[k:])]
    return subproof(m - k, leaves[k:], False) + [mth(leaves[:k])]


def proof(m, leaves):
    return subproof(m, leaves, True)


def pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def der(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class FakeLog:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.log_id = H(der(self.key))
        self.leaves = []
        self.times = []

    def note(self, size, signer_key=None, origin=ORIGIN, hint=None):
        root = mth(self.leaves[:size])
        body = f'{origin}\n{size}\n{base64.b64encode(root).decode()}\n'
        k = signer_key or self.key
        sig = k.sign(body.encode(), ec.ECDSA(hashes.SHA256()))
        h = hint if hint is not None else self.log_id[:4]
        return body + '\n\u2014 rekor.example ' + base64.b64encode(h + sig).decode() + '\n'

    def add(self, body_bytes, t):
        self.leaves.append(body_bytes)
        self.times.append(t)
        return len(self.leaves) - 1

    def entry(self, i, size):
        body = base64.b64encode(self.leaves[i]).decode()
        e = {'body': body, 'integratedTime': self.times[i], 'logID': self.log_id.hex(), 'logIndex': i + OFFSET}
        set_ = self.key.sign(V.canonical(e), ec.ECDSA(hashes.SHA256()))
        e['verification'] = {
            'signedEntryTimestamp': base64.b64encode(set_).decode(),
            'inclusionProof': {'checkpoint': self.note(size), 'hashes': [h.hex() for h in path(i, self.leaves[:size])],
                               'logIndex': i, 'rootHash': mth(self.leaves[:size]).hex(), 'treeSize': size}}
        uuid = format(TREE_ID, '016x') + H(b'\x00' + self.leaves[i]).hex()
        return uuid, {uuid: e}

    def info(self):
        n = len(self.leaves)
        return {'rootHash': mth(self.leaves).hex(), 'treeSize': n, 'treeID': str(TREE_ID),
                'signedTreeHead': self.note(n), 'inactiveShards': []}

    def consistency(self, a, b):
        return {'rootHash': mth(self.leaves[:b]).hex(), 'hashes': [h.hex() for h in proof(a, self.leaves[:b])]}


def hashedrekord(pub_key, data):
    digest = H(data)
    sig = pub_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    body = {'apiVersion': '0.0.1', 'kind': 'hashedrekord', 'spec': {
        'data': {'hash': {'algorithm': 'sha256', 'value': digest.hex()}},
        'signature': {'content': base64.b64encode(sig).decode(),
                      'publicKey': {'content': base64.b64encode(pem(pub_key)).decode()}}}}
    return json.dumps(body, sort_keys=True, separators=(',', ':')).encode()


def scenario():
    """Five of 'our' entries among others, checkpoints at different sizes."""
    log = FakeLog()
    other = ec.generate_private_key(ec.SECP256R1())
    publisher = ec.generate_private_key(ec.SECP256R1())
    ours, t = [], T0
    for n in range(5):
        for j in range(3 + n):
            log.add(hashedrekord(other, f'other {n} {j}'.encode()), t)
            t += 1
        ours.append(log.add(hashedrekord(publisher, f'batch {n}'.encode()), t))
        t += 7
    for j in range(9):
        log.add(hashedrekord(other, f'later {j}'.encode()), t)
        t += 1
    # each entry was fetched just after it was added, so checkpoints differ
    responses = {}
    claims = {'format': 'gie-kit-rekor-claims/1', 'origin': ORIGIN, 'date_utc': '2026-12-06', 'entries': []}
    for i in ours:
        uuid, resp = log.entry(i, i + 2)
        responses[uuid] = resp
        claims['entries'].append({'log_index': i + OFFSET, 'uuid': uuid})
    return log, publisher, responses, claims


def write_folder(folder, log, responses, extra=None):
    files = {}

    def put(rel, obj):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        p = os.path.join(folder, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, 'wb').write(raw)
        files[rel] = hashlib.sha256(raw).hexdigest()
    sizes = set()
    for uuid, resp in responses.items():
        put(f'entries/{uuid}.json', resp)
        sizes.add(next(iter(resp.values()))['verification']['inclusionProof']['treeSize'])
    n = len(log.leaves)
    put('log.json', log.info())
    for s in sizes:
        if s < n:
            put(f'proofs/{s}-{n}.json', log.consistency(s, n))
    for rel, obj in (extra or {}).items():
        put(rel, obj)
    rec = {'format': V.FORMAT, 'url': 'test', 'fetched_at': 'now', 'files': files, 'errors': {}}
    open(os.path.join(folder, 'fetch-record.json'), 'w').write(json.dumps(rec))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.log, self.publisher, self.responses, self.claims = scenario()
        self.key = self.log.key.public_key()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_check(self, responses=None, log=None, claims=None, extra=None):
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, log or self.log, responses if responses is not None else self.responses, extra)
        return V.check_folder(folder, claims or self.claims, self.key)

    def refused(self, needle, **kw):
        with self.assertRaises(V.Refused) as cm:
            self.run_check(**kw)
        self.assertIn(needle, str(cm.exception))


class Merkle(unittest.TestCase):
    def test_every_inclusion_up_to_40(self):
        leaves = [bytes([i]) * (i + 1) for i in range(40)]
        for n in range(1, 41):
            root = mth(leaves[:n])
            for m in range(n):
                p = path(m, leaves[:n])
                lh = H(b'\x00' + leaves[m])
                self.assertEqual(V.inclusion_root(m, n, lh, p), root)
                if p:
                    bad = list(p)
                    bad[0] = H(bad[0])
                    self.assertNotEqual(V.inclusion_root(m, n, lh, bad), root)
                    self.assertNotEqual(V.inclusion_root(m, n, lh, p[:-1]), root)
                self.assertNotEqual(V.inclusion_root(m, n, lh, p + [root]), root)
            self.assertIsNone(V.inclusion_root(n, n, H(b'x'), []))

    def test_every_consistency_up_to_40(self):
        leaves = [bytes([i]) * 3 for i in range(40)]
        for n in range(1, 41):
            for m in range(1, n + 1):
                p = proof(m, leaves[:n])
                a, b = mth(leaves[:m]), mth(leaves[:n])
                self.assertTrue(V.consistency_ok(m, n, a, b, p), (m, n))
                self.assertFalse(V.consistency_ok(m, n, H(a), b, p))
                self.assertFalse(V.consistency_ok(m, n, a, H(b), p))
                if p:
                    bad = list(p)
                    bad[-1] = H(bad[-1])
                    self.assertFalse(V.consistency_ok(m, n, a, b, bad))
                    self.assertFalse(V.consistency_ok(m, n, a, b, p[:-1]))
        self.assertFalse(V.consistency_ok(0, 3, b'', mth(leaves[:3]), []))
        self.assertFalse(V.consistency_ok(4, 3, mth(leaves[:4]), mth(leaves[:3]), []))


class GoodArchive(Base):
    def test_verifies(self):
        lines, facts = self.run_check()
        self.assertEqual(len(facts), 5)
        self.assertEqual({f['offset'] for f in facts}, {OFFSET})
        self.assertTrue(any('Consistency' in line for line in lines))

    def test_short_key_in_response_is_accepted(self):
        r = {}
        for uuid, resp in self.responses.items():
            r[uuid] = {uuid[16:]: resp[uuid]}
        self.run_check(responses=r)

    def test_inactive_shard_head_is_found(self):
        log = self.log
        info = log.info()
        moved = {'rootHash': 'aa' * 32, 'treeSize': 1, 'treeID': '42', 'signedTreeHead': 'x', 'inactiveShards': [info]}
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, log, self.responses, extra={'log.json': moved})
        V.check_folder(folder, self.claims, self.key)


class Refusals(Base):
    def mutate(self, n, fn):
        r = json.loads(json.dumps(self.responses))
        uuid = self.claims['entries'][n]['uuid']
        fn(r[uuid][uuid], uuid)
        return r

    def test_wrong_log_key(self):
        self.key = ec.generate_private_key(ec.SECP256R1()).public_key()
        self.refused("logID is not the pinned key")

    def test_tampered_body(self):
        def f(e, u):
            b = json.loads(base64.b64decode(e['body']))
            b['spec']['data']['hash']['value'] = '00' * 32
            e['body'] = base64.b64encode(json.dumps(b).encode()).decode()
        self.refused('leaf hash of the body is not the UUID', responses=self.mutate(1, f))

    def test_publisher_signature(self):
        # the log honestly includes a body whose signature does not match its hash
        log, pub, _, claims = scenario()
        i = claims['entries'][0]['log_index'] - OFFSET
        bad = json.loads(log.leaves[i])
        bad['spec']['data']['hash']['value'] = H(b'something else').hex()
        log.leaves[i] = json.dumps(bad, sort_keys=True, separators=(',', ':')).encode()
        responses = {}
        for c in claims['entries']:
            u, rr = log.entry(c['log_index'] - OFFSET, len(log.leaves))
            c['uuid'] = u
            responses[u] = rr
        self.key = log.key.public_key()
        self.refused('publisher signature', responses=responses, log=log, claims=claims)

    def test_bad_set(self):
        self.refused('signed entry timestamp', responses=self.mutate(2, lambda e, u: e.update(integratedTime=e['integratedTime'] + 1)))

    def test_wrong_global_index(self):
        claims = json.loads(json.dumps(self.claims))
        claims['entries'][3]['log_index'] += 1
        self.refused('is not the claimed', claims=claims)

    def test_wrong_integrated_time(self):
        claims = json.loads(json.dumps(self.claims))
        u = claims['entries'][1]['uuid']
        claims['entries'][1]['integrated_time'] = self.responses[u][u]['integratedTime'] + 60
        self.refused('integratedTime', claims=claims)

    def test_matching_integrated_time_is_accepted(self):
        claims = json.loads(json.dumps(self.claims))
        for c in claims['entries']:
            c['integrated_time'] = self.responses[c['uuid']][c['uuid']]['integratedTime']
        self.run_check(claims=claims)

    def test_bad_inclusion_path(self):
        def f(e, u):
            e['verification']['inclusionProof']['hashes'][0] = '11' * 32
        self.refused('inclusion proof does not reach', responses=self.mutate(0, f))

    def test_global_index_used_as_leaf(self):
        def f(e, u):
            e['verification']['inclusionProof']['logIndex'] = e['logIndex']
        self.refused('inclusion proof does not reach', responses=self.mutate(0, f))

    def test_checkpoint_wrong_signer(self):
        other = ec.generate_private_key(ec.SECP256R1())
        def f(e, u):
            p = e['verification']['inclusionProof']
            p['checkpoint'] = self.log.note(p['treeSize'], signer_key=other)
        self.refused('checkpoint signature does not verify', responses=self.mutate(4, f))

    def test_checkpoint_other_shard(self):
        def f(e, u):
            p = e['verification']['inclusionProof']
            p['checkpoint'] = self.log.note(p['treeSize'], origin='rekor.example - 7')
        self.refused('is not the pinned shard', responses=self.mutate(4, f))

    def test_checkpoint_without_our_key_hint(self):
        def f(e, u):
            p = e['verification']['inclusionProof']
            p['checkpoint'] = self.log.note(p['treeSize'], hint=b'\0\0\0\0')
        self.refused('no signature from the pinned log key', responses=self.mutate(4, f))

    def test_checkpoint_for_another_head(self):
        def f(e, u):
            p = e['verification']['inclusionProof']
            p['checkpoint'] = self.log.note(p['treeSize'] + 1)
        self.refused('different tree head', responses=self.mutate(2, f))

    def test_wrong_shard_uuid(self):
        claims = json.loads(json.dumps(self.claims))
        r = json.loads(json.dumps(self.responses))
        u = claims['entries'][0]['uuid']
        nu = '0000000000000001' + u[16:]
        r[nu] = {nu: r.pop(u)[u]}
        claims['entries'][0]['uuid'] = nu
        self.refused('is not the pinned shard', responses=r, claims=claims)

    def test_response_keyed_to_another_uuid(self):
        r = json.loads(json.dumps(self.responses))
        u0, u1 = self.claims['entries'][0]['uuid'], self.claims['entries'][1]['uuid']
        r[u0] = {u1: r[u1][u1]}
        self.refused('not the requested UUID', responses=r)

    def test_mixed_offsets(self):
        log, pub, responses, claims = scenario()
        u = claims['entries'][2]['uuid']
        e = responses[u][u]
        e['logIndex'] += 5
        claims['entries'][2]['log_index'] += 5
        e.pop('verification')
        signed = {k: e[k] for k in ('body', 'integratedTime', 'logID', 'logIndex')}
        _, fresh = log.entry(claims['entries'][2]['log_index'] - OFFSET - 5, claims['entries'][2]['log_index'] - OFFSET - 3)
        e['verification'] = fresh[u]['verification']
        e['verification']['signedEntryTimestamp'] = base64.b64encode(
            log.key.sign(V.canonical(signed), ec.ECDSA(hashes.SHA256()))).decode()
        self.key = log.key.public_key()
        self.refused('one global-to-shard index offset', responses=responses, log=log, claims=claims)

    def test_two_publisher_keys(self):
        log = FakeLog()
        claims = {'origin': ORIGIN, 'date_utc': '2026-12-06', 'entries': []}
        responses = {}
        for n in range(3):
            k = ec.generate_private_key(ec.SECP256R1())
            i = log.add(hashedrekord(k, f'b{n}'.encode()), T0 + n)
            claims['entries'].append({'log_index': i + OFFSET, 'uuid': None})
        for c in claims['entries']:
            u, rr = log.entry(c['log_index'] - OFFSET, len(log.leaves))
            c['uuid'] = u
            responses[u] = rr
        self.key = log.key.public_key()
        self.refused('different publisher keys', responses=responses, log=log, claims=claims)

    def test_wrong_date(self):
        claims = dict(self.claims, date_utc='2026-12-07')
        self.refused('not the claimed 2026-12-07', claims=claims)

    def test_bad_consistency_proof(self):
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, self.log, self.responses)
        rec = json.load(open(os.path.join(folder, 'fetch-record.json')))
        rel = sorted(r for r in rec['files'] if r.startswith('proofs/'))[0]
        p = json.load(open(os.path.join(folder, rel)))
        p['hashes'][-1] = '22' * 32
        raw = json.dumps(p).encode()
        open(os.path.join(folder, rel), 'wb').write(raw)
        rec['files'][rel] = hashlib.sha256(raw).hexdigest()
        open(os.path.join(folder, 'fetch-record.json'), 'w').write(json.dumps(rec))
        with self.assertRaises(V.Refused) as cm:
            V.check_folder(folder, self.claims, self.key)
        self.assertIn('consistency proof', str(cm.exception))

    def test_missing_consistency_proof(self):
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, self.log, self.responses)
        rec = json.load(open(os.path.join(folder, 'fetch-record.json')))
        for rel in [r for r in rec['files'] if r.startswith('proofs/')]:
            del rec['files'][rel]
        open(os.path.join(folder, 'fetch-record.json'), 'w').write(json.dumps(rec))
        with self.assertRaises(V.Refused) as cm:
            V.check_folder(folder, self.claims, self.key)
        self.assertIn('not fetched', str(cm.exception))

    def test_split_view(self):
        # today's head claims a different root for a size an entry checkpoint signed
        log2 = FakeLog()
        log2.key = self.log.key
        log2.log_id = self.log.log_id
        log2.leaves = list(self.log.leaves)
        log2.leaves[0] = b'forked'
        log2.times = list(self.log.times)
        u = self.claims['entries'][-1]['uuid']
        size = self.responses[u][u]['verification']['inclusionProof']['treeSize']
        forked_info = {'rootHash': mth(log2.leaves[:size]).hex(), 'treeSize': size, 'treeID': str(TREE_ID),
                       'signedTreeHead': log2.note(size), 'inactiveShards': []}
        self.refused('split view', extra={'log.json': forked_info})

    def test_edited_saved_file(self):
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, self.log, self.responses)
        open(os.path.join(folder, 'log.json'), 'ab').write(b' ')
        with self.assertRaises(V.Refused) as cm:
            V.check_folder(folder, self.claims, self.key)
        self.assertIn('SHA-256 differs', str(cm.exception))

    def test_path_escape_in_record(self):
        folder = tempfile.mkdtemp(dir=self.tmp)
        write_folder(folder, self.log, self.responses)
        rec = json.load(open(os.path.join(folder, 'fetch-record.json')))
        rec['files']['../../etc/passwd'] = '00' * 32
        open(os.path.join(folder, 'fetch-record.json'), 'w').write(json.dumps(rec))
        with self.assertRaises(V.Refused) as cm:
            V.check_folder(folder, self.claims, self.key)
        self.assertIn('unexpected file', str(cm.exception))

    def test_duplicate_json_keys(self):
        with self.assertRaises(V.Refused):
            V.strict_json(b'{"a":1,"a":2}', 'x')
        with self.assertRaises(V.Refused):
            V.strict_json(b'{"a":NaN}', 'x')


class EndToEnd(Base):
    """fetch + check over a local HTTP server, through main()."""

    def test_verify_command(self):
        log, responses = self.log, self.responses
        n = len(log.leaves)

        class Handler(http.server.BaseHTTPRequestHandler):
            fail = False

            def do_GET(self):
                if self.fail:
                    self.send_response(503)
                    self.end_headers()
                    return
                if self.path.startswith('/api/v1/log/entries/'):
                    u = self.path.rsplit('/', 1)[1]
                    body = responses.get(u)
                elif self.path == '/api/v1/log':
                    body = log.info()
                elif self.path.startswith('/api/v1/log/proof?'):
                    from urllib.parse import parse_qs, urlparse
                    q = parse_qs(urlparse(self.path).query)
                    body = log.consistency(int(q['firstSize'][0]), int(q['lastSize'][0]))
                else:
                    body = None
                raw = json.dumps(body).encode() if body is not None else b'{}'
                self.send_response(200 if body is not None else 404)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        old = {k: os.environ.get(k) for k in ('NO_PROXY', 'no_proxy')}
        os.environ['NO_PROXY'] = os.environ['no_proxy'] = '127.0.0.1,localhost'
        try:
            keyfile = os.path.join(self.tmp, 'log.pem')
            open(keyfile, 'wb').write(pem(log.key))
            claimsfile = os.path.join(self.tmp, 'claims.json')
            open(claimsfile, 'w').write(json.dumps(self.claims))
            out = os.path.join(self.tmp, 'fetched')
            url = f'http://127.0.0.1:{srv.server_port}'
            rc = V.main(['verify', out, '--claims', claimsfile, '--log-key', keyfile, '--url', url])
            self.assertEqual(rc, 0)
            rc = V.main(['check', out, '--claims', claimsfile, '--log-key', keyfile])
            self.assertEqual(rc, 0)
            # the built-in key is not this test log's key
            rc = V.main(['check', out, '--claims', claimsfile])
            self.assertEqual(rc, 1)
            # fetch refuses a non-empty folder
            rc = V.main(['fetch', out, '--claims', claimsfile, '--log-key', keyfile, '--url', url])
            self.assertEqual(rc, 1)
            # an entry the log does not have (404) is a refusal, not an outage
            gone = json.loads(json.dumps(self.claims))
            gone['entries'][2]['uuid'] = gone['entries'][2]['uuid'][:16] + '00' * 32
            open(claimsfile, 'w').write(json.dumps(gone))
            rc = V.main(['verify', os.path.join(self.tmp, 'gone'), '--claims', claimsfile, '--log-key', keyfile, '--url', url])
            self.assertEqual(rc, 1)
            # a server error is an outage: nothing verified, exit 2
            Handler.fail = True
            open(claimsfile, 'w').write(json.dumps(self.claims))
            rc = V.main(['verify', os.path.join(self.tmp, 'down'), '--claims', claimsfile, '--log-key', keyfile, '--url', url])
            self.assertEqual(rc, 2)
        finally:
            srv.shutdown()
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class Pins(unittest.TestCase):
    def test_builtin_key_matches_log_id(self):
        key = V.load_key(None)
        self.assertEqual(hashlib.sha256(V.der(key)).hexdigest(), V.PINNED_LOG_ID)

    def test_run4_claims_are_well_formed(self):
        c = json.load(open(os.path.join(HERE, 'run4-claims.json')))
        log = V.Log(V.load_key(None), c['origin'])
        self.assertEqual(len(c['entries']), 5)
        for e in c['entries']:
            self.assertRegex(e['uuid'], '^[0-9a-f]{80}$')
            self.assertEqual(e['uuid'][:16], log.tree_hex)
        idx = [e['log_index'] for e in c['entries']]
        self.assertEqual(idx, sorted(idx))
        for e in c['entries']:
            day = datetime.datetime.fromtimestamp(e['integrated_time'], datetime.timezone.utc).date().isoformat()
            self.assertEqual(day, c['date_utc'])


if __name__ == '__main__':
    unittest.main()
