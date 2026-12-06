"""Offline stand-in for rekor.sigstore.dev's v1 API, for testing the live
harness's evidence. Not the public service: a real RFC 6962 tree with real
ECDSA signatures, sharded 80-character UUIDs and global log indexes like
Rekor's, and other "users" appending entries between ours.

Run as a script, it plays the workflow: it writes the preflight's files into
an archive directory, runs gie.live_rekor04 against this fake in this
process, and exits. Tests then inspect what survived the process.

    python tests/live_fake.py ARCHIVE_DIR [ok | raise-after-post N | kill-after-post N | fsync-fail-preimage N]
"""
import contextlib, errno, io, json, os, stat, sys, time, urllib.error, urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from gie.kernel import canonical
from gie.rekor import leaf, sha, b64, der, pem
from test_transparency import tree, path

TREE_ID = 123
ORIGIN = f'fixture.example - {TREE_ID}'
SIGNER = 'fixture.example'
GLOBAL_OFFSET = 4000
PREFILL = 20


# RFC 6962 SUBPROOF generator (same construction as tests/test_distributed.py).
def subproof(m, xs, complete=True):
    n = len(xs)
    if m == n:
        return [] if complete else [tree(xs).hex()]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return subproof(m, xs[:k], complete) + [tree(xs[k:]).hex()]
    return subproof(m - k, xs[k:], False) + [tree(xs[:k]).hex()]


class Response:
    def __init__(self, status, body):
        self.status, self.body = status, io.BytesIO(body)
    def read(self, *args):
        return self.body.read(*args)
    def close(self):
        pass
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False


class FakeRekor:
    def __init__(self, log_key=None):
        self.key = log_key or ec.generate_private_key(ec.SECP256R1())
        self.lid = sha(der(self.key.public_key()))
        self.leaves = [b'other user %d' % i for i in range(PREFILL)]
        self.times = [int(time.time())] * PREFILL
        self.posts = 0
        self.on_post = None     # called with the post count after Rekor has accepted the entry
        self.consistency_requests = []

    def head(self, size=None):
        size = size or len(self.leaves)
        return size, tree(self.leaves[:size])

    def note(self, size, root):
        text = f'{ORIGIN}\n{size}\n{b64(root)}\n'
        sig = b64(self.lid[:4] + self.key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))
        return text + '\n— ' + SIGNER + ' ' + sig + '\n'

    def uuid(self, i):
        return '%016x' % TREE_ID + leaf(self.leaves[i]).hex()

    def entry(self, i):
        size, root = self.head()
        e = {'body': b64(self.leaves[i]), 'integratedTime': self.times[i], 'logID': self.lid.hex(), 'logIndex': GLOBAL_OFFSET + i}
        e['verification'] = {
            'signedEntryTimestamp': b64(self.key.sign(canonical(e), ec.ECDSA(hashes.SHA256()))),
            'inclusionProof': {'checkpoint': self.note(size, root), 'hashes': path(self.leaves, i), 'logIndex': i,
                               'rootHash': root.hex(), 'treeSize': size}}
        return e

    def log_info(self):
        size, root = self.head()
        return {'rootHash': root.hex(), 'signedTreeHead': self.note(size, root), 'treeID': str(TREE_ID),
                'treeSize': size, 'inactiveShards': []}

    @staticmethod
    def json(status, obj):
        return Response(status, json.dumps(obj, separators=(',', ':')).encode() + b'\n')

    def missing(self, url):
        return urllib.error.HTTPError(url, 404, 'Not Found', {}, io.BytesIO(b'{"code":404,"message":"not found"}'))

    def open(self, request, timeout=None):
        url = request.full_url
        u = urllib.parse.urlsplit(url)
        if u.scheme != 'https' or u.netloc != 'rekor.sigstore.dev':
            raise AssertionError('the harness tried to reach ' + url)
        method = request.get_method()
        if method == 'POST' and u.path == '/api/v1/log/entries':
            data = bytes(request.data)
            self.leaves.append(b'other user before post %d' % self.posts)   # someone else's entry
            self.times.append(int(time.time()))
            if data not in self.leaves:
                self.leaves.append(data)
                self.times.append(int(time.time()))
            self.posts += 1
            if self.on_post:
                self.on_post(self.posts)
            i = self.leaves.index(data)
            return self.json(201, {self.uuid(i): self.entry(i)})
        if method == 'GET' and u.path.startswith('/api/v1/log/entries/'):
            self.leaves.append(b'other user before get %d' % len(self.leaves))   # the public log keeps growing
            self.times.append(int(time.time()))
            uid = u.path.rsplit('/', 1)[1]
            for i, body in enumerate(self.leaves):
                if leaf(body).hex() == uid[-64:]:
                    return self.json(200, {uid: self.entry(i)})
            raise self.missing(url)
        if method == 'GET' and u.path == '/api/v1/log/proof':
            q = dict(urllib.parse.parse_qsl(u.query))
            m, n = int(q['firstSize']), int(q['lastSize'])
            if q.get('treeID') != str(TREE_ID) or not 1 <= m <= n <= len(self.leaves):
                raise urllib.error.HTTPError(url, 400, 'Bad Request', {}, io.BytesIO(b'{}'))
            self.consistency_requests.append((m, n))
            size, root = self.head(n)
            return self.json(200, {'checkpoint': self.note(size, root), 'hashes': subproof(m, self.leaves[:n]) if m != n else [],
                                   'rootHash': root.hex()})
        raise self.missing(url)


def key_pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def preflight(archive, fake):
    """Write what the workflow's pins step writes, from the fake's current head."""
    archive.mkdir(parents=True, exist_ok=True)
    info = fake.log_info()
    (archive / 'served-public-key.txt').write_bytes(key_pem(fake.key))
    (archive / 'log-info.json').write_bytes(json.dumps(info).encode() + b'\n')
    (archive / 'rekor.pem').write_bytes(key_pem(fake.key))
    (archive / 'pins.json').write_text(json.dumps({
        'log_id': fake.lid.hex(), 'origin': ORIGIN, 'signer': SIGNER, 'tree_size': info['treeSize'],
        'root': info['rootHash'], 'key_source': 'test fixture key generated by tests/live_fake.py'}, indent=2) + '\n')
    (archive / 'preflight.json').write_text(json.dumps({'status': 'passed', 'steps': []}, indent=2) + '\n')
    return info


def play(archive, mode='ok', count=0, fake=None):
    """Run the live harness against the fake, as the workflow's live step would."""
    from gie import live_rekor04
    archive = Path(archive)
    fake = fake or FakeRekor()
    info = preflight(archive, fake)
    if mode == 'raise-after-post':
        def on_post(n):
            if n == count:
                raise RuntimeError('simulated failure after Rekor accepted post %d' % n)
        fake.on_post = on_post
    elif mode == 'fsync-fail-preimage':
        # The disk refuses to make the count-th preimage durable (its directory fsync fails).
        real, target, seen = os.fsync, archive / 'evidence' / 'preimages', [0]
        def fsync(fd):
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode) and target.exists() and os.path.samestat(st, os.stat(target)):
                seen[0] += 1
                if seen[0] == count:
                    raise OSError(errno.EIO, 'injected fsync failure')
            return real(fd)
        os.fsync = fsync
    elif mode == 'kill-after-post':
        def on_post(n):
            if n == count:
                os._exit(9)     # no finally blocks, no flushing: the process is simply gone
        fake.on_post = on_post
    args = live_rekor04.parse(['--log-key', str(archive / 'rekor.pem'), '--origin', ORIGIN, '--signer', SIGNER, '--publish',
                               '--evidence', str(archive / 'evidence'), '--start-size', str(info['treeSize']),
                               '--start-root', info['rootHash']])
    with open(archive / 'live-rekor-output.txt', 'w', encoding='utf-8') as out, contextlib.redirect_stdout(out):
        live_rekor04.run(args, opener=fake)
    return fake


if __name__ == '__main__':
    target, mode = Path(sys.argv[1]), (sys.argv[2] if len(sys.argv) > 2 else 'ok')
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    key = ec.generate_private_key(ec.SECP256R1())
    target.parent.mkdir(parents=True, exist_ok=True)
    # The trust anchor an outsider would hold, kept outside the archive.
    (target.parent / 'fixture-log-key.pem').write_bytes(key_pem(key))
    play(target, mode, count, FakeRekor(key))
