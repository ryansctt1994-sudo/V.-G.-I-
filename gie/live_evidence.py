"""Evidence retention for the opt-in live Rekor test (gie.live_rekor04).

Rekor stores only a hash, a signature and a public key. Without the bytes that
were hashed, nobody can check what a published entry commits to. This module
keeps those bytes, and the proofs the run checked, outside the run's
temporary directory, as the run happens:

  publisher.pem                 the run's throwaway publisher public key
  trust.json                    root public key and the root-signed trust configs
  preimages/NNNN.json           each batch's exact canonical bytes (the SHA-256 preimage)
  bodies/NNNN.json              each exact hashedrekord body prepared for Rekor
  entries/NNNN.json             Rekor's response, byte for byte, to the final fetch
                                (chain.json names its global log_index and its
                                shard-local leaf_index separately)
  consistency/A-B.json          Rekor's consistency proof response from size A to size B
  transcript/index.jsonl        one line per exchange with Rekor during the run
  transcript/NNNNN.req, .res    the exact request and response bytes of each exchange
  chain.json                    index of the above; status "complete" or "incomplete"

Each file is written under a temporary name, fsynced and renamed, and then its
directory is fsynced, so a file that exists is whole. If any of those steps
fails the write raises, and the run stops: a preimage is written this way
before its batch is posted, so a batch whose preimage could not be kept is
never published.

What that buys, and what it does not:
  - process exit: every file written before the process dies is complete on
    disk (TESTED by killing the process right after a post);
  - host crash or power loss: kept only as far as the filesystem and disk
    honour fsync, which this code cannot check (not tested). On a GitHub
    runner the machine is discarded after the job anyway, so the evidence
    outlives the job only through the artifact upload.
No private key is ever written.
"""
import hashlib, json, os, re, time, urllib.error, urllib.parse
from pathlib import Path
from .kernel import canonical, need, Denied

FORMAT = 'gie-live-rekor-evidence/1'
FILE_LIMIT = 1 << 20
SUBDIRS = ('preimages', 'bodies', 'entries', 'consistency', 'transcript')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Evidence:
    def __init__(self, root):
        self.root = Path(root)
        need(not self.root.is_symlink(), 'evidence directory must not be a symlink')
        if self.root.exists():
            need(self.root.is_dir() and not any(self.root.iterdir()), 'evidence directory must be new or empty')
        self.root.mkdir(parents=True, exist_ok=True)
        for d in SUBDIRS:
            (self.root / d).mkdir()
        self.exchanges = 0
        self.last = {}
        self.items = {}
        self.links = []
        self.start = None

    # Files -----------------------------------------------------------------
    def write(self, rel, data):
        need(type(data) is bytes and len(data) <= FILE_LIMIT, 'evidence file too large: ' + rel)
        path = self.root / rel
        need(not path.exists(), 'evidence file already written: ' + rel)
        tmp = path.with_name(path.name + '.part')
        try:
            with open(tmp, 'xb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except OSError as e:
            raise Denied('evidence could not be written: %s (%s: %s)' % (rel, type(e).__name__, e)) from None
        self.sync(path.parent)
        return sha256(data)

    def keep(self, rel, data):
        """Write once. Offering the same bytes again is fine; different bytes never are."""
        path = self.root / rel
        if path.exists():
            need(path.read_bytes() == data, 'evidence changed after it was written: ' + rel)
            return sha256(data)
        return self.write(rel, data)

    def append_index(self, record):
        line = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'
        path = self.root / 'transcript' / 'index.jsonl'
        created = not path.exists()
        with open(path, 'ab') as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        if created:
            self.sync(path.parent)

    @staticmethod
    def sync(directory):
        """fsync a directory so a rename or new file in it is recorded. Failure is fatal."""
        try:
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as e:
            raise Denied('evidence could not be made durable (%s: %s)' % (type(e).__name__, e)) from None

    # What the run hands over -------------------------------------------------
    def public_material(self, publisher_pem, root_public, local, cfg):
        need('PRIVATE' not in publisher_pem, 'refusing to keep private key material')
        self.keep('publisher.pem', publisher_pem.encode('ascii'))
        trust = {'root_public': root_public, 'v02_trust': local, 'v04_trust': cfg}
        self.keep('trust.json', canonical(trust))

    def set_start(self, size, root):
        need(type(size) is int and size >= 1 and type(root) is str and re.fullmatch('[0-9a-f]{64}', root) is not None,
             'invalid starting tree head')
        self.start = {'size': size, 'root': root}

    def preimage(self, batch):
        need(type(batch) is dict and type(batch.get('payload')) is dict, 'invalid batch')
        seq = batch['payload'].get('seq')
        need(type(seq) is int and 1 <= seq <= 9999, 'invalid batch sequence')
        data = canonical(batch)
        digest = self.keep(f'preimages/{seq:04d}.json', data)
        self.items.setdefault(seq, {'seq': seq})
        self.items[seq].update(preimage=f'preimages/{seq:04d}.json', preimage_sha256=digest)

    def bodies(self, publisher_db):
        """Copy the exact prepared bodies out of the publisher's durable cache."""
        for batch_text, body_text, uid in publisher_db.execute('SELECT batch,body,uuid FROM posts'):
            batch = json.loads(batch_text)
            seq = batch['payload']['seq']
            preimage = batch_text.encode('ascii')
            need(canonical(batch) == preimage, 'publisher cache holds a non-canonical batch')
            self.preimage(batch)
            body = body_text.encode('ascii')
            need(json.loads(body)['spec']['data']['hash']['value'] == sha256(preimage), 'prepared body does not commit to its batch')
            digest = self.keep(f'bodies/{seq:04d}.json', body)
            self.items[seq].update(body=f'bodies/{seq:04d}.json', body_sha256=digest)

    def entry(self, seq, raw, meta):
        """Keep Rekor's verified entry response. log_index is Rekor's global
        index (across shards); leaf_index is the shard-local Merkle position
        its inclusion proof uses. Both are kept, under their own names."""
        need(seq in self.items, 'entry for a batch that was never kept')
        top = json.loads(raw)
        need(type(top) is dict and len(top) == 1, 'entry response is not one entry')
        (_, e), = top.items()
        leaf_index = e['verification']['inclusionProof']['logIndex']
        need(type(leaf_index) is int and 0 <= leaf_index < meta['size'] and leaf_index <= meta['index'],
             'invalid shard-local leaf index')
        digest = self.keep(f'entries/{seq:04d}.json', raw)
        self.items[seq].update(entry=f'entries/{seq:04d}.json', entry_sha256=digest, uuid=meta['uuid'],
                               log_index=meta['index'], leaf_index=leaf_index, integrated_time=meta['integrated_time'],
                               tree_size=meta['size'], root=meta['root'])

    def link(self, a, b, raw):
        rel = f'consistency/{a["size"]}-{b["size"]}.json'
        digest = self.keep(rel, raw)
        self.links.append({'from': a, 'to': b, 'proof': rel, 'proof_sha256': digest})

    def finish(self, status, **extra):
        chain = {'format': FORMAT, 'status': status, 'start': self.start,
                 'items': [self.items[s] for s in sorted(self.items)], 'consistency': self.links,
                 'publisher_key': 'publisher.pem', 'trust': 'trust.json',
                 'transcript': 'transcript/index.jsonl', 'exchanges': self.exchanges, **extra}
        self.write('chain.json', json.dumps(chain, indent=2, sort_keys=True).encode('ascii') + b'\n')

    # Transcript ------------------------------------------------------------
    def recorder(self, inner):
        return Recorder(inner, self)

    def last_response(self, method, path):
        need((method, path) in self.last, 'no recorded response for ' + method + ' ' + path)
        return self.last[(method, path)]


class Recorder:
    """Wraps a urllib opener and keeps every exchange byte for byte."""
    def __init__(self, inner, evidence):
        self.inner, self.ev = inner, evidence

    def open(self, request, timeout=None):
        ev = self.ev
        ev.exchanges += 1
        n = ev.exchanges
        need(n <= 99999, 'too many Rekor exchanges to keep')
        parts = urllib.parse.urlsplit(request.full_url)
        path = parts.path + ('?' + parts.query if parts.query else '')
        method = request.get_method()
        record = {'n': n, 'method': method, 'path': path, 'time': int(time.time()),
                  'request': None, 'request_sha256': None, 'status': None, 'response': None, 'response_sha256': None}
        if request.data is not None:
            data = bytes(request.data)
            record['request'] = f'transcript/{n:05d}.req'
            record['request_sha256'] = ev.write(record['request'], data)
        try:
            response = self.inner.open(request, timeout=timeout)
        except urllib.error.HTTPError as e:
            record['status'] = e.code
            ev.append_index(record)
            raise
        except BaseException as e:
            record['error'] = type(e).__name__
            ev.append_index(record)
            raise
        return Recorded(response, ev, record)


class Recorded:
    def __init__(self, response, evidence, record):
        self.response, self.ev, self.record, self.chunks = response, evidence, record, []

    @property
    def status(self):
        return getattr(self.response, 'status', None)

    def read(self, *args):
        data = self.response.read(*args)
        self.chunks.append(data)
        return data

    def __enter__(self):
        self.response.__enter__()
        return self

    def __exit__(self, *exc):
        try:
            data = b''.join(self.chunks)
            r = self.record
            r['status'] = self.status
            r['response'] = f'transcript/{r["n"]:05d}.res'
            r['response_sha256'] = self.ev.write(r['response'], data)
            self.ev.append_index(r)
            self.ev.last[(r['method'], r['path'])] = data
        except BaseException:
            # A response that could not be kept fails the run; close it first.
            self.response.__exit__(*exc)
            raise
        return self.response.__exit__(*exc)

    def close(self):
        self.response.close()
