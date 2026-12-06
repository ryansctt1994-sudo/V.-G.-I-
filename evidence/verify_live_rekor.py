#!/usr/bin/env python3
"""Offline verifier for a GIE live Rekor evidence archive.

    python -I verify_live_rekor.py check ARCHIVE_DIR [--log-key FILE.pem] [--origin ORIGIN]
    python -I verify_live_rekor.py seal  ARCHIVE_DIR [--log-key FILE.pem] [--origin ORIGIN]

ARCHIVE_DIR is the unzipped artifact of a "Live Rekor test (publish)" run.
check verifies the SHA-256 manifest and then everything below. seal (used by
the workflow before upload) runs the same checks on an unsealed archive and
only then writes the manifest, SHA256SUMS, which is the archive's only
"verified" marker. If sealing fails at any point, no SHA256SUMS is left
behind; SEAL-REFUSED.txt records why, and every other file stays as it was,
for diagnosis. An archive holding SEAL-REFUSED.txt is always refused.

Mandatory evidence is what the conclusions rest on: the signed tree head read
before publishing, each preimage, body and Rekor entry (with its signed
checkpoint), and the consistency proofs linking those signed heads. Every
piece must verify, or the archive is refused. The transcript is
supplementary: it accounts for every exchange, and any proof in it between
two signed heads must verify, but a proof involving a tree head that no
signed checkpoint in the archive authenticates is listed as unverified and
nothing relies on it.

What it checks, from the archive alone, with no network:
  - every file is a regular file with an expected name and size, and no file
    holds private key material or a GitHub token;
  - the Rekor log key is the pinned one (Sigstore's, or --log-key), and it
    signed the tree head read before publishing; the shard is the one named
    in pins.json, or the one given with --origin;
  - each preimage hashes to the value in its hashedrekord body, and the
    throwaway publisher key signed it;
  - each Rekor entry carries exactly that body, a valid signed entry
    timestamp, an inclusion proof to a root, and a checkpoint for that root
    signed by the log key;
  - the inclusion proof uses the shard-local leaf index, and every entry's
    global log index is that leaf index plus one and the same offset;
  - consistency proofs link the starting tree head to every later head;
  - each preimage is a GIE batch signed by the kernel key named in the
    root-signed trust config, and the batches chain by hash;
  - every exchange in the transcript is accounted for, and every entry and
    proof Rekor returned in it verifies.

It does not ask Rekor whether it still serves these entries, and it cannot
say who held the throwaway keys. README.md next to this file covers both.

Needs Python 3.10 or later and the cryptography package. It imports nothing
from this repository, so it can be copied and run on its own.
"""
import argparse, base64, hashlib, json, os, re, stat, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

# rekor.sigstore.dev (Rekor v1) log key, as pinned in .github/workflows/gie-live-rekor.yml.
SIGSTORE_REKOR_KEY_B64 = ('MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGt'
                          'ks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==')

FORMAT = 'gie-live-rekor-evidence/1'
MANIFEST = 'SHA256SUMS'
FILE_LIMIT = 1 << 20
TOTAL_LIMIT = 64 << 20
FILE_COUNT = 20000
PROOF_LIMIT = 64
REFUSAL = 'SEAL-REFUSED.txt'
# Never in an archive: private keys, and GitHub tokens (same pattern as .github/scripts/evidence_pr.py).
SECRET = re.compile(rb'PRIVATE KEY|\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})')
TOP_FILES = ('preflight.json', 'served-public-key.txt', 'log-info.json', 'rekor.pem', 'pins.json', 'live-rekor-output.txt')
EVIDENCE_DIRS = ('evidence', 'evidence/preimages', 'evidence/bodies', 'evidence/entries', 'evidence/consistency', 'evidence/transcript')
NAME = re.compile(r'(preflight\.json|served-public-key\.txt|log-info\.json|rekor\.pem|pins\.json|live-rekor-output\.txt|SHA256SUMS'
                  r'|SEAL-REFUSED\.txt|evidence/(chain\.json|publisher\.pem|trust\.json)'
                  r'|evidence/(preimages|bodies|entries)/[0-9]{4}\.json'
                  r'|evidence/consistency/[1-9][0-9]{0,18}-[1-9][0-9]{0,18}\.json'
                  r'|evidence/transcript/(index\.jsonl|[0-9]{5}\.(req|res)))')


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


# Primitives -----------------------------------------------------------------
def sha(data):
    return hashlib.sha256(data).digest()


def leaf(data):
    return sha(b'\x00' + data)


def node(left, right):
    return sha(b'\x01' + left + right)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def strict_json(data, what):
    def pairs(items):
        keys = [k for k, _ in items]
        need(len(keys) == len(set(keys)), what + ': duplicate JSON key')
        return dict(items)

    def constant(name):
        raise Refused(what + ': non-finite number')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused(what + ': not UTF-8') from None
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        raise Refused(what + ': not valid JSON') from None


def exact_keys(obj, keys, what):
    need(isinstance(obj, dict) and set(obj) == set(keys.split()), what + ': unexpected or missing fields')
    return obj


def b64(value, what):
    need(isinstance(value, str), what + ': not a base64 string')
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        raise Refused(what + ': invalid base64') from None


def hexhash(value, what):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None, what + ': not a SHA-256 hex digest')
    return bytes.fromhex(value)


def p256(pem_bytes, what):
    try:
        key = serialization.load_pem_public_key(pem_bytes)
    except Exception:
        raise Refused(what + ': not a PEM public key') from None
    need(isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1), what + ': not an ECDSA P-256 key')
    return key


def der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def ecdsa_ok(key, signature, message):
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def is_int(value, low=0):
    return type(value) is int and low <= value < 2 ** 63


# RFC 9162 section 2.1.3.2: verify an inclusion proof.
def inclusion_root(leaf_hash, index, size, proof, what):
    need(is_int(index) and is_int(size, 1) and index < size, what + ': leaf index outside the tree')
    need(isinstance(proof, list) and len(proof) <= PROOF_LIMIT, what + ': invalid inclusion proof')
    fn, sn, r = index, size - 1, leaf_hash
    for value in proof:
        p = hexhash(value, what + ' inclusion proof')
        need(sn != 0, what + ': inclusion proof too long')
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    need(sn == 0, what + ': inclusion proof too short')
    return r


# RFC 9162 section 2.1.4.2: verify a consistency proof.
def consistent(first, second, first_hash, second_hash, proof, what):
    need(is_int(first, 1) and is_int(second, 1) and first <= second, what + ': tree size regression')
    need(isinstance(proof, list) and len(proof) <= PROOF_LIMIT, what + ': invalid consistency proof')
    path = [hexhash(v, what + ' consistency proof') for v in proof]
    if first == second:
        need(not path and first_hash == second_hash, what + ': same size, different roots (split view)')
        return
    if first & (first - 1) == 0:
        path = [first_hash] + path
    need(bool(path), what + ': empty consistency proof')
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        need(sn != 0, what + ': consistency proof too long')
        if fn & 1 or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    need(sn == 0 and fr == first_hash and sr == second_hash, what + ': tree heads are not consistent')


# Archive --------------------------------------------------------------------
def inventory(root):
    root = Path(root)
    need(root.is_dir(), 'archive directory not found: ' + str(root))
    files, total = {}, 0
    for dirpath, dirnames, filenames in os.walk(root):
        for name in sorted(dirnames + filenames):
            full = os.path.join(dirpath, name)
            rel = Path(full).relative_to(root).as_posix()
            mode = os.lstat(full).st_mode
            need(not stat.S_ISLNK(mode), 'symbolic link in the archive: ' + rel)
            if stat.S_ISDIR(mode):
                need(rel in EVIDENCE_DIRS, 'unexpected directory in the archive: ' + rel)
                continue
            need(stat.S_ISREG(mode), 'not a regular file: ' + rel)
            need(NAME.fullmatch(rel) is not None, 'unexpected file in the archive: ' + rel)
            size = os.lstat(full).st_size
            need(size <= FILE_LIMIT, 'file too large: ' + rel)
            total += size
            need(total <= TOTAL_LIMIT and len(files) < FILE_COUNT, 'archive too large')
            with open(full, 'rb') as f:
                data = f.read(FILE_LIMIT + 1)
            need(len(data) == size, 'file changed while it was read: ' + rel)
            files[rel] = data
    return files


def manifest_text(files):
    return ''.join(f'{hashlib.sha256(files[n]).hexdigest()}  {n}\n' for n in sorted(files) if n != MANIFEST).encode('ascii')


def check_manifest(files):
    need(MANIFEST in files, 'no SHA256SUMS: the archive was never sealed (the run did not finish its evidence checks)')
    listed = {}
    for line in files[MANIFEST].decode('ascii', 'replace').splitlines():
        m = re.fullmatch(r'([0-9a-f]{64})  (\S+)', line)
        need(m is not None, 'SHA256SUMS: malformed line')
        need(m.group(2) not in listed and m.group(2) != MANIFEST, 'SHA256SUMS: repeated or self-listed name')
        listed[m.group(2)] = m.group(1)
    present = set(files) - {MANIFEST}
    need(set(listed) == present, 'SHA256SUMS does not list exactly the files present (missing: %s, extra: %s)'
         % (sorted(set(listed) - present)[:5], sorted(present - set(listed))[:5]))
    for name, digest in listed.items():
        need(hashlib.sha256(files[name]).hexdigest() == digest, 'SHA256SUMS mismatch: ' + name)
    return len(listed)


# Checkpoints and entries ------------------------------------------------------
class Log:
    def __init__(self, key, origin, signer):
        self.key, self.origin, self.signer = key, origin, signer
        self.log_id = sha(der(key))
        self.tree_id = origin.rsplit(' - ', 1)[1]
        self.heads = {}
        self.offset = None

    def note(self, text, what):
        """Verify a signed checkpoint note; return (size, root)."""
        need(isinstance(text, str) and '\n\n' in text, what + ': not a signed note')
        body, sigs = text.rsplit('\n\n', 1)
        body += '\n'
        fields = body.splitlines()
        need(len(fields) >= 3 and fields[0] == self.origin, what + ': checkpoint origin is not the pinned shard')
        need(re.fullmatch('[1-9][0-9]{0,18}', fields[1]) is not None, what + ': bad checkpoint size')
        size, root = int(fields[1]), b64(fields[2], what + ' checkpoint root')
        need(len(root) == 32, what + ': bad checkpoint root')
        valid = False
        for line in sigs.splitlines():
            parts = line.split(' ')
            if len(parts) != 3 or parts[0] != '—' or parts[1] != self.signer:
                continue
            blob = b64(parts[2], what + ' checkpoint signature')
            if blob[:4] == self.log_id[:4]:
                need(ecdsa_ok(self.key, blob[4:], body.encode('utf-8')), what + ': checkpoint signature does not verify')
                valid = True
        need(valid, what + ': checkpoint carries no signature from the pinned log key')
        return self.head(size, root, what)

    def head(self, size, root, what):
        known = self.heads.setdefault(size, root)
        need(known == root, what + ': two different roots for tree size %d (split view)' % size)
        return size, root

    def entry(self, raw, what, uid=None):
        """Verify one Rekor entry response; return (uuid, body bytes, entry fields)."""
        top = strict_json(raw, what)
        need(isinstance(top, dict) and len(top) == 1, what + ': expected exactly one entry')
        (key, e), = top.items()
        need(uid is None or key == uid, what + ': entry UUID differs from the one recorded')
        need(isinstance(key, str) and re.fullmatch('[0-9a-f]{64}|[0-9a-f]{80}', key) is not None, what + ': bad entry UUID')
        exact_keys(e, 'body integratedTime logID logIndex verification', what)
        exact_keys(e['verification'], 'inclusionProof signedEntryTimestamp', what + ' verification')
        p = exact_keys(e['verification']['inclusionProof'], 'checkpoint hashes logIndex rootHash treeSize', what + ' inclusion proof')
        body = b64(e['body'], what + ' body')
        need(e['logID'] == self.log_id.hex(), what + ': entry is from a different log')
        need(is_int(e['logIndex']) and is_int(e['integratedTime'], 1), what + ': bad entry metadata')
        need(key.endswith(leaf(body).hex()), what + ': UUID does not end with the leaf hash of the body')
        if len(key) == 80:
            need(key[:16] == '%016x' % int(self.tree_id), what + ': UUID shard prefix is not the pinned shard')
        signed = {k: e[k] for k in ('body', 'integratedTime', 'logID', 'logIndex')}
        need(ecdsa_ok(self.key, b64(e['verification']['signedEntryTimestamp'], what + ' SET'), canonical(signed)),
             what + ': signed entry timestamp does not verify')
        root = inclusion_root(leaf(body), p['logIndex'], p['treeSize'], p['hashes'], what)
        need(root == hexhash(p['rootHash'], what + ' root'), what + ': inclusion proof does not reach the stated root')
        size, signed_root = self.note(p['checkpoint'], what)
        need(size == p['treeSize'] and signed_root == root, what + ': checkpoint is for a different tree head')
        self.coordinates(e['logIndex'], p['logIndex'], what)
        return key, body, e

    def coordinates(self, global_index, leaf_index, what):
        """Rekor numbers entries globally across shards; Merkle proofs use the
        shard-local leaf index. Within one shard the two differ by the same
        offset (the entries in earlier shards) for every entry."""
        need(is_int(global_index) and is_int(leaf_index) and global_index >= leaf_index,
             what + ': global log index is below the shard-local leaf index')
        offset = global_index - leaf_index
        need(self.offset is None or offset == self.offset,
             what + ': global log index minus shard-local leaf index differs from the other entries (%d, not %d)'
             % (offset, self.offset if self.offset is not None else -1))
        self.offset = offset


# GIE batches ----------------------------------------------------------------
def gie_verify(envelope, principal, public_hex, kind, what):
    exact_keys(envelope, 'principal kind payload signature', what)
    need(envelope['principal'] == principal and envelope['kind'] == kind, what + ': wrong signer or message type')
    need(isinstance(public_hex, str) and re.fullmatch('[0-9a-f]{64}', public_hex) is not None, what + ': bad public key')
    need(isinstance(envelope['signature'], str) and re.fullmatch('[0-9a-f]{128}', envelope['signature']) is not None, what + ': bad signature')
    message = b'GIE-v0.1\x00' + canonical({k: envelope[k] for k in ('principal', 'kind', 'payload')})
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(bytes.fromhex(envelope['signature']), message)
    except Exception:
        raise Refused(what + ': signature does not verify') from None
    return envelope['payload']


def batch_root(items):
    if len(items) == 1:
        return leaf(canonical(items[0]))
    k = 1 << ((len(items) - 1).bit_length() - 1)
    return node(batch_root(items[:k]), batch_root(items[k:]))


# The checks -----------------------------------------------------------------
def examine(files, log_key, require_manifest, origin=None):
    report = {}
    if REFUSAL in files:
        reason = files[REFUSAL].decode('utf-8', 'replace').splitlines()[:1]
        reason = reason[0].removeprefix('REFUSED: ') if reason else '(no reason recorded)'
        raise Refused('the archive was refused when it was sealed: ' + reason)
    for name in TOP_FILES + ('evidence/chain.json', 'evidence/publisher.pem', 'evidence/trust.json', 'evidence/transcript/index.jsonl'):
        need(name in files, 'required file missing: ' + name)
    for name, data in files.items():
        need(SECRET.search(data) is None, 'private key material or credential in ' + name)
    if require_manifest:
        report['manifest_files'] = check_manifest(files)
    else:
        need(MANIFEST not in files, 'archive is already sealed')

    # Pinned log and the tree head read before publishing.
    archive_key = p256(files['rekor.pem'], 'rekor.pem')
    need(der(archive_key) == der(log_key), 'rekor.pem is not the pinned Rekor log key')
    pins = exact_keys(strict_json(files['pins.json'], 'pins.json'), 'log_id origin signer tree_size root key_source', 'pins.json')
    need(isinstance(pins['origin'], str) and re.fullmatch(r'(\S+) - ([0-9]{1,19})', pins['origin']) is not None, 'pins.json: bad origin')
    need(pins['signer'] == pins['origin'].rsplit(' - ', 1)[0], 'pins.json: signer does not match the origin')
    need(isinstance(pins['key_source'], str) and pins['key_source'].strip() != '', 'pins.json: no key source')
    need(origin is None or pins['origin'] == origin, 'pins.json: the shard is %r, not the one given with --origin' % pins['origin'])
    log = Log(log_key, pins['origin'], pins['signer'])
    need(pins['log_id'] == log.log_id.hex(), 'pins.json: log ID is not the hash of the pinned key')
    info = strict_json(files['log-info.json'], 'log-info.json')
    need(isinstance(info, dict) and str(info.get('treeID')) == log.tree_id, 'log-info.json: different shard')
    start = log.note(info.get('signedTreeHead'), 'log-info.json signed tree head')
    need(info.get('treeSize') == start[0] and pins['tree_size'] == start[0] and pins['root'] == start[1].hex(),
         'pins.json and log-info.json describe different tree heads')
    report['start'] = {'size': start[0], 'root': start[1].hex()}
    report['log'] = {'log_id': log.log_id.hex(), 'origin': pins['origin'], 'tree_id': log.tree_id,
                     'shard_pinned_by': 'the checker (--origin)' if origin is not None else 'pins.json in the archive'}

    publisher = p256(files['evidence/publisher.pem'], 'publisher.pem')
    need(der(publisher) != der(log_key), 'publisher key is the log key')

    # Root-signed trust config: binds the kernel, log and publisher keys.
    trust_raw = files['evidence/trust.json']
    trust = exact_keys(strict_json(trust_raw, 'trust.json'), 'root_public v02_trust v04_trust', 'trust.json')
    need(canonical(trust) == trust_raw, 'trust.json is not in canonical form')
    v02 = gie_verify(trust['v02_trust'], 'root', trust['root_public'], 'v02_trust', 'trust.json v02_trust')
    cfg = gie_verify(trust['v04_trust'], 'root', trust['root_public'], 'v04_trust', 'trust.json v04_trust')
    exact_keys(cfg, 'domain policy kernel_public local monitors quorum proof max_age ownership', 'trust.json v04_trust')
    need(isinstance(v02, dict) and v02.get('domain') == cfg['domain'] and v02.get('policy') == cfg['policy'], 'trust configs disagree on scope')
    need(cfg['local'] == 'sha256:' + sha(canonical(trust['v02_trust'])).hex(), 'v04_trust does not commit to v02_trust')
    proof = exact_keys(cfg['proof'], 'log_public publisher_public origin signer', 'trust.json proof')
    need(der(p256(proof['log_public'].encode('ascii'), 'trust.json log key')) == der(log_key), 'trust config names a different log key')
    need(der(p256(proof['publisher_public'].encode('ascii'), 'trust.json publisher key')) == der(publisher),
         'trust config names a different publisher key')
    need(proof['origin'] == pins['origin'] and proof['signer'] == pins['signer'], 'trust config names a different shard')

    # The chain index.
    chain = strict_json(files['evidence/chain.json'], 'chain.json')
    need(isinstance(chain, dict) and chain.get('format') == FORMAT, 'chain.json: unknown format')
    need(chain.get('status') == 'complete', 'chain.json: the run did not finish (status %r); evidence is incomplete' % chain.get('status'))
    need(chain.get('start') == report['start'], 'chain.json: starting tree head differs from the preflight')
    need(chain.get('publisher_key') == 'publisher.pem' and chain.get('trust') == 'trust.json'
         and chain.get('transcript') == 'transcript/index.jsonl', 'chain.json: unexpected file references')
    items = chain.get('items')
    need(isinstance(items, list) and 1 <= len(items) <= 9999, 'chain.json: no published items')

    def evidence_file(rel, digest, what):
        need(isinstance(rel, str) and NAME.fullmatch('evidence/' + rel) is not None, what + ': bad file reference')
        need(('evidence/' + rel) in files, what + ': file missing: ' + rel)
        data = files['evidence/' + rel]
        need(hashlib.sha256(data).hexdigest() == digest, what + ': file hash differs from chain.json: ' + rel)
        return data

    heads, bodies, previous, last_cp = [], {}, None, 0
    for position, item in enumerate(items, 1):
        need(isinstance(item, dict) and item.get('seq') == position, 'chain.json: items are not numbered 1..n')
        what = 'item %d' % position
        exact_keys(item, 'seq uuid log_index leaf_index integrated_time tree_size root preimage preimage_sha256 body body_sha256 entry entry_sha256', what)
        need(item['preimage'] == 'preimages/%04d.json' % position and item['body'] == 'bodies/%04d.json' % position
             and item['entry'] == 'entries/%04d.json' % position, what + ': unexpected file names')
        preimage = evidence_file(item['preimage'], item['preimage_sha256'], what)
        body_raw = evidence_file(item['body'], item['body_sha256'], what)
        entry_raw = evidence_file(item['entry'], item['entry_sha256'], what)

        # Layer 2, the commitment: the published hash is the SHA-256 of the preimage, signed by the publisher.
        batch = strict_json(preimage, what + ' preimage')
        need(canonical(batch) == preimage, what + ': preimage is not in canonical form')
        body = strict_json(body_raw, what + ' body')
        need(canonical(body) == body_raw, what + ': body is not in canonical form')
        exact_keys(body, 'apiVersion kind spec', what + ' body')
        need(body['apiVersion'] == '0.0.1' and body['kind'] == 'hashedrekord', what + ': not a hashedrekord v0.0.1 body')
        spec = exact_keys(body['spec'], 'data signature', what + ' body')
        h = exact_keys(exact_keys(spec['data'], 'hash', what + ' body')['hash'], 'algorithm value', what + ' body')
        need(h == {'algorithm': 'sha256', 'value': sha(preimage).hex()}, what + ': published hash is not the SHA-256 of the preimage')
        s = exact_keys(spec['signature'], 'content publicKey', what + ' body')
        signer = p256(b64(exact_keys(s['publicKey'], 'content', what + ' body')['content'], what + ' body key'), what + ' body key')
        need(der(signer) == der(publisher), what + ': body names a different publisher key')
        need(ecdsa_ok(publisher, b64(s['content'], what + ' body signature'), preimage), what + ': publisher signature does not verify')

        # Layer 2, the content: the preimage is a kernel-signed GIE batch that chains to the last one.
        p = gie_verify(batch, 'kernel', cfg['kernel_public'], 'v04_batch', what + ' batch')
        exact_keys(p, 'domain policy seq prev_checkpoint_hash state_digest root checkpoints', what + ' batch')
        need(p['domain'] == cfg['domain'] and p['policy'] == cfg['policy'], what + ': batch scope differs from the trust config')
        need(p['seq'] == position, what + ': batch sequence differs')
        expected_prev = None if previous is None else 'sha256:' + sha(previous).hex()
        need(p['prev_checkpoint_hash'] == expected_prev, what + ': batch does not chain to the previous preimage')
        cps = p['checkpoints']
        need(isinstance(cps, list) and 1 <= len(cps) <= 32, what + ': bad checkpoint list')
        need(p['root'] == 'sha256:' + batch_root(cps).hex(), what + ': batch root does not match its checkpoints')
        for cp in cps:
            c = gie_verify(cp, 'kernel', cfg['kernel_public'], 'witness_checkpoint', what + ' checkpoint')
            exact_keys(c, 'domain policy seq head state', what + ' checkpoint')
            need(c['domain'] == cfg['domain'] and c['policy'] == cfg['policy'] and is_int(c['seq'], 1) and c['seq'] > last_cp,
                 what + ': checkpoint out of order or scope')
            last_cp = c['seq']
        need(p['state_digest'] == cps[-1]['payload']['state'], what + ': batch state digest differs from its last checkpoint')
        previous = preimage

        # Layer 1: Rekor holds exactly that body.
        uid, logged, e = log.entry(entry_raw, what + ' entry', item['uuid'])
        need(logged == body_raw, what + ': Rekor entry holds a different body')
        proof_ = e['verification']['inclusionProof']
        need(e['logIndex'] == item['log_index'] and proof_['logIndex'] == item['leaf_index'] and e['integratedTime'] == item['integrated_time']
             and proof_['treeSize'] == item['tree_size'] and proof_['rootHash'] == item['root'], what + ': chain.json metadata differs from the entry')
        heads.append((proof_['treeSize'], hexhash(proof_['rootHash'], what)))
        bodies[body_raw] = position
    report['items'] = len(items)
    report['log']['global_index_offset'] = log.offset

    # Consistency from the starting head to every later head.
    expected, current = [], start
    for size, root in sorted(set(heads)):
        if size == current[0]:
            need(root == current[1], 'same-size split view at %d' % size)
            continue
        expected.append((current, (size, root)))
        current = (size, root)
    links = chain.get('consistency')
    need(isinstance(links, list) and len(links) == len(expected), 'chain.json: consistency links do not cover every tree head')
    for link, (a, b) in zip(links, expected):
        what = 'consistency %d-%d' % (a[0], b[0])
        # Mandatory: both ends are signed heads (the preflight's, or an entry's checkpoint).
        need(log.heads.get(a[0]) == a[1] and log.heads.get(b[0]) == b[1], what + ': a tree head without a signed checkpoint')
        exact_keys(link, 'from to proof proof_sha256', what)
        need(link['from'] == {'size': a[0], 'root': a[1].hex()} and link['to'] == {'size': b[0], 'root': b[1].hex()}, what + ': unexpected link')
        need(link['proof'] == 'consistency/%d-%d.json' % (a[0], b[0]), what + ': unexpected file name')
        response = strict_json(evidence_file(link['proof'], link['proof_sha256'], what), what)
        need(isinstance(response, dict), what + ': not a proof response')
        consistent(a[0], b[0], a[1], b[1], response.get('hashes'), what)
    report['consistency'] = len(expected)
    report['transcript'] = transcript(files, chain, log, bodies)

    # The run's own printed record agrees with the archive.
    rows, tested = [], False
    for line in files['live-rekor-output.txt'].decode('utf-8', 'replace').splitlines():
        if line.startswith('{'):
            rows.append(strict_json(line.encode('utf-8'), 'live-rekor-output.txt'))
        elif line.startswith('TESTED: public publish'):
            tested = True
    need(tested, 'live-rekor-output.txt: the run did not reach its final check')
    need(len(rows) == len(items) and all(
        r.get('seq') == i['seq'] and r.get('uuid') == i['uuid'] and r.get('index') == i['log_index'] and r.get('size') == i['tree_size']
        and r.get('root') == i['root'] and r.get('integrated_time') == i['integrated_time'] for r, i in zip(rows, items)),
        'live-rekor-output.txt does not match chain.json')
    return report


def transcript(files, chain, log, bodies):
    index = files['evidence/transcript/index.jsonl'].decode('ascii', 'replace').splitlines()
    need(isinstance(chain.get('exchanges'), int) and len(index) == chain['exchanges'], 'transcript: wrong number of exchanges')
    referenced, seen_entries, proofs_checked, unverified = set(), set(), 0, []
    pending = []
    for n, line in enumerate(index, 1):
        what = 'transcript %d' % n
        r = strict_json(line.encode('ascii'), what)
        fields = 'n method path time request request_sha256 status response response_sha256'
        exact_keys(r, fields + (' error' if isinstance(r, dict) and 'error' in r else ''), what)
        need(r['n'] == n, what + ': exchanges out of order')
        need(r['method'] in ('GET', 'POST') and isinstance(r['path'], str) and r['path'].startswith('/api/v1/'), what + ': unexpected request')
        data = {}
        for part, suffix in (('request', 'req'), ('response', 'res')):
            if r[part] is None:
                need(r[part + '_sha256'] is None, what + ': hash without a file')
                continue
            name = 'evidence/' + r[part]
            need(r[part] == 'transcript/%05d.%s' % (n, suffix) and name in files, what + ': missing ' + part + ' file')
            need(hashlib.sha256(files[name]).hexdigest() == r[part + '_sha256'], what + ': ' + part + ' file hash differs')
            referenced.add(name)
            data[part] = files[name]
        if r['method'] == 'POST' and r['path'] == '/api/v1/log/entries':
            need(data.get('request') in bodies, what + ': posted something that is not one of the kept bodies')
        if r['status'] in (200, 201) and r['path'].startswith('/api/v1/log/entries'):
            need('response' in data, what + ': entry response missing')
            _, body, _ = log.entry(data['response'], what)
            need(body in bodies, what + ': Rekor returned an entry that is not one of the kept bodies')
            seen_entries.add(data['response'])
        elif r['status'] == 200 and r['path'].startswith('/api/v1/log/proof?'):
            need('response' in data, what + ': proof response missing')
            pending.append((what, r['path'], data['response']))
    for what, path, raw in pending:
        q = dict(pair.split('=', 1) for pair in path.split('?', 1)[1].split('&'))
        need(q.get('treeID') == log.tree_id, what + ': proof for a different shard')
        need(re.fullmatch('[0-9]{1,19}', q.get('firstSize', '')) and re.fullmatch('[0-9]{1,19}', q.get('lastSize', '')), what + ': bad sizes')
        a, b = int(q['firstSize']), int(q['lastSize'])
        if a in log.heads and b in log.heads:
            response = strict_json(raw, what)
            need(isinstance(response, dict), what + ': not a proof response')
            consistent(a, b, log.heads[a], log.heads[b], response.get('hashes'), what)
            proofs_checked += 1
        else:
            # Supplementary only: no signed checkpoint in the archive authenticates a head it names.
            unverified.append({'exchange': int(what.split()[-1]), 'first_size': a, 'last_size': b,
                               'unsigned': [s for s in (a, b) if s not in log.heads]})
    unreferenced = {n for n in files if n.startswith('evidence/transcript/') and n != 'evidence/transcript/index.jsonl'} - referenced
    need(not unreferenced, 'transcript files not in the index: %s' % sorted(unreferenced)[:5])
    for item_file in [n for n in files if n.startswith('evidence/entries/')]:
        need(files[item_file] in seen_entries, item_file + ' is not a response recorded in the transcript')
    proof_responses = {raw for _, _, raw in pending}
    for proof_file in [n for n in files if n.startswith('evidence/consistency/')]:
        need(files[proof_file] in proof_responses, proof_file + ' is not a response recorded in the transcript')
    return {'exchanges': len(index), 'entry_responses': len(seen_entries), 'proofs_checked': proofs_checked,
            'supplementary_unverified': unverified}


# Sealing --------------------------------------------------------------------
def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def seal(archive, log_key, origin=None):
    """Check an unsealed archive; only if every check passes, write SHA256SUMS.

    The manifest is written to SHA256SUMS.part and linked into place (never
    over an existing file), then the archive is read back once more. If
    anything fails after the link, SHA256SUMS is removed again, so a failed
    seal never leaves a manifest behind.
    """
    archive = Path(archive)
    files = inventory(archive)
    report = examine(files, log_key, require_manifest=False, origin=origin)
    manifest = manifest_text(files)
    need(inventory(archive) == files, 'archive changed while it was checked')
    target, part, created = archive / MANIFEST, archive / (MANIFEST + '.part'), False
    try:
        try:
            fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                need(os.write(fd, manifest) == len(manifest), 'short write of SHA256SUMS')
                os.fsync(fd)
            finally:
                os.close(fd)
            os.link(part, target)
            created = True
        finally:
            if part.exists():
                os.unlink(part)
        sealed = inventory(archive)
        need(sealed.get(MANIFEST) == manifest and check_manifest(sealed) == len(files)
             and {n: d for n, d in sealed.items() if n != MANIFEST} == files, 'archive changed while it was sealed')
        sync_dir(archive)
    except BaseException:
        if created:
            os.unlink(target)
        raise
    return report


def record_refusal(archive, reason):
    """Leave the reason beside the unsealed evidence; never overwrite anything."""
    try:
        if not Path(archive).is_dir() or Path(archive).is_symlink() or os.path.lexists(Path(archive) / MANIFEST):
            return  # never mark an archive that is already sealed
        text = ('REFUSED: %s\n\nThis archive was not sealed. The other files are kept, unchanged, for diagnosis;\n'
                'they are not verified evidence.\n' % reason).encode('utf-8', 'replace')
        fd = os.open(Path(archive) / REFUSAL, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, text)
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


# Command line ---------------------------------------------------------------
def describe(report, mode):
    t = report['transcript']
    lines = [
        f'{"SEALED" if mode == "seal" else "VERIFIED"}: {report["items"]} published commitments, checked offline from the archive.',
        f'- Layer 1, existence: each entry verified against the pinned log key (signed entry timestamp, inclusion proof, signed checkpoint);'
        f' {report["consistency"]} consistency proof(s) link the starting tree head (size {report["start"]["size"]}) to every later head.',
        f'- Log and shard: log ID {report["log"]["log_id"]}, shard "{report["log"]["origin"]}" (tree ID {report["log"]["tree_id"]}),'
        f' shard named by {report["log"]["shard_pinned_by"]}; every global log index is the shard-local leaf index'
        f' + {report["log"]["global_index_offset"]}.',
        f'- Layer 2, what each hash commits to: every preimage hashes to its published value, is signed by the publisher key,'
        f' is a kernel-signed GIE batch under the root-signed trust config, and chains to the previous one.',
        f'- Mandatory evidence: all of the above verified; nothing mandatory is missing or unauthenticated.',
        f'- Transcript (supplementary): {t["exchanges"]} exchanges accounted for; {t["entry_responses"]} entry responses verified;'
        f' {t["proofs_checked"]} in-run consistency proofs between signed heads verified.',
    ]
    unverified = t['supplementary_unverified']
    if unverified:
        shown = ', '.join('#%d (%d to %d; unsigned head %s)' % (u['exchange'], u['first_size'], u['last_size'],
                                                              ' and '.join(map(str, u['unsigned']))) for u in unverified[:20])
        more = '' if len(unverified) <= 20 else ', and %d more' % (len(unverified) - 20)
        lines.append(f'- UNVERIFIED supplementary proofs, not relied on: {len(unverified)} in-run proof(s) name a tree head'
                     f' that no signed checkpoint in the archive authenticates: {shown}{more}.')
    else:
        lines.append('- Unverified supplementary proofs: none.')
    lines.append('- Not checked here: whether Rekor still serves these entries (fetch them by UUID), and who held the throwaway keys.')
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Verify a GIE live Rekor evidence archive offline.')
    parser.add_argument('mode', choices=('check', 'seal'))
    parser.add_argument('archive', type=Path)
    parser.add_argument('--log-key', type=Path, help='PEM file of the Rekor log key you trust (default: Sigstore rekor.sigstore.dev key)')
    parser.add_argument('--origin', help='the shard you expect, as its checkpoint origin line, e.g. "rekor.sigstore.dev - 1193050959916656506"'
                        ' (default: the one in pins.json, which the checkpoint signatures then authenticate)')
    args = parser.parse_args(argv)
    try:
        if args.log_key is not None:
            log_key = p256(args.log_key.read_bytes(), str(args.log_key))
        else:
            log_key = serialization.load_der_public_key(base64.b64decode(SIGSTORE_REKOR_KEY_B64, validate=True))
        if args.mode == 'seal':
            report = seal(args.archive, log_key, args.origin)
        else:
            report = examine(inventory(args.archive), log_key, require_manifest=True, origin=args.origin)
    except Exception as e:
        reason = str(e) if isinstance(e, Refused) else 'unexpected %s: %s' % (type(e).__name__, e)
        print('REFUSED: ' + reason)
        if args.mode == 'seal':
            record_refusal(args.archive, reason)
            summarize('### Evidence NOT sealed\n\nREFUSED: %s\n\nThe unsealed files were still uploaded, for diagnosis.\n' % reason)
        return 1
    text = describe(report, args.mode)
    print(text)
    if args.mode == 'seal':
        summarize('### Evidence sealed\n\n' + text.split('\n', 1)[1] + '\n')
    return 0


def summarize(text):
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as f:
            f.write(text)


if __name__ == '__main__':
    sys.exit(main())
