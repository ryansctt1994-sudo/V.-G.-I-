#!/usr/bin/env python3
"""Independent check of public Rekor (v1) hashedrekord entries.

Written for the GIE reviewer kit (December 25, 2026). It imports nothing from
the GIE repository and shares no code with it: the Merkle, checkpoint and
signed-entry-timestamp checks here were written from RFC 9162 and Rekor's
public API, separately from gie/rekor04.py and evidence/verify_live_rekor.py.

Three commands:

  fetch   download each claimed entry, the log's current tree head, and a
          consistency proof from each entry's checkpoint to that head; save
          the raw bytes in a folder (nothing is checked yet)
  check   verify a saved folder offline, against a log key you trust
  verify  fetch, then check

What it can establish, per entry, without the GIE preimages:
  - Rekor's pinned log key vouches for the entry (signed entry timestamp,
    inclusion proof, signed checkpoint), at the claimed global index;
  - the entry's body is the one whose leaf hash its UUID names;
  - the throwaway publisher key in the body signed the SHA-256 in the body;
  - all entries share one publisher key, one shard and one index offset;
  - the log as served today is an append-only extension of each entry's
    checkpoint (consistency proofs), so the entries are still in it.

What it cannot establish (the preimages were never saved):
  - what any SHA-256 commits to, or that it is a GIE batch at all;
  - that the five batches chain to each other, or were kernel-signed;
  - who held the publisher key, or that the GIE kernel made these entries.

Output ends with VERIFIED or REFUSED and exits 0 or 1 (2 for usage or
network errors). Only the Python standard library and `cryptography` are used.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography import x509

# rekor.sigstore.dev (Rekor v1) public key, as pinned in the repository's
# live Rekor workflow (whose comment says it came from Sigstore's
# trusted_root.json). Its SHA-256 in DER form must be the log ID below. Pass
# --log-key with a key you fetched yourself to avoid trusting this copy.
PINNED_LOG_KEY_B64 = (
    'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbm'
    'LSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw=='
)
PINNED_LOG_ID = 'c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d'
DEFAULT_URL = 'https://rekor.sigstore.dev'
MAX_RESPONSE = 1 << 20
FORMAT = 'gie-kit-rekor-fetch/1'


class Refused(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Refused(msg)


# ---------------------------------------------------------------- helpers

def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_hash(data):
    return sha256(b'\x00' + data)


def node_hash(left, right):
    return sha256(b'\x01' + left + right)


def strict_json(raw, what):
    def pairs(items):
        out = {}
        for k, v in items:
            need(k not in out, f'{what}: duplicate key {k!r}')
            out[k] = v
        return out

    def bad_constant(name):
        raise Refused(f'{what}: non-finite number {name}')

    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused(f'{what}: not UTF-8')
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=bad_constant)
    except ValueError as e:
        raise Refused(f'{what}: not valid JSON ({e})')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def b64decode(value, what):
    need(isinstance(value, str), f'{what}: not a string')
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        raise Refused(f'{what}: not valid base64')


def hex32(value, what):
    need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None, f'{what}: not 64 lowercase hex digits')
    return bytes.fromhex(value)


def is_int(value, low=0):
    return type(value) is int and value >= low


def load_p256(pem, what):
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError:
        try:
            key = x509.load_pem_x509_certificate(pem).public_key()
        except ValueError:
            raise Refused(f'{what}: not a PEM public key or certificate')
    need(isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name == 'secp256r1', f'{what}: not an ECDSA P-256 key')
    return key


def der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def ecdsa_ok(key, signature, message=None, digest=None):
    try:
        if digest is not None:
            key.verify(signature, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        else:
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------- RFC 9162 verification

def inclusion_root(index, size, leaf, path):
    """RFC 9162 section 2.1.3.2. Returns the computed root or None."""
    if not (0 <= index < size):
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def consistency_ok(first, second, first_root, second_root, path):
    """RFC 9162 section 2.1.4.2."""
    if not (0 < first <= second):
        return False
    if first == second:
        return not path and first_root == second_root
    if first & (first - 1) == 0:
        path = [first_root] + list(path)
    if not path:
        return False
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


# ------------------------------------------------------------- the log

class Log:
    def __init__(self, key, origin):
        self.key = key
        self.log_id = sha256(der(key))
        self.origin = origin
        m = re.fullmatch(r'(\S+) - ([0-9]{1,20})', origin)
        need(m is not None, f'origin {origin!r} is not "<host> - <tree id>"')
        self.signer = m.group(1)
        self.tree_id = int(m.group(2))
        self.tree_hex = format(self.tree_id, '016x')
        need(len(self.tree_hex) == 16, 'tree id does not fit 64 bits')
        self.heads = {}

    def checkpoint(self, note, what):
        """Verify a signed note from the pinned key. Returns (size, root)."""
        need(isinstance(note, str) and '\n\n' in note, f'{what}: checkpoint is not a signed note')
        body, sigs = note.split('\n\n', 1)
        body += '\n'
        lines = body.split('\n')[:-1]
        need(len(lines) >= 3, f'{what}: checkpoint too short')
        need(lines[0] == self.origin, f'{what}: checkpoint origin {lines[0]!r} is not the pinned shard {self.origin!r}')
        need(re.fullmatch('[1-9][0-9]{0,19}', lines[1]) is not None, f'{what}: bad checkpoint size')
        size = int(lines[1])
        root = b64decode(lines[2], f'{what} checkpoint root')
        need(len(root) == 32, f'{what}: checkpoint root is not 32 bytes')
        ok = False
        for line in sigs.split('\n'):
            if not line:
                continue
            parts = line.split(' ')
            need(len(parts) == 3 and parts[0] == '\u2014', f'{what}: malformed checkpoint signature line')
            blob = b64decode(parts[2], f'{what} checkpoint signature')
            if parts[1] == self.signer and blob[:4] == self.log_id[:4]:
                need(ecdsa_ok(self.key, blob[4:], message=body.encode('utf-8')), f'{what}: checkpoint signature does not verify')
                ok = True
        need(ok, f'{what}: checkpoint carries no signature from the pinned log key')
        prev = self.heads.get(size)
        need(prev is None or prev == root, f'{what}: two signed tree heads of size {size} differ (split view)')
        self.heads[size] = root
        return size, root


def check_entry(log, raw, claim, what):
    """Verify one GET /api/v1/log/entries/<uuid> response. Returns facts."""
    uuid = claim['uuid']
    resp = strict_json(raw, what)
    need(isinstance(resp, dict) and len(resp) == 1, f'{what}: response is not a single entry')
    key, e = next(iter(resp.items()))
    need(key == uuid or (len(uuid) == 80 and key == uuid[16:]), f'{what}: response is keyed {key!r}, not the requested UUID')
    need(isinstance(e, dict), f'{what}: entry is not an object')
    for f in ('body', 'integratedTime', 'logID', 'logIndex', 'verification'):
        need(f in e, f'{what}: entry has no {f}')
    need(re.fullmatch('[0-9a-f]{80}', uuid) is not None, f'{what}: claimed UUID is not 80 hex digits')
    need(uuid[:16] == log.tree_hex, f'{what}: UUID tree id {uuid[:16]} is not the pinned shard {log.tree_hex}')

    body = b64decode(e['body'], f'{what} body')
    need(leaf_hash(body).hex() == uuid[16:], f'{what}: leaf hash of the body is not the UUID')

    b = strict_json(body, f'{what} body')
    need(isinstance(b, dict) and b.get('kind') == 'hashedrekord' and b.get('apiVersion') == '0.0.1',
         f'{what}: body is not a hashedrekord v0.0.1')
    try:
        h = b['spec']['data']['hash']
        sig_b64 = b['spec']['signature']['content']
        pub_b64 = b['spec']['signature']['publicKey']['content']
    except (KeyError, TypeError):
        raise Refused(f'{what}: body is missing its hash, signature or public key')
    need(isinstance(h, dict) and h.get('algorithm') == 'sha256', f'{what}: body hash is not SHA-256')
    digest = hex32(h.get('value'), f'{what} body hash')
    pub_pem = b64decode(pub_b64, f'{what} publisher key')
    pub = load_p256(pub_pem, f'{what} publisher key')
    need(ecdsa_ok(pub, b64decode(sig_b64, f'{what} publisher signature'), digest=digest),
         f'{what}: publisher signature over the body hash does not verify')

    need(isinstance(e['logID'], str) and e['logID'] == log.log_id.hex(), f'{what}: logID is not the pinned key\'s')
    need(is_int(e['logIndex']) and is_int(e['integratedTime'], 1), f'{what}: bad logIndex or integratedTime')
    need(e['logIndex'] == claim['log_index'], f'{what}: global logIndex {e["logIndex"]} is not the claimed {claim["log_index"]}')
    if 'integrated_time' in claim:
        need(e['integratedTime'] == claim['integrated_time'],
             f'{what}: integratedTime {e["integratedTime"]} is not the claimed {claim["integrated_time"]}')

    v = e['verification']
    need(isinstance(v, dict) and 'signedEntryTimestamp' in v and 'inclusionProof' in v, f'{what}: verification incomplete')
    signed = {'body': e['body'], 'integratedTime': e['integratedTime'], 'logID': e['logID'], 'logIndex': e['logIndex']}
    need(ecdsa_ok(log.key, b64decode(v['signedEntryTimestamp'], f'{what} SET'), message=canonical(signed)),
         f'{what}: signed entry timestamp does not verify with the pinned key')

    p = v['inclusionProof']
    need(isinstance(p, dict), f'{what}: inclusion proof is not an object')
    for f in ('checkpoint', 'hashes', 'logIndex', 'rootHash', 'treeSize'):
        need(f in p, f'{what}: inclusion proof has no {f}')
    need(is_int(p['logIndex']) and is_int(p['treeSize'], 1), f'{what}: bad inclusion coordinates')
    need(isinstance(p['hashes'], list) and len(p['hashes']) <= 64, f'{what}: bad inclusion path')
    path = [hex32(x, f'{what} inclusion path') for x in p['hashes']]
    root = hex32(p['rootHash'], f'{what} rootHash')
    need(inclusion_root(p['logIndex'], p['treeSize'], leaf_hash(body), path) == root,
         f'{what}: inclusion proof does not reach rootHash at shard-local index {p["logIndex"]}')
    size, signed_root = log.checkpoint(p['checkpoint'], what)
    need(size == p['treeSize'] and signed_root == root, f'{what}: checkpoint is for a different tree head than the proof')

    return {
        'uuid': uuid,
        'log_index': e['logIndex'],
        'leaf_index': p['logIndex'],
        'offset': e['logIndex'] - p['logIndex'],
        'integrated_time': e['integratedTime'],
        'tree_size': size,
        'root': root.hex(),
        'data_sha256': digest.hex(),
        'publisher_key_sha256': sha256(der(pub)).hex(),
    }


def find_head(log, raw):
    """From GET /api/v1/log, the signed head of the pinned shard, active or not."""
    info = strict_json(raw, 'log info')
    need(isinstance(info, dict), 'log info is not an object')
    candidates = [info] + [s for s in info.get('inactiveShards') or [] if isinstance(s, dict)]
    for s in candidates:
        if str(s.get('treeID')) == str(log.tree_id):
            need('signedTreeHead' in s, 'log info has no signed tree head for the pinned shard')
            size, root = log.checkpoint(s['signedTreeHead'], 'current tree head')
            need(str(s.get('treeSize')) == str(size) and s.get('rootHash') == root.hex(),
                 'log info tree size or root disagrees with its own signed tree head')
            return size, root, s is info
    raise Refused(f'the log no longer reports shard {log.tree_id} (neither active nor inactive)')


def check_folder(folder, claims, key):
    origin = claims['origin']
    log = Log(key, origin)
    lines = []
    out = lines.append

    record = strict_json(read(folder, 'fetch-record.json'), 'fetch-record.json')
    need(record.get('format') == FORMAT, 'fetch-record.json has an unknown format')
    need(isinstance(record.get('files'), dict), 'fetch-record.json has no file list')
    for rel, digest in sorted(record['files'].items()):
        need(re.fullmatch(r'entries/[0-9a-f]{80}\.json|log\.json|proofs/[0-9]{1,20}-[0-9]{1,20}\.json', rel) is not None,
             f'fetch-record.json names an unexpected file {rel!r}')
        need(sha256(read(folder, rel)).hex() == digest, f'{rel}: SHA-256 differs from fetch-record.json')
    out(f'Saved responses: {len(record["files"])} files, SHA-256 match fetch-record.json')
    out(f'Fetched from {record["url"]} at {record["fetched_at"]}')
    out(f'Trust anchor: log key with log ID {log.log_id.hex()}'
        + (' (the copy pinned in this script)' if log.log_id.hex() == PINNED_LOG_ID else ' (supplied with --log-key)'))

    facts = []
    for i, c in enumerate(claims['entries'], 1):
        rel = f'entries/{c["uuid"]}.json'
        need(rel in record['files'], f'entry {i}: not fetched ({record.get("errors", {}).get(rel, "no record")})')
        f = check_entry(log, read(folder, rel), c, f'entry {i}')
        facts.append(f)
        out(f'Entry {i} index {f["log_index"]}: body matches UUID, publisher signature, SET, inclusion at leaf '
            f'{f["leaf_index"]} of {f["tree_size"]}, signed checkpoint: OK')

    need(len({f['offset'] for f in facts}) == 1, 'entries do not share one global-to-shard index offset')
    out(f'All entries: one index offset ({facts[0]["offset"]}) between global and shard-local positions')
    need(len({f['publisher_key_sha256'] for f in facts}) == 1, 'entries were signed by different publisher keys')
    out(f'All entries: one publisher key (SHA-256 of DER {facts[0]["publisher_key_sha256"]})')
    need(len({f['data_sha256'] for f in facts}) == len(facts), 'two entries commit to the same SHA-256')
    out('All entries: distinct committed SHA-256 values')
    ordered = sorted(facts, key=lambda f: f['log_index'])
    times = [f['integrated_time'] for f in ordered]
    need(times == sorted(times), 'integrated times do not follow log order')
    days = {datetime.datetime.fromtimestamp(t, datetime.timezone.utc).date().isoformat() for t in times}
    need(days == {claims['date_utc']}, f'integrated on {sorted(days)}, not the claimed {claims["date_utc"]}')
    span = times[-1] - times[0]
    first = datetime.datetime.fromtimestamp(times[0], datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    out(f'All entries: integrated on {claims["date_utc"]} in log order, starting {first}, over {span} s')

    size, root, active = find_head(log, read(folder, 'log.json'))
    out(f'Log today: shard {log.tree_id} ({"active" if active else "inactive"}), signed tree head size {size}')
    for s in sorted({f['tree_size'] for f in facts}):
        r = log.heads[s]
        if s == size:
            need(r == root, f'checkpoint size {s} has a different root from today\'s head')
            continue
        need(s < size, f'an entry checkpoint (size {s}) is larger than today\'s head ({size})')
        rel = f'proofs/{s}-{size}.json'
        need(rel in record['files'], f'consistency proof {s} to {size}: not fetched')
        pj = strict_json(read(folder, rel), rel)
        need(isinstance(pj, dict) and isinstance(pj.get('hashes'), list), f'{rel}: no hashes')
        need(pj.get('rootHash') in (None, root.hex()), f'{rel}: proof names a different current root')
        path = [hex32(x, rel) for x in pj['hashes']]
        need(consistency_ok(s, size, r, root, path), f'consistency proof from size {s} to {size} does not verify')
        out(f'Consistency: checkpoint size {s} is a prefix of today\'s head size {size}: OK')
    return lines, facts


def read(folder, rel):
    path = os.path.join(folder, rel)
    need(os.path.isfile(path) and not os.path.islink(path), f'{rel}: missing or not a regular file')
    need(os.path.getsize(path) <= MAX_RESPONSE, f'{rel}: over 1 MiB')
    with open(path, 'rb') as fh:
        return fh.read()


# --------------------------------------------------------------- fetching

def get(url, timeout=30):
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'gie-reviewer-kit/1'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_RESPONSE + 1)
    if len(data) > MAX_RESPONSE:
        raise OSError('response over 1 MiB')
    return data


def write(folder, rel, data, files):
    path = os.path.join(folder, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as fh:
        fh.write(data)
    files[rel] = sha256(data).hex()


def fetch(folder, claims, url, key):
    """Download raw responses. Nothing here is trusted; check verifies it."""
    need(not os.path.exists(folder) or not os.listdir(folder), f'{folder} must be new or empty')
    os.makedirs(folder, exist_ok=True)
    log = Log(key, claims['origin'])
    files, errors, missing = {}, {}, []
    base = url.rstrip('/')
    for c in claims['entries']:
        need(re.fullmatch('[0-9a-f]{80}', c['uuid']) is not None, 'claimed UUID is not 80 hex digits')
        rel = f'entries/{c["uuid"]}.json'
        try:
            write(folder, rel, get(f'{base}/api/v1/log/entries/{c["uuid"]}'), files)
        except urllib.error.HTTPError as e:
            errors[rel] = f'HTTP {e.code}'
            if e.code == 404:
                missing.append(rel)
        except (OSError, ValueError) as e:
            errors[rel] = str(e)
    sizes = set()
    for rel in [r for r in files if r.startswith('entries/')]:
        try:
            resp = json.loads(open(os.path.join(folder, rel), 'rb').read())
            note = next(iter(resp.values()))['verification']['inclusionProof']['checkpoint']
            sizes.add(int(note.split('\n')[1]))
        except Exception:
            pass
    try:
        info_raw = get(f'{base}/api/v1/log')
        write(folder, 'log.json', info_raw, files)
        info = json.loads(info_raw)
        head = None
        for s in [info] + list(info.get('inactiveShards') or []):
            if str(s.get('treeID')) == str(log.tree_id):
                head = int(s['treeSize'])
        if head is not None:
            for s in sorted(sizes):
                if s < head:
                    q = urllib.parse.urlencode({'firstSize': s, 'lastSize': head, 'treeID': log.tree_id})
                    rel = f'proofs/{s}-{head}.json'
                    try:
                        write(folder, rel, get(f'{base}/api/v1/log/proof?{q}'), files)
                    except (OSError, ValueError) as e:
                        errors[rel] = str(e)
    except (OSError, ValueError) as e:
        errors['log.json'] = str(e)
    record = {'format': FORMAT, 'url': base,
              'fetched_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
              'files': files, 'errors': errors, 'not_found': missing}
    with open(os.path.join(folder, 'fetch-record.json'), 'w') as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
        fh.write('\n')
    return record


# ------------------------------------------------------------------- main

CANNOT = [
    'What each SHA-256 commits to: the GIE preimages of run 47647288080 were never saved.',
    'That the five entries are GIE batches, chain to each other, or were signed by a GIE kernel key.',
    'Who held the throwaway publisher key; anyone can publish a hashedrekord entry.',
    'That these UUIDs are the ones run 47647288080 printed, unless you compare run4-claims.json with the run\'s own'
    ' job log (a copy is in evidence/; GitHub keeps the original until about March 2027).',
    'Independent monitors (Layer 3): none existed for that run.',
]


def load_key(path):
    if path:
        with open(path, 'rb') as fh:
            return load_p256(fh.read(), '--log-key')
    key = serialization.load_der_public_key(base64.b64decode(PINNED_LOG_KEY_B64))
    need(sha256(der(key)).hex() == PINNED_LOG_ID, 'built-in key does not match its log ID')
    return key


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    ap.add_argument('command', choices=['fetch', 'check', 'verify'])
    ap.add_argument('folder', help='where raw responses are saved (fetch/verify: must be new or empty)')
    ap.add_argument('--claims', required=True, help='claims JSON (UUIDs, global indexes, origin, date)')
    ap.add_argument('--log-key', help='PEM of the Rekor log key you trust (default: the copy pinned in this script)')
    ap.add_argument('--url', default=DEFAULT_URL)
    a = ap.parse_args(argv)
    try:
        with open(a.claims, 'rb') as fh:
            claims = strict_json(fh.read(), 'claims')
        key = load_key(a.log_key)
        if a.command in ('fetch', 'verify'):
            rec = fetch(a.folder, claims, a.url, key)
            print(f'Fetched {len(rec["files"])} responses from {rec["url"]} into {a.folder}')
            for rel, err in sorted(rec['errors'].items()):
                print(f'  not fetched: {rel}: {err}')
            if a.command == 'fetch':
                return 0 if not rec['errors'] else 2
            transient = [r for r in rec['errors'] if r not in rec['not_found']]
            if transient:
                print(f'UNREACHABLE: {len(transient)} request(s) failed for network or server reasons; nothing was verified.'
                      ' Run again later, or from another network.')
                return 2
        lines, facts = check_folder(a.folder, claims, key)
    except Refused as e:
        print(f'REFUSED: {e}')
        print_cannot()
        return 1
    except OSError as e:
        print(f'ERROR: {e}')
        return 2
    for line in lines:
        print(line)
    print(f'VERIFIED: {len(facts)} of {len(claims["entries"])} claimed entries exist on the public log as claimed.')
    print_cannot()
    return 0


def print_cannot():
    print('Not established by this check:')
    for line in CANNOT:
        print(f'  - {line}')


if __name__ == '__main__':
    sys.exit(main())
