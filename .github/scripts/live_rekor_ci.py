"""Helpers for the manual live Rekor workflow. Publishes nothing itself.

pins OUTDIR
    Checks the Rekor log key pinned in the workflow (taken from Sigstore's
    trusted root, never from the endpoint) against what rekor.sigstore.dev
    serves, verifies that this key signs the log's current checkpoint, and
    reads the active shard's checkpoint origin and signer from that signed
    checkpoint. Writes OUTDIR/rekor.pem and the step outputs origin and signer.

summary OUTPUT_FILE
    Turns the live script's output into a short job summary.

Independent of the gie package on purpose: it checks the inputs that the
code under test relies on, with its own small reading of the checkpoint.
"""
import base64, datetime, hashlib, json, os, re, sys, urllib.request
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ORIGIN = re.compile(r'(rekor\.sigstore\.dev) - ([0-9]{1,20})')
LIMIT = 262144


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fail(message):
    print('::error::' + message, flush=True)
    summary('### Live Rekor check failed\n\n' + message + '\n')
    sys.exit(1)


def summary(text):
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(text + '\n')


def output(name, value):
    if '\n' in value or '\r' in value:
        fail('refusing a multi-line step output')
    path = os.environ.get('GITHUB_OUTPUT')
    if path:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(f'{name}={value}\n')


def fetch(url):
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(url, headers={'Accept': 'application/json'})
    with opener.open(request, timeout=20) as response:
        raw = response.read(LIMIT + 1)
    if len(raw) > LIMIT:
        fail(f'response from {url} is too large')
    return raw


def der(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def pinned_key(b64, log_id):
    raw = base64.b64decode(b64, validate=True)
    if hashlib.sha256(raw).hexdigest() != log_id:
        fail('the pinned key in the workflow does not hash to the pinned log ID')
    key = serialization.load_der_public_key(raw)
    if not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        fail('the pinned log key is not ECDSA P-256')
    return key


def checkpoint(key, log_id, info):
    """Verify the signed tree head and return (origin, signer, tree size)."""
    try:
        note = info['signedTreeHead']
        text, lines = note.rsplit('\n\n', 1)
        text += '\n'
        fields = text.splitlines()
        origin, size = fields[0], fields[1]
        base64.b64decode(fields[2], validate=True)
    except Exception:
        fail('could not read the signed tree head returned by the log')
    match = ORIGIN.fullmatch(origin)
    if not match:
        fail('checkpoint origin is not of the form "rekor.sigstore.dev - <shard number>"')
    signer, tree_id = match.groups()
    if tree_id != str(info.get('treeID')) or size != str(info.get('treeSize')):
        fail('signed tree head does not match the treeID and treeSize the log reported')
    valid = False
    for line in lines.splitlines():
        parts = line.split(' ')
        if len(parts) != 3 or parts[0] != '—' or parts[1] != signer:
            continue
        blob = base64.b64decode(parts[2], validate=True)
        if blob[:4] != bytes.fromhex(log_id)[:4]:
            continue
        try:
            key.verify(blob[4:], text.encode('utf-8'), ec.ECDSA(hashes.SHA256()))
            valid = True
        except Exception:
            fail('a checkpoint signature line for the pinned key did not verify')
    if not valid:
        fail('the current checkpoint carries no valid signature from the pinned key')
    return origin, signer, int(size)


def pins(outdir):
    url = os.environ['REKOR_URL']
    log_id = os.environ['REKOR_LOG_ID']
    if not re.fullmatch('[0-9a-f]{64}', log_id):
        fail('REKOR_LOG_ID must be 64 lowercase hex characters')
    key = pinned_key(os.environ['REKOR_PUBLIC_KEY_B64'], log_id)

    served = serialization.load_pem_public_key(fetch(url + '/api/v1/log/publicKey'))
    if der(served) != der(key):
        fail('rekor.sigstore.dev now serves a different key from the pinned one. '
             'Do not publish. If Sigstore rotated the key, update the pin from its trusted root.')

    info = json.loads(fetch(url + '/api/v1/log'))
    origin, signer, size = checkpoint(key, log_id, info)

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'rekor.pem').write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (out / 'pins.json').write_text(json.dumps({'log_id': log_id, 'origin': origin, 'signer': signer, 'tree_size': size}, indent=2) + '\n')
    output('origin', origin)
    output('signer', signer)
    print(f'Pinned key matches the served key; it signs the current checkpoint.\norigin: {origin}\nsigner: {signer}\ntree size: {size}')
    summary('### Rekor pins checked\n\n'
            f'- Log key: matches the pin (log ID `{log_id[:16]}…`) and signs the current checkpoint\n'
            f'- Checkpoint origin: `{origin}`\n'
            f'- Tree size when checked: {size:,}\n')


def report(path):
    rows, done = [], False
    for line in Path(path).read_text(encoding='utf-8', errors='replace').splitlines():
        if line.startswith('{'):
            try:
                rows.append(json.loads(line))
            except ValueError:
                pass
        elif line.startswith('TESTED: public publish'):
            done = True
    lines = ['### Live Rekor test ' + ('passed' if done else 'did not finish'), '']
    if rows:
        lines += ['Each entry below was fetched back from the public log and its inclusion proof and signed checkpoint verified.', '',
                  '| Seq | Log index | Tree size | Logged (UTC) | Entry |', '|---|---|---|---|---|']
        for r in rows:
            uid = str(r.get('uuid', ''))
            when = datetime.datetime.fromtimestamp(int(r.get('integrated_time', 0)), datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
            link = f'[`{uid[:16]}…`](https://rekor.sigstore.dev/api/v1/log/entries/{uid})' if re.fullmatch('[0-9a-f]{64}|[0-9a-f]{80}', uid) else '?'
            lines.append(f"| {r.get('seq')} | {r.get('index')} | {r.get('size')} | {when} | {link} |")
        lines.append('')
    if done:
        lines.append('Consistency proofs, kernel restart and exact retry of the consumed request: passed (the script\'s final check).')
    else:
        lines.append('The script stopped before its final check. The log and traceback are in the run artifact.')
    summary('\n'.join(lines) + '\n')
    if not done:
        sys.exit(1)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] not in ('pins', 'summary'):
        sys.exit('usage: live_rekor_ci.py pins OUTDIR | summary OUTPUT_FILE')
    (pins if sys.argv[1] == 'pins' else report)(sys.argv[2])
