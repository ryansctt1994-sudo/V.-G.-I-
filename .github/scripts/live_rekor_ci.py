"""Helpers for the manual live Rekor workflow. Publishes nothing itself.

pins OUTDIR
    Checks the Rekor log key pinned in the workflow (taken from Sigstore's
    trusted root, never from the endpoint) against what rekor.sigstore.dev
    serves, verifies that this key signs the log's current checkpoint, and
    reads the active shard's checkpoint origin and signer from that signed
    checkpoint. Writes OUTDIR/rekor.pem and the step outputs origin and signer.
    Always writes OUTDIR/preflight.json, plus the raw public responses it
    received, so a failed run leaves diagnostics behind.

summary OUTPUT_FILE
    Turns the live script's output into a short job summary.

Independent of the gie package on purpose: it checks the inputs that the
code under test relies on, with its own small reading of the checkpoint.

How Rekor serves its key (sigstore/rekor openapi.yaml, getPublicKey): the
operation produces application/x-pem-file, written by go-openapi's
TextProducer as the PEM text itself. The API's default producer is JSON, and
go-openapi negotiates on the Accept header, so a client that asks for
application/json gets the same PEM as a JSON string, with its newlines
escaped as \\n. Those are the only two shapes accepted here. Either way the
key must equal the pinned key byte for byte.
"""
import base64, binascii, datetime, hashlib, json, os, re, sys, urllib.error, urllib.request
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ORIGIN = re.compile(r'(rekor\.sigstore\.dev) - ([0-9]{1,20})')
LIMIT = 262144
KEY_LIMIT = 4096
PEM_TYPE = 'application/x-pem-file'
JSON_TYPE = 'application/json'
# One SubjectPublicKeyInfo block exactly as Go's encoding/pem writes it:
# LF line endings, base64 in lines of at most 64 characters, nothing around it.
PEM_BLOCK = re.compile(rb'-----BEGIN PUBLIC KEY-----\n((?:[A-Za-z0-9+/=]{1,64}\n){1,64})-----END PUBLIC KEY-----\n?')

DIAG = {'status': 'started', 'steps': []}
OUTDIR = None


class Response:
    def __init__(self, status, content_type, body):
        self.status, self.content_type, self.body = status, content_type, body


class Refused(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def save_diagnostics():
    if OUTDIR is None:
        return
    DIAG['written_at'] = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    (OUTDIR / 'preflight.json').write_text(json.dumps(DIAG, indent=2) + '\n', encoding='utf-8')


def step(name, **facts):
    DIAG['steps'].append({'step': name, **facts})
    save_diagnostics()


def save_raw(name, body):
    if OUTDIR is not None:
        (OUTDIR / name).write_bytes(body)


def fail(message):
    DIAG['status'] = 'failed'
    DIAG['error'] = message
    save_diagnostics()
    print('::error::' + message, flush=True)
    summary('### Live Rekor check failed\n\n' + message + '\n\nDiagnostics are in the run artifact (preflight.json).\n')
    raise SystemExit(1)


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


def fetch(url, accept, limit=LIMIT):
    """GET url asking for one media type. No redirects, bounded size."""
    opener = urllib.request.build_opener(NoRedirect())
    request = urllib.request.Request(url, headers={'Accept': accept})
    try:
        with opener.open(request, timeout=20) as response:
            return Response(response.status, response.headers.get('Content-Type', ''), response.read(limit + 1))
    except urllib.error.HTTPError as e:
        ctype = e.headers.get('Content-Type', '') if e.headers else ''
        return Response(e.code, ctype, e.read(limit + 1))


def describe(r):
    return {'http_status': r.status, 'content_type': r.content_type, 'bytes': len(r.body),
            'sha256': hashlib.sha256(r.body).hexdigest(), 'starts_with': r.body[:48].decode('ascii', 'backslashreplace')}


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


def pem_der(text):
    """DER bytes of one exact PEM public-key block, or Refused."""
    m = PEM_BLOCK.fullmatch(text)
    if not m:
        raise Refused('not exactly one PEM public-key block')
    try:
        return binascii.a2b_base64(m.group(1).replace(b'\n', b''), strict_mode=True)
    except ValueError:
        raise Refused('PEM body is not valid base64') from None


def served_key_der(body):
    """Decode the publicKey response strictly. Returns (format, DER bytes).

    Accepts only the two shapes Rekor's API produces: the PEM text itself
    (application/x-pem-file) or that PEM as one JSON string (application/json,
    with the encoder's trailing newline). Anything else is refused. The caller
    still requires the result to equal the pinned key.
    """
    if not body:
        raise Refused('empty response')
    if len(body) > KEY_LIMIT:
        raise Refused('response too large for a public key')
    if body.startswith(b'-----BEGIN PUBLIC KEY-----'):
        return 'pem', pem_der(body)
    if body.startswith(b'"'):
        text = body[:-1] if body.endswith(b'\n') else body
        if not text.endswith(b'"'):
            raise Refused('data after the JSON string')
        try:
            value = json.loads(text.decode('utf-8'))
        except ValueError:
            raise Refused('not a valid JSON string') from None
        if not isinstance(value, str):
            raise Refused('JSON value is not a string')
        return 'json-string', pem_der(value.encode('utf-8'))
    raise Refused('neither a PEM public key nor a JSON string')


def checkpoint(key, log_id, info):
    """Verify the signed tree head and return (origin, signer, tree size, root hex)."""
    try:
        note = info['signedTreeHead']
        text, lines = note.rsplit('\n\n', 1)
        text += '\n'
        fields = text.splitlines()
        origin, size = fields[0], fields[1]
        root = base64.b64decode(fields[2], validate=True)
    except Exception:
        fail('could not read the signed tree head returned by the log')
    if len(root) != 32 or not re.fullmatch('[1-9][0-9]{0,18}', size):
        fail('the signed tree head has a malformed size or root')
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
    return origin, signer, int(size), root.hex()


def pins(outdir):
    global OUTDIR
    OUTDIR = Path(outdir)
    OUTDIR.mkdir(parents=True, exist_ok=True)
    DIAG.clear()
    DIAG.update({'status': 'started', 'steps': [], 'publishes': False})
    save_diagnostics()
    try:
        run_pins()
    except SystemExit:
        raise
    except Exception as e:
        fail(f'unexpected {type(e).__name__}: {e}')


def run_pins():
    url = os.environ['REKOR_URL']
    log_id = os.environ['REKOR_LOG_ID']
    DIAG.update({'rekor_url': url, 'pinned_log_id': log_id})
    if not re.fullmatch('[0-9a-f]{64}', log_id):
        fail('REKOR_LOG_ID must be 64 lowercase hex characters')
    source = os.environ.get('REKOR_KEY_SOURCE', '').strip()
    if not source or '\n' in source:
        fail('REKOR_KEY_SOURCE must say, on one line, where the pinned key came from')
    key = pinned_key(os.environ['REKOR_PUBLIC_KEY_B64'], log_id)
    step('pinned key', result='hashes to the pinned log ID, ECDSA P-256')

    r = fetch(url + '/api/v1/log/publicKey', PEM_TYPE, KEY_LIMIT)
    save_raw('served-public-key.txt', r.body)
    facts = describe(r)
    if r.status != 200:
        step('served key', result='refused', **facts)
        fail(f'rekor.sigstore.dev answered HTTP {r.status} for its public key')
    try:
        shape, served = served_key_der(r.body)
    except Refused as e:
        step('served key', result='refused', reason=str(e), **facts)
        fail(f'could not decode the served public key ({e}). Nothing was published.')
    if served != der(key):
        step('served key', result='refused', format=shape, reason='differs from the pinned key',
             served_sha256=hashlib.sha256(served).hexdigest(), **facts)
        fail('rekor.sigstore.dev now serves a different key from the pinned one. '
             'Do not publish. If Sigstore rotated the key, update the pin from its trusted root.')
    step('served key', result='matches the pinned key', format=shape, **facts)

    r = fetch(url + '/api/v1/log', JSON_TYPE)
    save_raw('log-info.json', r.body)
    facts = describe(r)
    if r.status != 200 or len(r.body) > LIMIT:
        step('log info', result='refused', **facts)
        fail(f'rekor.sigstore.dev answered HTTP {r.status} ({len(r.body)} bytes) for its log info')
    try:
        info = json.loads(r.body)
    except ValueError:
        step('log info', result='refused', reason='not JSON', **facts)
        fail('the log info response is not JSON')
    if not isinstance(info, dict):
        step('log info', result='refused', reason='not a JSON object', **facts)
        fail('the log info response is not a JSON object')
    origin, signer, size, root = checkpoint(key, log_id, info)
    step('checkpoint', result='signed by the pinned key', origin=origin, signer=signer, tree_size=size, root=root, **facts)

    (OUTDIR / 'rekor.pem').write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    # The tree head is the starting point the evidence links every later head to.
    (OUTDIR / 'pins.json').write_text(json.dumps({'log_id': log_id, 'origin': origin, 'signer': signer, 'tree_size': size,
                                                  'root': root, 'key_source': source}, indent=2) + '\n')
    output('origin', origin)
    output('signer', signer)
    output('tree_size', str(size))
    output('root', root)
    DIAG['status'] = 'passed'
    save_diagnostics()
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
