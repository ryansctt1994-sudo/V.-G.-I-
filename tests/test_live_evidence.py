"""Evidence retention for the live Rekor test, against an offline fake Rekor.

The harness runs in a child process, as in the workflow, so these tests see
only what survived that process. The verifier is the standalone
evidence/verify_live_rekor.py, run both in-process and with python -I.
"""
import base64, contextlib, hashlib, importlib.util, io, json, os, re, shutil, subprocess, sys, tempfile, unittest, zipfile
from unittest import mock
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / 'evidence' / 'verify_live_rekor.py'
WORKFLOW = ROOT / '.github' / 'workflows' / 'gie-live-rekor.yml'

spec = importlib.util.spec_from_file_location('verify_live_rekor', VERIFIER)
vl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vl)
spec = importlib.util.spec_from_file_location('evidence_pr', ROOT / '.github' / 'scripts' / 'evidence_pr.py')
epr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(epr)
# In-process seals must not write into a CI job's own step summary.
os.environ.pop('GITHUB_STEP_SUMMARY', None)

from gie.kernel import Denied
from gie.live_evidence import Evidence
from gie import live_rekor04
from test_transparency import tree, path
from live_fake import subproof
import live_fake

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


def sigstore_key():
    return serialization.load_der_public_key(base64.b64decode(vl.SIGSTORE_REKOR_KEY_B64))


def check_preserved_run(folder, log_key, workdir):
    """Retrieve one run kept under evidence/runs/ as a later reader would, and verify it again (ER-006)."""
    folder = Path(folder)
    prov = vl.strict_json((folder / 'PROVENANCE.json').read_bytes(), 'PROVENANCE.json')
    vl.need(isinstance(prov, dict) and prov.get('format') == 'gie-live-rekor-preservation/1', 'PROVENANCE.json: unknown format')
    run = '%s-%s' % (prov['run_id'], prov['run_attempt'])
    name = 'live-rekor-%s.zip' % run
    vl.need(folder.name == run and prov['artifact']['file'] == name, 'PROVENANCE.json names a different run')
    vl.need(sorted(p.name for p in folder.iterdir()) == sorted(['PROVENANCE.json', name]), 'unexpected files in ' + folder.name)
    data = (folder / name).read_bytes()
    vl.need(len(data) == prov['artifact']['size'] and hashlib.sha256(data).hexdigest() == prov['artifact']['sha256'],
            'the stored zip differs from its provenance record')
    dest = Path(tempfile.mkdtemp(dir=workdir)) / 'unpacked'
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = epr.main(['extract', str(folder / name), str(dest), '--digest', prov['artifact']['sha256'],
                         '--manifest-sha256', prov['manifest_sha256']])
    vl.need(code == 0, out.getvalue().strip())
    return vl.examine(vl.inventory(dest), log_key, require_manifest=True)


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
        d = self.copy()
        before = vl.inventory(d)
        self.refused(d, 'already sealed', mode='seal')
        self.assertEqual(vl.inventory(d), before)   # no refusal marker, nothing changed
        self.assertFalse((d / vl.REFUSAL).exists())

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


    # F01: mandatory proofs versus the supplementary transcript ----------------
    def unsealed(self):
        d = Path(tempfile.mkdtemp(dir=self.base)) / 'a'
        shutil.copytree(self.archive, d)
        return d

    def add_exchange(self, archive, path, response):
        """Append one GET exchange to the transcript, as the harness would record it."""
        ev = archive / 'evidence'
        index = ev / 'transcript' / 'index.jsonl'
        n = len(index.read_text().splitlines()) + 1
        name = 'transcript/%05d.res' % n
        (ev / name).write_bytes(response)
        row = {'method': 'GET', 'n': n, 'path': path, 'request': None, 'request_sha256': None, 'response': name,
               'response_sha256': hashlib.sha256(response).hexdigest(), 'status': 200, 'time': 1}
        with open(index, 'a') as f:
            f.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')
        chain = self.chain(archive)
        chain['exchanges'] = n
        self.rewrite_chain(archive, chain)
        return n

    def test_seal_report_separates_mandatory_and_supplementary(self):
        code, out = verify('check', self.sealed, self.key)
        self.assertEqual(code, 0, out)
        self.assertIn('Mandatory evidence: all of the above verified; nothing mandatory is missing or unauthenticated.', out)
        self.assertIn('Transcript (supplementary)', out)
        self.assertIn('Unverified supplementary proofs: none.', out)

    def test_unauthenticated_supplementary_proof_is_listed_not_relied_on(self):
        d = self.unsealed()
        tree_id = json.loads((d / 'pins.json').read_text())['origin'].rsplit(' - ', 1)[1]
        n = self.add_exchange(d, '/api/v1/log/proof?firstSize=21&lastSize=71&treeID=' + tree_id,
                              json.dumps({'hashes': ['00' * 32], 'rootHash': '11' * 32}).encode())
        code, out = verify('seal', d, self.key)
        self.assertEqual(code, 0, out)
        self.assertIn('UNVERIFIED supplementary proofs, not relied on', out)
        self.assertIn('#%d (21 to 71; unsigned head 21)' % n, out)
        code, out = verify('check', d, self.key)
        self.assertEqual(code, 0, out)
        self.assertIn('UNVERIFIED', out)

    def test_tampered_supplementary_proof_between_signed_heads_is_refused(self):
        d = self.unsealed()
        ev = d / 'evidence'
        index = (ev / 'transcript' / 'index.jsonl').read_text().splitlines()
        kept = {p.read_bytes() for p in (ev / 'consistency').iterdir()}
        for i, line in enumerate(index):
            row = json.loads(line)
            if '/log/proof?' in row['path'] and (ev / row['response']).read_bytes() not in kept:
                break
        else:
            self.fail('no supplementary proof in the transcript')
        proof = json.loads((ev / row['response']).read_bytes())
        self.assertTrue(proof['hashes'])
        proof['hashes'][0] = '00' * 32
        data = json.dumps(proof).encode()
        (ev / row['response']).write_bytes(data)
        row['response_sha256'] = hashlib.sha256(data).hexdigest()
        index[i] = json.dumps(row, sort_keys=True, separators=(',', ':'))
        (ev / 'transcript' / 'index.jsonl').write_text('\n'.join(index) + '\n')
        self.refused(d, 'transcript %d: tree heads are not consistent' % row['n'], mode='seal')
        self.assertFalse((d / 'SHA256SUMS').exists())

    def test_starting_head_must_be_signed(self):
        for change, reason in (
                (lambda info: info.pop('signedTreeHead'), 'log-info.json signed tree head: not a signed note'),
                (lambda info: info.update(signedTreeHead=info['signedTreeHead'].rsplit('\n\n', 1)[0] + '\n\n'),
                 'carries no signature from the pinned log key'),
                (lambda info: info.update(signedTreeHead=info['signedTreeHead'].replace(
                    info['signedTreeHead'].splitlines()[2], base64.b64encode(b'\x00' * 32).decode(), 1)),
                 'checkpoint signature does not verify')):
            with self.subTest(reason=reason):
                d = self.unsealed()
                info = json.loads((d / 'log-info.json').read_text())
                change(info)
                (d / 'log-info.json').write_text(json.dumps(info))
                self.refused(d, reason, mode='seal')
                self.assertFalse((d / 'SHA256SUMS').exists())

    def test_every_kept_entry_needs_its_signed_checkpoint(self):
        for change, reason in ((lambda p: p.pop('checkpoint'), 'inclusion proof'),
                               (lambda p: p.update(checkpoint=p['checkpoint'].rsplit('\n\n', 1)[0] + '\n\n'),
                                'carries no signature from the pinned log key')):
            with self.subTest(reason=reason):
                d = self.copy()
                p = d / 'evidence' / 'entries' / '0002.json'
                top = json.loads(p.read_bytes())
                (uid, e), = top.items()
                change(e['verification']['inclusionProof'])
                p.write_bytes(json.dumps(top).encode())
                self.rehash(d, 'entries/0002.json')
                self.refused(d, reason)

    def test_mandatory_consistency_links_only_join_signed_heads(self):
        # A link between heads that no signed checkpoint vouches for is refused,
        # even when the proof itself is internally consistent.
        d = self.copy()
        chain = self.chain(d)
        chain['consistency'][0]['to'] = {'size': 70, 'root': '22' * 32}
        self.rewrite_chain(d, chain)
        self.reseal(d)
        self.refused(d, 'consistency 20-71: unexpected link')
        # Defence in depth: if an entry's head were ever accepted without its
        # signed checkpoint being recorded, the mandatory link check refuses.
        real = vl.Log.entry
        def entry(log, raw, what, uid=None):
            result = real(log, raw, what, uid)
            if what == 'item 1 entry':
                log.heads.pop(71)
            return result
        with mock.patch.object(vl.Log, 'entry', entry):
            self.refused(self.sealed, 'consistency 20-71: a tree head without a signed checkpoint')

    def test_trust_anchor_is_chosen_by_the_checker_not_the_archive(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        d = self.copy()
        attacker = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        (d / 'rekor.pem').write_bytes(attacker)
        (d / 'served-public-key.txt').write_bytes(attacker)
        self.reseal(d)
        self.refused(d, 'rekor.pem is not the pinned Rekor log key')
        self.assertNotIn('served-public-key', re.sub(r'#.*|""".*?"""', '', VERIFIER.read_text(), flags=re.S).replace(
            "'served-public-key.txt'", '').replace('served-public-key\\\\.txt', ''))

    # F03: the seal is written last, and only after every check ----------------
    def seal_fails(self, reason, **patches):
        d = self.unsealed()
        before = vl.inventory(d)
        with contextlib.ExitStack() as stack:
            for name, value in patches.items():
                owner, attr = (vl.os, name[3:]) if name.startswith('os_') else (vl, name)
                stack.enter_context(mock.patch.object(owner, attr, value))
            code, out = verify('seal', d, self.key)
        self.assertEqual(code, 1, out)
        self.assertIn(reason, out)
        self.assertFalse(os.path.lexists(d / 'SHA256SUMS'))
        self.assertFalse(os.path.lexists(d / 'SHA256SUMS.part'))
        after = vl.inventory(d)
        self.assertIn(reason, after.pop(vl.REFUSAL).decode())
        self.assertEqual(after, before)
        self.refused(d, 'refused when it was sealed')
        return d

    def test_seal_fails_if_the_archive_changes_while_checked(self):
        real, calls = vl.inventory, [0]
        def inventory(root):
            calls[0] += 1
            files = real(root)
            if calls[0] == 2:
                files = dict(files, **{'evidence/trust.json': files['evidence/trust.json'] + b' '})
            return files
        self.seal_fails('archive changed while it was checked', inventory=inventory)

    def test_seal_fails_if_the_manifest_cannot_be_linked(self):
        self.seal_fails('injected link failure', os_link=mock.Mock(side_effect=OSError(5, 'injected link failure')))

    def test_seal_removes_the_manifest_if_the_recheck_fails(self):
        self.seal_fails('recheck failed', check_manifest=mock.Mock(side_effect=vl.Refused('recheck failed')))

    def test_seal_removes_the_manifest_if_the_folder_cannot_be_synced(self):
        self.seal_fails('injected sync failure', sync_dir=mock.Mock(side_effect=OSError(5, 'injected sync failure')))

    def test_leftover_partial_manifest_is_refused(self):
        d = self.unsealed()
        (d / 'SHA256SUMS.part').write_bytes(b'')
        self.refused(d, 'unexpected file in the archive: SHA256SUMS.part', mode='seal')
        self.assertFalse((d / 'SHA256SUMS').exists())

    def test_refusal_marker_cannot_be_sealed_over_or_checked(self):
        d = self.copy()
        (d / vl.REFUSAL).write_text('REFUSED: something\n')
        self.reseal(d)  # even with a manifest that lists the marker
        self.refused(d, 'refused when it was sealed: something')

    # Boundaries ---------------------------------------------------------------
    def test_names_the_archive_may_hold(self):
        ok = ('evidence/consistency/20-71.json', 'evidence/transcript/00001.req', 'evidence/transcript/99999.res',
              'evidence/preimages/0001.json', 'SEAL-REFUSED.txt', 'SHA256SUMS')
        bad = ('evidence/consistency/0-1.json', 'evidence/consistency/20-71.json.part', 'evidence/transcript/1.req',
               'evidence/transcript/00001.exe', 'evidence/preimages/1.json', 'evidence/preimages/00001.json',
               'SHA256SUMS.part', 'evidence/../pins.json', '/pins.json', 'evidence/chain.json/x', 'Evidence/chain.json')
        for name in ok:
            self.assertIsNotNone(vl.NAME.fullmatch(name), name)
        for name in bad:
            self.assertIsNone(vl.NAME.fullmatch(name), name)

    def test_size_and_count_limits(self):
        d = Path(tempfile.mkdtemp(dir=self.base))
        (d / 'pins.json').write_bytes(b'x' * vl.FILE_LIMIT)
        self.assertEqual(len(vl.inventory(d)['pins.json']), vl.FILE_LIMIT)
        (d / 'pins.json').write_bytes(b'x' * (vl.FILE_LIMIT + 1))
        with self.assertRaisesRegex(vl.Refused, 'file too large'):
            vl.inventory(d)
        (d / 'pins.json').write_bytes(b'x' * 10)
        (d / 'rekor.pem').write_bytes(b'x' * 10)
        with mock.patch.object(vl, 'TOTAL_LIMIT', 19), self.assertRaisesRegex(vl.Refused, 'archive too large'):
            vl.inventory(d)
        with mock.patch.object(vl, 'TOTAL_LIMIT', 20):
            self.assertEqual(len(vl.inventory(d)), 2)
        with mock.patch.object(vl, 'FILE_COUNT', 1), self.assertRaisesRegex(vl.Refused, 'archive too large'):
            vl.inventory(d)
        with mock.patch.object(vl, 'FILE_COUNT', 2):
            self.assertEqual(len(vl.inventory(d)), 2)

    def test_parser_boundaries(self):
        for data, reason in ((b'[' * 200000 + b']' * 200000, 'not valid JSON'), (b'\xff\xfe{}', 'not UTF-8'),
                             (b'{"a": NaN}', 'non-finite number'), (b'{"a": 1, "a": 1}', 'duplicate JSON key'),
                             (b'{"a": 1} x', 'not valid JSON'), (b'', 'not valid JSON')):
            with self.subTest(data=data[:12]):
                with self.assertRaisesRegex(vl.Refused, reason):
                    vl.strict_json(data, 'x')
        with self.assertRaisesRegex(vl.Refused, 'malformed line'):
            vl.check_manifest({'SHA256SUMS': b'%s ./pins.json\n' % (b'0' * 64), 'pins.json': b''})
        with self.assertRaisesRegex(vl.Refused, 'repeated or self-listed'):
            vl.check_manifest({'SHA256SUMS': b'%s  SHA256SUMS\n' % (b'0' * 64)})
        with self.assertRaisesRegex(vl.Refused, 'malformed line'):
            vl.check_manifest({'SHA256SUMS': b'%s  ../pins.json x\n' % (b'0' * 64)})

    def test_proof_lengths_are_bounded(self):
        with self.assertRaisesRegex(vl.Refused, 'invalid inclusion proof'):
            vl.inclusion_root(vl.leaf(b'x'), 0, 2, ['00' * 32] * (vl.PROOF_LIMIT + 1), 't')
        with self.assertRaisesRegex(vl.Refused, 'invalid consistency proof'):
            vl.consistent(1, 2, b'\0' * 32, b'\0' * 32, ['00' * 32] * (vl.PROOF_LIMIT + 1), 't')

    def test_every_preserved_run_in_the_repository_verifies(self):
        """ER-006: every archive kept under evidence/runs/ is retrieved and verified again,
        against the Sigstore key, on every CI run. No run has been preserved yet, so today
        this checks zero archives; test_preservation_end_to_end runs the same check on a
        synthetic kept run."""
        runs_dir = ROOT / 'evidence' / 'runs'
        runs = sorted(runs_dir.iterdir()) if runs_dir.exists() else []
        checked = 0
        for run in runs:
            with self.subTest(run=run.name):
                self.assertTrue(run.is_dir() and not run.is_symlink() and re.fullmatch('[1-9][0-9]*-[1-9][0-9]*', run.name), run)
                check_preserved_run(run, sigstore_key(), self.base)
                checked += 1
        self.assertEqual(checked, len(runs))

    # ER-002: no secret material ----------------------------------------------
    def test_credentials_are_refused(self):
        d = self.copy()
        with open(d / 'live-rekor-output.txt', 'a') as f:
            f.write('token ghp_' + 'A' * 36 + '\n')
        self.reseal(d)
        self.refused(d, 'private key material or credential in live-rekor-output.txt')

    # ER-003: the checker picks the log and shard; the archive's own trust root cannot
    def test_checker_can_pin_the_shard(self):
        for origin, code, text in ((live_fake.ORIGIN, 0, 'shard named by the checker (--origin)'),
                                   ('fixture.example - 124', 1, "not the one given with --origin"),
                                   ('rekor.sigstore.dev - 1193050959916656506', 1, "not the one given with --origin")):
            with self.subTest(origin=origin):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    got = vl.main(['check', str(self.sealed), '--log-key', str(self.key), '--origin', origin])
                self.assertEqual(got, code, out.getvalue())
                self.assertIn(text, out.getvalue())
        code, out = verify('check', self.sealed, self.key)
        self.assertIn('shard "%s" (tree ID %d), shard named by pins.json in the archive' % (live_fake.ORIGIN, live_fake.TREE_ID), out)

    def test_archive_trust_root_cannot_name_its_own_log_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519
        from gie.kernel import sign, pub, digest, canonical
        def resign(log_public=None):
            d = self.copy()
            trust = json.loads((d / 'evidence' / 'trust.json').read_bytes())
            root = ed25519.Ed25519PrivateKey.generate()   # a trust root of the archive's own making
            v02 = sign(root, 'root', 'v02_trust', trust['v02_trust']['payload'])
            cfg = dict(trust['v04_trust']['payload'], local=digest(v02))
            if log_public is not None:
                cfg['proof'] = dict(cfg['proof'], log_public=log_public)
            (d / 'evidence' / 'trust.json').write_bytes(canonical({'root_public': pub(root), 'v02_trust': v02,
                                                                   'v04_trust': sign(root, 'root', 'v04_trust', cfg)}))
            self.reseal(d)
            return d
        # The run's root key is archive-local organizational trust: re-signing it changes nothing external...
        code, out = verify('check', resign(), self.key)
        self.assertEqual(code, 0, out)
        # ...and it can never name the log: that comes only from the checker's key.
        attacker = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        self.refused(resign(attacker), 'trust config names a different log key')

    # ER-004: more negative controls ---------------------------------------------
    def test_substituted_publisher_key_is_refused(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        d = self.copy()
        (d / 'evidence' / 'publisher.pem').write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        self.reseal(d)
        self.refused(d, 'trust config names a different publisher key')

    def test_invalid_publisher_signature_is_refused(self):
        from gie.kernel import canonical
        d = self.copy()
        p = d / 'evidence' / 'bodies' / '0002.json'
        body = json.loads(p.read_bytes())
        sig = bytearray(base64.b64decode(body['spec']['signature']['content']))
        sig[-1] ^= 1
        body['spec']['signature']['content'] = base64.b64encode(bytes(sig)).decode()
        p.write_bytes(canonical(body))
        self.rehash(d, 'bodies/0002.json')
        self.refused(d, 'item 2: publisher signature does not verify')

    def test_invalid_kernel_and_root_signatures_are_refused(self):
        ev = self.sealed / 'evidence'
        trust = json.loads((ev / 'trust.json').read_bytes())
        kernel = trust['v04_trust']['payload']['kernel_public']
        batch = json.loads((ev / 'preimages' / '0001.json').read_bytes())
        self.assertEqual(vl.gie_verify(batch, 'kernel', kernel, 'v04_batch', 'b')['seq'], 1)
        flipped = dict(batch, signature=batch['signature'][:-1] + ('0' if batch['signature'][-1] != '0' else '1'))
        with self.assertRaisesRegex(vl.Refused, 'b: signature does not verify'):
            vl.gie_verify(flipped, 'kernel', kernel, 'v04_batch', 'b')
        with self.assertRaisesRegex(vl.Refused, 'b: signature does not verify'):
            vl.gie_verify(batch, 'kernel', trust['root_public'], 'v04_batch', 'b')
        # In an archive: a root signature that does not verify.
        from gie.kernel import canonical
        d = self.copy()
        v04 = trust['v04_trust']
        v04 = dict(v04, signature=v04['signature'][:-1] + ('0' if v04['signature'][-1] != '0' else '1'))
        (d / 'evidence' / 'trust.json').write_bytes(canonical(dict(trust, v04_trust=v04)))
        self.reseal(d)
        self.refused(d, 'trust.json v04_trust: signature does not verify')

    def test_mandatory_checks_survive_python_O(self):
        # python -O strips assert statements; no check on the evidence path is one.
        import ast
        paths = [VERIFIER, ROOT / '.github' / 'scripts' / 'evidence_pr.py', *sorted((ROOT / 'gie').glob('*.py'))]
        for path in paths:
            with self.subTest(path=path.name):
                found = [n.lineno for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.Assert)]
                self.assertEqual(found, [])

    # ER-005: global index versus shard-local leaf position ----------------------
    def test_both_coordinates_are_kept_under_their_own_names(self):
        for item in self.chain(self.sealed)['items']:
            (uid, e), = json.loads((self.sealed / 'evidence' / item['entry']).read_bytes()).items()
            self.assertEqual(item['uuid'], uid)
            self.assertEqual(uid[:16], '%016x' % live_fake.TREE_ID)
            self.assertEqual(item['log_index'], e['logIndex'])
            self.assertEqual(item['leaf_index'], e['verification']['inclusionProof']['logIndex'])
            self.assertEqual(item['log_index'] - item['leaf_index'], live_fake.GLOBAL_OFFSET)
            self.assertLess(item['leaf_index'], item['tree_size'])
        code, out = verify('check', self.sealed, self.key)
        self.assertIn('every global log index is the shard-local leaf index + %d' % live_fake.GLOBAL_OFFSET, out)

    def test_global_index_is_never_used_as_the_leaf_position(self):
        d = self.copy()
        chain = self.chain(d)
        chain['items'][1]['leaf_index'] = chain['items'][1]['log_index']
        self.rewrite_chain(d, chain)
        self.reseal(d)
        self.refused(d, 'item 2: chain.json metadata differs from the entry')
        d = self.copy()
        p = d / 'evidence' / 'entries' / '0002.json'
        top = json.loads(p.read_bytes())
        (uid, e), = top.items()
        e['verification']['inclusionProof']['logIndex'] = e['logIndex']
        p.write_bytes(json.dumps(top).encode())
        self.rehash(d, 'entries/0002.json')
        self.refused(d, 'item 2 entry: leaf index outside the tree')

    def test_coordinates_keep_one_offset_across_entries(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from gie.kernel import canonical
        fake = live_fake.FakeRekor()
        def raw(i, shift=0):
            e = fake.entry(i)
            e['logIndex'] += shift
            signed = {k: e[k] for k in ('body', 'integratedTime', 'logID', 'logIndex')}
            e['verification']['signedEntryTimestamp'] = base64.b64encode(
                fake.key.sign(canonical(signed), ec.ECDSA(hashes.SHA256()))).decode()
            return json.dumps({fake.uuid(i): e}).encode()
        log = vl.Log(fake.key.public_key(), live_fake.ORIGIN, live_fake.SIGNER)
        log.entry(raw(3), 'a')
        log.entry(raw(7), 'b')
        self.assertEqual(log.offset, live_fake.GLOBAL_OFFSET)
        with self.assertRaisesRegex(vl.Refused, 'c: global log index minus shard-local leaf index differs'):
            log.entry(raw(5, shift=1), 'c')
        with self.assertRaisesRegex(vl.Refused, 'd: global log index is below the shard-local leaf index'):
            vl.Log(fake.key.public_key(), live_fake.ORIGIN, live_fake.SIGNER).entry(raw(5, shift=-live_fake.GLOBAL_OFFSET - 1), 'd')

    # F04: the preservation path, end to end -----------------------------------
    def test_preservation_end_to_end(self):
        d = Path(tempfile.mkdtemp(dir=self.base))
        zpath = d / 'artifact.zip'
        with zipfile.ZipFile(zpath, 'w', zipfile.ZIP_DEFLATED) as z:
            for name in files_of(self.sealed):
                z.write(self.sealed / name, name)
        digest = hashlib.sha256(zpath.read_bytes()).hexdigest()
        manifest = hashlib.sha256((self.sealed / 'SHA256SUMS').read_bytes()).hexdigest()
        quiet = lambda argv: contextlib.redirect_stdout(io.StringIO())
        # Read-only job: unpack as data, then verify what GitHub stored.
        with quiet(None):
            self.assertEqual(epr.main(['extract', str(zpath), str(d / 'unpacked'), '--digest', 'sha256:' + digest,
                                       '--manifest-sha256', manifest]), 0)
        self.assertEqual(vl.inventory(d / 'unpacked'), vl.inventory(self.sealed))
        code, out = verify('check', d / 'unpacked', self.key)
        self.assertEqual(code, 0, out)
        # Write job: stage into a checkout, then only those two files may be added.
        repo = d / 'repo'
        git = lambda *a: subprocess.run(['git', '-C', str(repo), *a], check=True, capture_output=True)
        subprocess.run(['git', 'init', '-q', str(repo)], check=True)
        (repo / 'README.md').write_text('x\n')
        git('add', 'README.md')
        git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'init')
        args = ['stage', str(zpath), str(repo), '--digest', digest, '--manifest-sha256', manifest, '--run-id', '47647288080',
                '--attempt', '2', '--artifact-id', '5000', '--repository', 'o/r', '--commit', 'a' * 40,
                '--workflow-ref', 'o/r/.github/workflows/gie-live-rekor.yml@refs/heads/main',
                '--server-url', 'https://github.com', '--verifier', str(VERIFIER), '--body', str(d / 'body.md')]
        with quiet(None):
            self.assertEqual(epr.main(args), 0)
        run = repo / 'evidence' / 'runs' / '47647288080-2'
        self.assertEqual((run / 'live-rekor-47647288080-2.zip').read_bytes(), zpath.read_bytes())
        prov = json.loads((run / 'PROVENANCE.json').read_text())
        self.assertEqual(prov['artifact']['sha256'], digest)
        self.assertEqual(prov['manifest_sha256'], manifest)
        self.assertEqual(prov['checked_by']['verifier_sha256'], hashlib.sha256(VERIFIER.read_bytes()).hexdigest())
        self.assertNotIn(b'PRIVATE KEY', (run / 'PROVENANCE.json').read_bytes())
        # Retrieval: the copy kept in the repository is read back and verified again (ER-006).
        fixture_key = vl.p256(self.key.read_bytes(), 'fixture key')
        self.assertEqual(check_preserved_run(run, fixture_key, d)['items'], 5)
        bad = Path(tempfile.mkdtemp(dir=d)) / '47647288080-2'
        shutil.copytree(run, bad)
        z = bytearray((bad / 'live-rekor-47647288080-2.zip').read_bytes())
        z[len(z) // 2] ^= 1
        (bad / 'live-rekor-47647288080-2.zip').write_bytes(bytes(z))
        with self.assertRaisesRegex(vl.Refused, 'stored zip differs from its provenance record'):
            check_preserved_run(bad, fixture_key, d)
        with self.assertRaisesRegex(vl.Refused, 'not the pinned Rekor log key'):
            check_preserved_run(run, sigstore_key(), d)   # a fixture archive is not Sigstore evidence
        git('add', '--', 'evidence/runs/47647288080-2')
        with quiet(None):
            self.assertEqual(epr.main(['check-tree', str(repo), 'evidence/runs/47647288080-2', '--digest', digest]), 0)
        # A second change anywhere else is refused.
        (repo / 'README.md').write_text('changed\n')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(epr.main(['check-tree', str(repo), 'evidence/runs/47647288080-2', '--digest', digest]), 1)
        self.assertIn('changes outside the evidence files', out.getvalue())
        # And an unsealed archive is never staged: extract refuses it.
        zbad = d / 'unsealed.zip'
        with zipfile.ZipFile(zbad, 'w') as z:
            for name in files_of(self.archive):
                z.write(self.archive / name, name)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(epr.main(['extract', str(zbad), str(d / 'u2'), '--digest', hashlib.sha256(zbad.read_bytes()).hexdigest(),
                                       '--manifest-sha256', manifest]), 1)
        self.assertIn('never sealed', out.getvalue())
        self.assertFalse((d / 'u2').exists())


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

    def test_preimage_that_cannot_be_made_durable_stops_publication(self):
        code, archive, log = child(self.base, 'fsync-fail-preimage', 2)
        self.assertEqual(code, 1, log[-2000:])
        self.assertIn('evidence could not be made durable', log)
        ev = archive / 'evidence'
        index = [json.loads(l) for l in (ev / 'transcript' / 'index.jsonl').read_text().splitlines()]
        self.assertEqual(sum(1 for r in index if r['method'] == 'POST'), 1)   # batch 2 was never posted
        self.assertEqual(len(list((ev / 'transcript').glob('*.req'))), 1)
        chain = json.loads((ev / 'chain.json').read_text())
        self.assertEqual(chain['status'], 'incomplete')
        self.assertIn('durable', chain['error'])
        self.assertEqual([i['seq'] for i in chain['items']], [1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vl.main(['seal', str(archive), '--log-key', str(self.base / 'fixture-log-key.pem')]), 1)
        self.assertIn('did not finish', out.getvalue())
        self.assertFalse((archive / 'SHA256SUMS').exists())
        self.assertTrue((archive / vl.REFUSAL).exists())

    def test_crash_after_rekor_accepts_keeps_what_was_posted(self):
        # The process dies after Rekor accepted post 3 but before its response
        # or receipt was saved: the posted bytes and their preimages survive.
        code, archive, log = child(self.base, 'kill-after-post', 3)
        self.assertEqual(code, 9, log[-2000:])
        ev = archive / 'evidence'
        posted = sorted((ev / 'transcript').glob('*.req'))
        self.assertEqual(len(posted), 3)
        index = [json.loads(l) for l in (ev / 'transcript' / 'index.jsonl').read_text().splitlines()]
        self.assertEqual(sum(1 for r in index if r['method'] == 'POST'), 2)      # no receipt for post 3
        self.assertFalse(posted[-1].with_suffix('.res').exists())
        self.assertFalse((ev / 'chain.json').exists())
        # The exact bytes sent are kept, and the kept preimage recomputes their hash.
        third = json.loads(posted[-1].read_bytes())
        self.assertEqual(third['spec']['data']['hash']['value'], hashlib.sha256((ev / 'preimages' / '0003.json').read_bytes()).hexdigest())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(vl.main(['seal', str(archive), '--log-key', str(self.base / 'fixture-log-key.pem')]), 1)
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

    def job(self, name):
        m = re.search(r'\n  ' + re.escape(name) + r':\n(.*?)(?=\n  [a-z][a-z-]*:\n|\Z)', self.text, re.S)
        self.assertIsNotNone(m, name)
        return m.group(1)

    def permissions(self, job):
        m = re.search(r'\n    permissions:\n((?:      \S.*\n)+)', job)
        return dict(l.strip().split(': ') for l in m.group(1).splitlines()) if m else None

    def test_write_access_only_in_the_preservation_job(self):
        self.assertRegex(self.text, r'\npermissions:\n  contents: read\n')
        jobs = re.findall(r'\n  ([a-z][a-z-]*):\n    name:', self.text)
        self.assertEqual(jobs, ['live-rekor', 'evidence-check', 'evidence-pr'])
        self.assertIsNone(self.permissions(self.job('live-rekor')))     # the workflow default: contents read
        self.assertEqual(self.permissions(self.job('evidence-check')), {'actions': 'read', 'contents': 'read'})
        self.assertEqual(self.permissions(self.job('evidence-pr')),
                         {'actions': 'read', 'contents': 'write', 'pull-requests': 'write'})
        code = re.sub(r'#.*', '', self.text)
        self.assertEqual(len(re.findall(r'\bwrite\b', code)), 2)
        self.assertNotIn('secrets.', self.text)
        self.assertNotIn('workflows:', code)
        self.assertNotIn('id-token', code)

    def test_every_action_is_pinned_to_a_commit(self):
        uses = re.findall(r'uses: (\S+)', self.text)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r'^actions/[a-z-]+@[0-9a-f]{40}$')
        self.assertEqual(len(re.findall(r'persist-credentials: false', self.text)), len(re.findall(r'actions/checkout@', self.text)))
        for name in ('live-rekor', 'evidence-check', 'evidence-pr'):
            self.assertRegex(self.job(name), r'\n    timeout-minutes: [0-9]+\n')

    def test_nothing_merges_approves_or_touches_workflows(self):
        code = re.sub(r'#.*', '', self.text).lower().replace('.github/scripts/', '')
        for word in ('/merge', 'pr merge', 'merge_method', 'auto_merge', 'automerge', 'approve', '/reviews', '--force',
                     '+head', 'workflow_run', 'pull_request_target', 'git checkout', 'git rm', 'git mv', '.github/'):
            self.assertFalse(word in code, word)
        pr = self.job('evidence-pr')
        self.assertEqual(re.findall(r'git -C base add -- (\S+)', pr), ['"evidence/runs/$RUN"'])
        self.assertIn('push --quiet origin "HEAD:refs/heads/$branch"', pr)
        self.assertNotIn('git push --force', pr)

    def test_preservation_runs_only_after_a_sealed_publish_on_the_default_branch(self):
        live = self.job('live-rekor')
        self.assertIn("sealed: ${{ steps.seal.outputs.sealed }}", live)
        seal = self.step('Check and seal the evidence')
        lines = [l.strip() for l in seal.splitlines()]
        # sealed=true is written last, and only after the verifier succeeded (bash -e).
        self.assertEqual(lines[-1], 'echo "sealed=true" >> "$GITHUB_OUTPUT"')
        self.assertLess(lines.index('python -I evidence/verify_live_rekor.py seal "$RUNNER_TEMP/live-rekor"'), len(lines) - 1)
        self.assertRegex(self.text, r'\ndefaults:\n  run:\n    shell: bash\n')
        check = self.job('evidence-check')
        self.assertIn("if: needs.live-rekor.outputs.sealed == 'true' && github.ref == format('refs/heads/{0}', "
                      "github.event.repository.default_branch)", check)
        pr = self.job('evidence-pr')
        self.assertIn('needs: [live-rekor, evidence-check]', pr)
        self.assertIn("if: needs.live-rekor.outputs.sealed == 'true' && needs.evidence-check.result == 'success'", pr)

    def test_check_job_verifies_the_stored_copy_with_the_runs_own_verifier(self):
        check = self.job('evidence-check')
        self.assertIn('ref: ${{ github.sha }}', check)
        steps = re.findall(r'\n      - name: (.*)', check)
        self.assertEqual(steps[3:6], ['Download the uploaded artifact', "Unpack it and check its SHA-256s",
                                      'Verify the downloaded evidence'])
        self.assertIn('evidence_pr.py extract "$RUNNER_TEMP/download/artifact.zip" "$RUNNER_TEMP/unpacked"', check)
        self.assertIn('--digest "$ARTIFACT_DIGEST" --manifest-sha256 "$MANIFEST_SHA256"', check)
        self.assertIn('python -I evidence/verify_live_rekor.py check "$RUNNER_TEMP/unpacked"', check)
        self.assertNotIn('--log-key', check)          # the verifier's own pinned Sigstore key
        self.assertNotIn('contents: write', check)

    def test_write_job_installs_and_runs_nothing_from_the_archive(self):
        pr = self.job('evidence-pr')
        self.assertNotIn('setup-python', pr)
        self.assertNotIn('pip', pr)
        self.assertNotIn('extract', pr)
        self.assertNotIn('verify_live_rekor.py check', pr)
        self.assertEqual(re.findall(r'python3 -I (\S+)', pr), ['src/.github/scripts/evidence_pr.py'] * 3 + ['-c'])
        self.assertIn('--digest "$ZIP_SHA256"', pr)
        self.assertIn('check-tree base "evidence/runs/$RUN" --digest "$ZIP_SHA256"', pr)
        self.assertIn('core.hooksPath=/dev/null', pr)
        self.assertIn('ref: ${{ github.event.repository.default_branch }}', pr)
        # The token reaches git only for the push, and the PR call deletes the branch if it fails.
        self.assertEqual(pr.count('GIT_CONFIG_VALUE_0'), 1)
        self.assertIn('gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/heads/$branch"', pr)

    def test_failures_are_reported(self):
        for name in ('evidence-check', 'evidence-pr'):
            job = self.job(name)
            m = re.search(r'- name: Report that the evidence was not preserved\n        if: failure\(\)\n(.*)', job, re.S)
            self.assertIsNotNone(m, name)
            self.assertIn('Evidence NOT preserved', m.group(1))
            self.assertIn('::error::', m.group(1))
        self.assertNotIn('continue-on-error', self.text)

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
