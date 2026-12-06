"""Tests for evidence_pr.py, which keeps a sealed live Rekor archive in the
repository through a pull request.

No network and no GitHub: zips are built here, and the git checks run against
a throwaway local repository. The end-to-end path with a real sealed archive
and the verifier is in tests/test_live_evidence.py.
"""
import contextlib, hashlib, importlib.util, io, json, os, stat, subprocess, tempfile, unittest, warnings, zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('evidence_pr', HERE / 'evidence_pr.py')
ep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ep)

MANIFEST_BYTES = b'0' * 64 + b'  pins.json\n'
RUN, ATTEMPT = '47647288080', '1'
DEST = 'evidence/runs/%s-%s' % (RUN, ATTEMPT)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = ep.main([str(a) for a in argv])
    return code, out.getvalue()


def build(path, entries):
    """entries: (name, data) or (ZipInfo, data). Returns the zip's bytes."""
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')     # zipfile warns about duplicate names
        with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
            for name, data in entries:
                z.writestr(name, data)
    return Path(path).read_bytes()


def info(name, mode):
    i = zipfile.ZipInfo(name)
    i.external_attr = mode << 16
    return i


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Path(self.tmp.name)

    def good_zip(self, extra=()):
        return self.d / 'a.zip', build(self.d / 'a.zip', [('SHA256SUMS', MANIFEST_BYTES), ('pins.json', b'{}'),
                                                         ('evidence/chain.json', b'{}'), *extra])

    def refused(self, reason, *argv):
        code, out = run(*argv)
        self.assertEqual(code, 1, out)
        self.assertIn('REFUSED', out)
        self.assertIn(reason, out)


class Extract(Base):
    def extract(self, data, dest=None, digest=None, manifest=None):
        z = self.d / 'x.zip'
        z.write_bytes(data)
        return ('extract', z, dest or self.d / 'out', '--digest', digest or sha(data),
                '--manifest-sha256', manifest or sha(MANIFEST_BYTES))

    def test_good_archive_unpacks_as_data(self):
        z, data = self.good_zip()
        code, out = run('extract', z, self.d / 'out', '--digest', 'sha256:' + sha(data), '--manifest-sha256', sha(MANIFEST_BYTES))
        self.assertEqual(code, 0, out)
        self.assertEqual((self.d / 'out' / 'evidence' / 'chain.json').read_bytes(), b'{}')
        self.assertEqual(sorted(p.relative_to(self.d / 'out').as_posix() for p in (self.d / 'out').rglob('*') if p.is_file()),
                         ['SHA256SUMS', 'evidence/chain.json', 'pins.json'])

    def test_unsafe_names_are_refused(self):
        for name in ('../pins.json', 'evidence/../../x', '/etc/x', 'evidence\\x', 'C:x', 'evidence//x', './x', 'evidence/./x'):
            with self.subTest(name=name):
                data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), (name, b'x')])
                self.refused('unsafe name', *self.extract(data))
                self.assertFalse((self.d / 'out').exists())

    def test_links_and_special_files_are_refused(self):
        for mode in (stat.S_IFLNK | 0o777, stat.S_IFCHR | 0o644, stat.S_IFIFO | 0o644):
            with self.subTest(mode=oct(mode)):
                data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), (info('evidence/x', mode), b'/etc/passwd')])
                self.refused('link or special file', *self.extract(data))

    def test_encrypted_entry_is_refused(self):
        data = bytearray(build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES)]))
        for sig, offset in ((b'PK\x03\x04', 6), (b'PK\x01\x02', 8)):
            at = data.index(sig) + offset
            data[at] |= 1
        self.refused('encrypted entry', *self.extract(bytes(data)))

    def test_repeated_names_are_refused(self):
        data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), ('pins.json', b'1'), ('pins.json', b'2')])
        self.refused('repeated name', *self.extract(data))

    def test_directory_entries_with_data_are_refused(self):
        data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), (info('evidence/', stat.S_IFDIR | 0o755), b'x')])
        self.refused('directory entry with data', *self.extract(data))

    def test_size_limits(self):
        with mock.patch.object(ep, 'FILE_LIMIT', 4):
            ok = build(self.d / 'b.zip', [('SHA256SUMS', b'abcd'), ('pins.json', b'1234')])
            self.assertEqual(run(*self.extract(ok, manifest=sha(b'abcd')))[0], 0)
            big = build(self.d / 'c.zip', [('SHA256SUMS', b'abcd'), ('pins.json', b'12345')])
            self.refused('file too large', *self.extract(big, dest=self.d / 'o2', manifest=sha(b'abcd')))
        with mock.patch.object(ep, 'TOTAL_LIMIT', 7):
            data = build(self.d / 'd.zip', [('SHA256SUMS', b'abcd'), ('pins.json', b'1234')])
            self.refused('expands to more than', *self.extract(data, dest=self.d / 'o3', manifest=sha(b'abcd')))
        with mock.patch.object(ep, 'FILE_COUNT', 1):
            data = build(self.d / 'e.zip', [('SHA256SUMS', b'abcd'), ('pins.json', b'1234')])
            self.refused('too many entries', *self.extract(data, dest=self.d / 'o4', manifest=sha(b'abcd')))
        z, data = self.good_zip()
        with mock.patch.object(ep, 'ZIP_LIMIT', len(data) - 1):
            self.refused('larger than', *self.extract(data, dest=self.d / 'o5'))
        self.refused('empty or larger', *self.extract(b'', dest=self.d / 'o6', digest=sha(b'')))

    def test_compression_bomb_is_bounded(self):
        with mock.patch.object(ep, 'FILE_LIMIT', 1000):
            data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), ('pins.json', b'\0' * 100000)])
            self.assertLess(len(data), 1000)
            self.refused('file too large', *self.extract(data))

    def test_digests_must_match(self):
        z, data = self.good_zip()
        self.refused('differs from the uploaded artifact digest', *self.extract(data, digest='1' * 64))
        self.refused('not a SHA-256 hex digest', *self.extract(data, digest='abc'))
        self.refused('SHA256SUMS differs from the one the seal step wrote', *self.extract(data, manifest='1' * 64))

    def test_unsealed_archive_is_refused(self):
        data = build(self.d / 'b.zip', [('pins.json', b'{}')])
        self.refused('never sealed', *self.extract(data))

    def test_credentials_are_refused(self):
        for secret in (b'-----BEGIN EC PRIVATE KEY-----', b'token ghp_' + b'A' * 36, b'github_pat_' + b'a1_' * 12):
            with self.subTest(secret=secret[:12]):
                data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), ('live-rekor-output.txt', secret)])
                self.refused('private key or credential', *self.extract(data))

    def test_not_a_zip_and_existing_destination(self):
        self.refused('not a valid zip', *self.extract(b'PK\x03\x04 not really'))
        z, data = self.good_zip()
        (self.d / 'out').mkdir()
        self.refused('destination already exists', *self.extract(data))

    def test_file_and_folder_with_the_same_name_fail(self):
        data = build(self.d / 'b.zip', [('SHA256SUMS', MANIFEST_BYTES), ('evidence', b'x'), ('evidence/chain.json', b'{}')])
        self.refused('', *self.extract(data))


class Artifact(Base):
    def meta(self, **change):
        m = {'id': 5000, 'name': 'live-rekor-%s-%s' % (RUN, ATTEMPT), 'expired': False, 'size_in_bytes': 1234,
             'workflow_run': {'id': int(RUN)}, 'digest': 'sha256:' + 'a' * 64}
        m.update(change)
        path = self.d / 'meta.json'
        path.write_text(json.dumps({k: v for k, v in m.items() if v is not ...}))
        return ('artifact', path, '--id', '5000', '--name', 'live-rekor-%s-%s' % (RUN, ATTEMPT), '--run-id', RUN, '--digest', 'a' * 64)

    def test_good_record(self):
        self.assertEqual(run(*self.meta())[0], 0)
        self.assertEqual(run(*self.meta(digest=...))[0], 0)    # older API versions omit the digest

    def test_bad_records(self):
        for change, reason in (({'id': 5001}, 'different artifact'), ({'name': 'other'}, 'expected'),
                               ({'expired': True}, 'expired'), ({'expired': ...}, 'expired'),
                               ({'size_in_bytes': 0}, 'empty or too large'), ({'size_in_bytes': True}, 'empty or too large'),
                               ({'size_in_bytes': ep.ZIP_LIMIT + 1}, 'empty or too large'),
                               ({'workflow_run': {'id': 1}}, 'not uploaded by this run'),
                               ({'digest': 'sha256:' + 'b' * 64}, 'recorded digest differs')):
            with self.subTest(reason=reason, change=change):
                self.refused(reason, *self.meta(**change))


class Stage(Base):
    def setUp(self):
        super().setUp()
        self.repo = self.d / 'repo'
        subprocess.run(['git', 'init', '-q', str(self.repo)], check=True)
        self.git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '--allow-empty', '-m', 'init')
        self.verifier = self.d / 'verify_live_rekor.py'
        self.verifier.write_text('# verifier\n')
        self.zip, self.data = self.good_zip()

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True, capture_output=True).stdout

    def stage(self, **change):
        a = {'digest': sha(self.data), 'manifest-sha256': sha(MANIFEST_BYTES), 'run-id': RUN, 'attempt': ATTEMPT,
             'artifact-id': '5000', 'repository': 'owner/V.-G.-I-', 'commit': 'c' * 40,
             'workflow-ref': 'owner/V.-G.-I-/.github/workflows/gie-live-rekor.yml@refs/heads/main', 'server-url': 'https://github.com',
             'verifier': str(self.verifier), 'body': str(self.d / 'body.md')}
        a.update(change)
        argv = ['stage', self.zip, change.pop('repo', self.repo)]
        for k, v in a.items():
            if k != 'repo':
                argv += ['--' + k, v]
        return argv

    def check_tree(self, dest=DEST, digest=None):
        return ('check-tree', self.repo, dest, '--digest', digest or sha(self.data))

    def test_stage_writes_exact_bytes_and_provenance(self):
        code, out = run(*self.stage())
        self.assertEqual(code, 0, out)
        self.assertEqual(out.strip(), DEST)
        dest = self.repo / DEST
        self.assertEqual(sorted(p.name for p in dest.iterdir()), ['PROVENANCE.json', 'live-rekor-%s-%s.zip' % (RUN, ATTEMPT)])
        self.assertEqual((dest / ('live-rekor-%s-%s.zip' % (RUN, ATTEMPT))).read_bytes(), self.data)
        prov = json.loads((dest / 'PROVENANCE.json').read_text())
        self.assertEqual(prov['format'], 'gie-live-rekor-preservation/1')
        self.assertEqual(prov['artifact'], {'id': 5000, 'name': 'live-rekor-%s-%s' % (RUN, ATTEMPT), 'sha256': sha(self.data),
                                            'size': len(self.data), 'file': 'live-rekor-%s-%s.zip' % (RUN, ATTEMPT)})
        self.assertEqual(prov['checked_by']['verifier_sha256'], sha(self.verifier.read_bytes()))
        self.assertEqual(prov['run_url'], 'https://github.com/owner/V.-G.-I-/actions/runs/%s/attempts/%s' % (RUN, ATTEMPT))
        # ER-006: execution identity, and what this copy is and is not.
        self.assertEqual(prov['workflow_commit'], 'c' * 40)
        self.assertEqual(prov['workflow_ref'], 'owner/V.-G.-I-/.github/workflows/gie-live-rekor.yml@refs/heads/main')
        self.assertEqual(prov['custody'], 'this repository only; not independently administered custody')
        self.assertEqual(prov['audit_lifetime'], 'not declared')
        body = (self.d / 'body.md').read_text()
        self.assertIn(sha(self.data), body)
        self.assertIn('never merges or approves', body)
        self.assertIn('not independently administered custody, and no audit lifetime has been declared', body)
        # Nothing else in the checkout changed.
        self.assertEqual(self.git('status', '--porcelain', '--untracked-files=all').decode().split('\n')[:-1],
                         ['?? %s/PROVENANCE.json' % DEST, '?? %s/live-rekor-%s-%s.zip' % (DEST, RUN, ATTEMPT)])

    def test_bad_inputs_are_refused(self):
        for change, reason in (({'run-id': '0'}, 'run id'), ({'run-id': '01'}, 'run id'), ({'run-id': '1/2'}, 'run id'),
                               ({'attempt': '-1'}, 'run attempt'), ({'artifact-id': 'x'}, 'artifact id'),
                               ({'repository': 'o/r/x'}, 'bad repository'), ({'repository': '../r'}, 'bad repository'),
                               ({'commit': 'c' * 39}, 'bad commit'), ({'server-url': 'https://evil.example'}, 'server URL'),
                               ({'workflow-ref': 'other/repo/.github/workflows/gie-live-rekor.yml@refs/heads/main'}, 'workflow ref'),
                               ({'workflow-ref': 'owner/V.-G.-I-/.github/workflows/other.yml@refs/heads/main'}, 'workflow ref'),
                               ({'workflow-ref': 'owner/V.-G.-I-/.github/workflows/gie-live-rekor.yml@refs/pull/1/merge'}, 'workflow ref'),
                               ({'workflow-ref': 'owner/V.-G.-I-/.github/workflows/gie-live-rekor.yml@refs/heads/a/../b'}, 'workflow ref'),
                               ({'digest': '1' * 64}, 'differs from the uploaded artifact digest'),
                               ({'manifest-sha256': 'x'}, 'manifest digest'),
                               ({'body': str(self.repo / 'body.md')}, 'outside the checkout'),
                               ({'repo': self.d}, 'not a git checkout')):
            with self.subTest(change=change):
                self.refused(reason, *self.stage(**change))
                self.assertFalse((self.repo / 'evidence').exists())

    def test_existing_run_folder_is_refused(self):
        (self.repo / DEST).mkdir(parents=True)
        self.refused('already in the repository', *self.stage())

    def test_links_in_the_destination_are_refused(self):
        elsewhere = self.d / 'elsewhere'
        elsewhere.mkdir()
        (self.repo / 'evidence').mkdir()
        (self.repo / 'evidence' / 'runs').symlink_to(elsewhere)
        self.refused('link in the destination path', *self.stage())
        self.assertEqual(list(elsewhere.iterdir()), [])
        (self.repo / 'evidence' / 'runs').unlink()
        (self.repo / 'evidence' / 'runs').write_text('x')
        self.refused('not a directory', *self.stage())

    def test_only_the_two_evidence_files_may_change(self):
        self.assertEqual(run(*self.stage())[0], 0)
        self.git('add', '--', DEST)
        self.assertEqual(run(*self.check_tree())[0], 0, run(*self.check_tree())[1])
        # An untracked file elsewhere, a changed tracked file, or an extra file in the run folder.
        for make, undo in ((lambda: (self.repo / 'x.txt').write_text('x'), lambda: (self.repo / 'x.txt').unlink()),
                           (lambda: (self.repo / '.github').mkdir() or (self.repo / '.github' / 'w.yml').write_text('x'),
                            lambda: (self.repo / '.github' / 'w.yml').unlink() or (self.repo / '.github').rmdir()),
                           (lambda: (self.repo / DEST / 'extra.json').write_text('{}'), lambda: (self.repo / DEST / 'extra.json').unlink())):
            make()
            self.refused('changes outside the evidence files', *self.check_tree())
            undo()
        self.assertEqual(run(*self.check_tree())[0], 0)

    def test_tracked_files_are_untouchable(self):
        (self.repo / 'README.md').write_text('a\n')
        self.git('add', 'README.md')
        self.git('-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'readme')
        self.assertEqual(run(*self.stage())[0], 0)
        self.git('add', '--', DEST)
        (self.repo / 'README.md').write_text('b\n')
        self.refused('changes outside the evidence files', *self.check_tree())
        self.git('add', 'README.md')
        self.refused('changes outside the evidence files', *self.check_tree())

    def test_staged_content_must_be_the_checked_bytes(self):
        self.assertEqual(run(*self.stage())[0], 0)
        zip_path = self.repo / DEST / ('live-rekor-%s-%s.zip' % (RUN, ATTEMPT))
        zip_path.write_bytes(b'other')
        self.git('add', '--', DEST)
        self.refused('the staged zip differs from the checked artifact', *self.check_tree())
        zip_path.unlink()
        zip_path.symlink_to('PROVENANCE.json')
        self.git('add', '--', DEST)
        self.refused('unexpected mode', *self.check_tree())

    def test_partly_staged_or_modified_after_staging(self):
        self.assertEqual(run(*self.stage())[0], 0)
        self.git('add', '--', DEST + '/PROVENANCE.json')
        self.refused('expected exactly two new staged files', *self.check_tree())
        self.git('add', '--', DEST)
        with open(self.repo / DEST / 'PROVENANCE.json', 'a') as f:
            f.write(' ')
        self.refused('expected exactly two new staged files', *self.check_tree())

    def test_destination_must_be_a_run_folder(self):
        for dest in ('evidence/runs', 'evidence/runs/1', 'evidence/runs/0-1', 'evidence/runs/../x/1-1', 'evidence/other/1-1',
                     '.github/workflows/1-1', 'evidence/runs/1-1/x'):
            with self.subTest(dest=dest):
                self.refused('not a run folder', *self.check_tree(dest=dest))


class Source(unittest.TestCase):
    def test_standard_library_only_and_no_asserts(self):
        source = (HERE / 'evidence_pr.py').read_text()
        imports = set()
        for line in source.splitlines():
            if line.startswith(('import ', 'from ')):
                imports.update(x.strip().split()[0] for x in line.split(' ', 1)[1].split(' import ')[0].split(','))
        self.assertEqual(imports - {'argparse', 'hashlib', 'io', 'json', 'os', 're', 'stat', 'subprocess', 'sys', 'zipfile',
                                    'pathlib'}, set())
        self.assertNotIn('assert ', source)
        self.assertNotIn('shell=True', source)


if __name__ == '__main__':
    unittest.main()
