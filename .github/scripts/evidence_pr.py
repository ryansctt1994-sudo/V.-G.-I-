#!/usr/bin/env python3
"""Preserve a sealed live Rekor evidence archive in the repository, through a
pull request that a person merges. Used by .github/workflows/gie-live-rekor.yml.

    artifact META.json --id ID --name NAME --run-id N --digest HEX
        check GitHub's record of the uploaded artifact before downloading it
    extract ZIP DEST --digest HEX --manifest-sha256 HEX
        (read-only job) check the zip's SHA-256, unpack it safely as data, and
        check its SHA256SUMS is the one the seal step wrote; the verifier then
        checks DEST
    stage ZIP REPO --digest HEX ... --body FILE
        (write job) copy the zip, byte for byte, and a provenance record into
        REPO/evidence/runs/<run>-<attempt>/, and write the pull request text
    check-tree REPO DEST --digest HEX
        refuse unless the only change in REPO is those two staged new files,
        as plain files, and the staged zip is the checked bytes

Standard library only, so the job holding write permission installs nothing.
The write job never unpacks or runs anything from the archive: it handles the
zip as opaque bytes whose SHA-256 must match the one checked earlier.
These checks bind this script's own code path only. The job's token can
still write elsewhere in the repository; see evidence/README.md.
"""
import argparse, hashlib, io, json, os, re, stat, subprocess, sys, zipfile
from pathlib import Path, PurePosixPath

ZIP_LIMIT = 16 << 20        # the archive is about 1 MiB; refuse anything far larger
FILE_LIMIT = 1 << 20        # same limits as evidence/verify_live_rekor.py
TOTAL_LIMIT = 64 << 20
FILE_COUNT = 20000
MANIFEST = 'SHA256SUMS'
RUNS = 'evidence/runs'
PROVENANCE = 'PROVENANCE.json'
SECRET = re.compile(rb'PRIVATE KEY|\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})')


class Refused(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refused(message)


def hex64(value, what):
    value = (value or '').strip()
    if value.startswith('sha256:'):
        value = value[7:]
    need(re.fullmatch('[0-9a-f]{64}', value) is not None, what + ' is not a SHA-256 hex digest')
    return value


def digits(value, what):
    need(isinstance(value, str) and re.fullmatch('[1-9][0-9]{0,19}', value) is not None, what + ' is not a positive number')
    return value


def read_zip(path, digest):
    path = Path(path)
    st = os.lstat(path)
    need(stat.S_ISREG(st.st_mode), 'archive is not a regular file')
    need(0 < st.st_size <= ZIP_LIMIT, 'archive is empty or larger than %d bytes' % ZIP_LIMIT)
    data = path.read_bytes()
    need(len(data) == st.st_size, 'archive changed while it was read')
    got = hashlib.sha256(data).hexdigest()
    need(got == hex64(digest, 'expected digest'), 'archive SHA-256 %s differs from the uploaded artifact digest' % got)
    return data, got


def member_name(info):
    name = info.filename
    need(name and '\\' not in name and '\x00' not in name and not name.startswith('/'), 'unsafe name in the zip: %r' % name)
    parts = name.rstrip('/').split('/')
    need(all(p not in ('', '.', '..') and ':' not in p for p in parts), 'unsafe name in the zip: %r' % name)
    return '/'.join(parts), name.endswith('/')


def safe_members(data):
    """Return {name: bytes} for the regular files in the zip, refusing anything unsafe."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, OSError) as e:
        raise Refused('not a valid zip: %s' % e) from None
    need(len(infos) <= FILE_COUNT, 'too many entries in the zip')
    files, total = {}, 0
    for info in infos:
        name, is_dir = member_name(info)
        mode = info.external_attr >> 16
        kind = stat.S_IFMT(mode)
        need(not info.flag_bits & 0x1, 'encrypted entry in the zip: ' + name)
        need(kind in (0, stat.S_IFREG, stat.S_IFDIR), 'link or special file in the zip: ' + name)
        if is_dir or kind == stat.S_IFDIR:
            need(info.file_size == 0, 'directory entry with data: ' + name)
            continue
        need(name not in files, 'repeated name in the zip: ' + name)
        need(info.file_size <= FILE_LIMIT, 'file too large in the zip: ' + name)
        try:
            with z.open(info) as f:
                body = f.read(FILE_LIMIT + 1)
        except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, EOFError) as e:
            raise Refused('unreadable entry %s: %s' % (name, e)) from None
        need(len(body) == info.file_size, 'entry size differs from the zip directory: ' + name)
        total += len(body)
        need(total <= TOTAL_LIMIT, 'zip expands to more than %d bytes' % TOTAL_LIMIT)
        need(not SECRET.search(body), 'private key or credential material in ' + name)
        files[name] = body
    return files


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        need(os.write(fd, data) == len(data), 'short write: %s' % path)
        os.fsync(fd)
    finally:
        os.close(fd)


def under(base, path):
    base, path = os.path.realpath(base), os.path.realpath(path)
    return os.path.commonpath([base, path]) == base


# Commands -------------------------------------------------------------------
def cmd_artifact(a):
    meta = json.loads(Path(a.meta).read_text(encoding='utf-8'))
    need(isinstance(meta, dict), 'artifact record is not an object')
    need(str(meta.get('id')) == digits(a.id, 'artifact id'), 'artifact record is for a different artifact')
    need(meta.get('name') == a.name, 'artifact is named %r, expected %r' % (meta.get('name'), a.name))
    need(meta.get('expired') is False, 'artifact has expired')
    size = meta.get('size_in_bytes')
    need(type(size) is int and 0 < size <= ZIP_LIMIT, 'artifact is empty or too large')
    run = meta.get('workflow_run') or {}
    need(str(run.get('id')) == digits(a.run_id, 'run id'), 'artifact was not uploaded by this run')
    expected = hex64(a.digest, 'expected digest')
    # GitHub's record carries the digest too (newer API versions); when it
    # does, it must agree with the one the upload step reported.
    if meta.get('digest') is not None:
        need(hex64(meta.get('digest'), "GitHub's recorded digest") == expected,
             "GitHub's recorded digest differs from the one the upload step reported")
    print('artifact %s (%s, %d bytes) from run %s' % (a.id, a.name, size, a.run_id))


def cmd_extract(a):
    data, got = read_zip(a.zip, a.digest)
    files = safe_members(data)
    need(MANIFEST in files, 'the archive was never sealed: no SHA256SUMS')
    need(hashlib.sha256(files[MANIFEST]).hexdigest() == hex64(a.manifest_sha256, 'expected manifest digest'),
         'SHA256SUMS differs from the one the seal step wrote')
    dest = Path(a.dest)
    need(not os.path.lexists(dest), 'destination already exists: %s' % dest)
    dest.mkdir(parents=True)
    for name, body in sorted(files.items()):
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        need(under(dest, target.parent) and not target.parent.is_symlink(), 'path escapes the destination: ' + name)
        write_new(target, body)
    print('archive %s: %d files unpacked as data, SHA256SUMS is the sealed one' % (got, len(files)))


def run_paths(run_id, attempt):
    run = '%s-%s' % (digits(run_id, 'run id'), digits(attempt, 'run attempt'))
    return run, '%s/%s' % (RUNS, run), 'live-rekor-%s.zip' % run


def cmd_stage(a):
    data, got = read_zip(a.zip, a.digest)
    run, rel, zip_name = run_paths(a.run_id, a.attempt)
    need(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/(?!\.\.?$)[A-Za-z0-9_.-]{1,100}', a.repository) is not None,
         'bad repository name')
    need(re.fullmatch('[0-9a-f]{40}', a.commit) is not None, 'bad commit')
    need(re.fullmatch(re.escape(a.repository) + r'/\.github/workflows/gie-live-rekor\.yml@refs/heads/[A-Za-z0-9._/-]{1,200}',
                      a.workflow_ref) is not None and '..' not in a.workflow_ref, 'bad workflow ref')
    need(a.server_url == 'https://github.com', 'unexpected server URL')
    repo = Path(a.repo)
    need((repo / '.git').is_dir() and not repo.is_symlink(), 'not a git checkout: %s' % repo)
    body_path = Path(a.body)
    need(not under(repo, body_path.parent), 'the pull request text must be written outside the checkout')
    # Every directory from the checkout down to the run's folder is real, never a link.
    current = repo
    for part in PurePosixPath(rel).parts:
        current = current / part
        need(not current.is_symlink(), 'link in the destination path: ' + str(current))
        need(not current.exists() or current.is_dir(), 'not a directory: ' + str(current))
    dest = repo / rel
    need(not os.path.lexists(dest), 'evidence for run %s is already in the repository' % run)
    verifier = Path(a.verifier).read_bytes()
    provenance = {
        'format': 'gie-live-rekor-preservation/1',
        'repository': a.repository,
        'run_id': int(a.run_id),
        'run_attempt': int(a.attempt),
        'run_url': '%s/%s/actions/runs/%s/attempts/%s' % (a.server_url, a.repository, a.run_id, a.attempt),
        'workflow_commit': a.commit,
        'workflow_ref': a.workflow_ref,
        'artifact': {'id': int(digits(a.artifact_id, 'artifact id')), 'name': 'live-rekor-' + run,
                     'sha256': got, 'size': len(data), 'file': zip_name},
        'manifest_sha256': hex64(a.manifest_sha256, 'manifest digest'),
        'checked_by': {'verifier': 'evidence/verify_live_rekor.py', 'verifier_sha256': hashlib.sha256(verifier).hexdigest(),
                       'commit': a.commit, 'key': 'the Sigstore Rekor key pinned in the verifier'},
        'custody': 'this repository only; not independently administered custody',
        'audit_lifetime': 'not declared',
        'note': ('The zip is the artifact exactly as uploaded; its SHA-256 equals the digest GitHub recorded. '
                 'Added by a pull request that a person merges; the job that opened it cannot merge it.'),
    }
    dest.mkdir(parents=True)
    write_new(dest / zip_name, data)
    write_new(dest / PROVENANCE, (json.dumps(provenance, indent=2, sort_keys=True) + '\n').encode('ascii'))
    run_url = provenance['run_url']
    text = '\n'.join([
        f'Adds the sealed evidence archive from [live Rekor run {a.run_id}, attempt {a.attempt}]({run_url}), exactly as uploaded, so it outlives the 90-day artifact limit.',
        '',
        f'- `{rel}/{zip_name}`: the artifact zip, {len(data)} bytes, SHA-256 `{got}` (the digest GitHub recorded at upload).',
        f'- `{rel}/{PROVENANCE}`: where it came from and what checked it.',
        '',
        f'Before this pull request was opened, a separate read-only job downloaded the artifact, checked its SHA-256 against the upload, '
        f'checked that its `SHA256SUMS` (SHA-256 `{provenance["manifest_sha256"]}`) is the one the seal step wrote, '
        f'and ran `evidence/verify_live_rekor.py` from commit `{a.commit}` against it with the Sigstore key pinned in the verifier.',
        '',
        'This job only adds files under `evidence/runs/`. It never merges or approves: merging is your decision. '
        'To check the archive yourself, see `evidence/README.md`.',
        '',
        'Keeping it here is repository storage, not independently administered custody, and no audit lifetime has been declared '
        '(ER-006 in `docs/evidence-retention-requirements.md`).',
        '',
    ])
    write_new(body_path, text.encode('utf-8'))
    print(rel)


def git_lines(repo, *args):
    out = subprocess.run(['git', '-C', str(repo), *args], check=True, capture_output=True).stdout
    return [x.decode('utf-8', 'surrogateescape') for x in out.split(b'\0') if x]


def cmd_check_tree(a):
    rel = a.dest.rstrip('/')
    m = re.fullmatch(r'evidence/runs/([1-9][0-9]{0,19}-[1-9][0-9]{0,19})', rel)
    need(m is not None, 'destination is not a run folder under evidence/runs/')
    expected = {'%s/live-rekor-%s.zip' % (rel, m.group(1)), '%s/%s' % (rel, PROVENANCE)}
    status = git_lines(a.repo, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=no')
    changes = {}
    for entry in status:
        need(len(entry) > 3 and entry[2] == ' ', 'unexpected git status entry: %r' % entry)
        changes[entry[3:]] = entry[:2]
    outside = sorted(p for p in changes if p not in expected)
    need(not outside, 'changes outside the evidence files: %s' % outside[:5])
    need(set(changes) == expected and all(v == 'A ' for v in changes.values()),
         'expected exactly two new staged files, got %s' % sorted(changes.items()))
    staged = set(git_lines(a.repo, 'diff', '--cached', '--name-only', '-z', '--no-renames'))
    need(staged == expected, 'staged files differ from the evidence files')
    # What git will commit is exactly the bytes on disk: no link, no
    # attribute-driven conversion of the zip.
    for entry in git_lines(a.repo, 'ls-files', '--stage', '-z', '--', rel):
        meta, _, path = entry.partition('\t')
        need(meta.split()[0] == '100644', 'staged with an unexpected mode: ' + path)
    zip_path = '%s/live-rekor-%s.zip' % (rel, m.group(1))
    blob = subprocess.run(['git', '-C', str(a.repo), 'cat-file', 'blob', ':' + zip_path],
                          check=True, capture_output=True).stdout
    need(hashlib.sha256(blob).hexdigest() == hex64(a.digest, 'expected digest'),
         'the staged zip differs from the checked artifact')
    print('only %s is added' % ', '.join(sorted(expected)))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('artifact'); s.add_argument('meta'); s.add_argument('--id', required=True)
    s.add_argument('--name', required=True); s.add_argument('--run-id', required=True)
    s.add_argument('--digest', required=True)
    s = sub.add_parser('extract'); s.add_argument('zip'); s.add_argument('dest')
    s.add_argument('--digest', required=True); s.add_argument('--manifest-sha256', required=True)
    s = sub.add_parser('stage'); s.add_argument('zip'); s.add_argument('repo')
    for name in ('--digest', '--manifest-sha256', '--run-id', '--attempt', '--artifact-id', '--repository',
                 '--commit', '--workflow-ref', '--server-url', '--verifier', '--body'):
        s.add_argument(name, required=True)
    s = sub.add_parser('check-tree'); s.add_argument('repo'); s.add_argument('dest'); s.add_argument('--digest', required=True)
    a = p.parse_args(argv)
    try:
        {'artifact': cmd_artifact, 'extract': cmd_extract, 'stage': cmd_stage, 'check-tree': cmd_check_tree}[a.cmd](a)
    except Refused as e:
        print('REFUSED: ' + str(e))
        return 1
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        print('REFUSED: %s: %s' % (type(e).__name__, e))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
