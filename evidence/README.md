# Live Rekor evidence

A publish run of the **GIE live Rekor test** workflow puts a few throwaway
hashedrekord entries on the public Rekor log. Rekor keeps only a SHA-256 hash,
a signature and a public key for each one. This folder explains the evidence a
publish run now keeps so that anyone can check, without trusting the run, what
each of those hashes commits to, and holds the script that checks it.

Labels used here:

- **TESTED**: exercised by this repository's tests, normally and under `python -O`.
- **MODELED**: exercised only against a stand-in, or argued from documentation.
- **PROPOSED**: not built or adopted.

The requirements this evidence is assessed against, ER-001 to ER-006, are a
**PROPOSED** specification (parent GIE-012, not ratified):
[docs/evidence-retention-requirements.md](../docs/evidence-retention-requirements.md).
How each clause is met, with code and test references, is in
[docs/evidence-retention-compliance.md](../docs/evidence-retention-compliance.md).

## What a publish run keeps

Everything below is in the run's artifact, `live-rekor-<run id>-<attempt>.zip`.
The harness writes each file as the run goes, outside its temporary folder, so a
run that fails still keeps what it published. No private key is ever written.

| File | What it is |
| --- | --- |
| `rekor.pem`, `pins.json` | The pinned Rekor log key, its log ID, the shard origin, the signed tree head read before publishing, and where the key came from (`key_source`) |
| `log-info.json`, `served-public-key.txt`, `preflight.json` | Rekor's raw answers to the preflight, and its diagnostics |
| `live-rekor-output.txt` | The run's own output |
| `evidence/preimages/NNNN.json` | The exact bytes of each batch whose SHA-256 was published. Written before the batch is posted |
| `evidence/bodies/NNNN.json` | The exact hashedrekord body sent to Rekor for that batch |
| `evidence/entries/NNNN.json` | Rekor's response, byte for byte, when the run fetched the entry back: body, signed entry timestamp, inclusion proof and signed checkpoint |
| `evidence/consistency/A-B.json` | Rekor's consistency proof from tree size A to B, linking the starting tree head to every head in the entries |
| `evidence/publisher.pem` | The run's throwaway publisher public key |
| `evidence/trust.json` | The run's root public key and root-signed trust configs, which name the kernel, log and publisher keys |
| `evidence/transcript/` | Every request to and response from Rekor during the run (`index.jsonl` plus `NNNNN.req` and `NNNNN.res`) |
| `evidence/chain.json` | Index of the above, with each file's SHA-256 and each entry's UUID, global `log_index` and shard-local `leaf_index` (kept apart, see [Formats and algorithms](#formats-and-algorithms)); `status` is `complete` only for a run that finished |
| `SHA256SUMS` | SHA-256 of every other file, written by the seal step only when every check below passed |
| `SEAL-REFUSED.txt` | Present instead of `SHA256SUMS` when sealing was refused: the reason. The other files are kept for diagnosis and are not verified evidence |

The upload is kept for 90 days, the most GitHub allows for a public repository.
See [Keeping it longer](#keeping-it-longer).

### How durable the files are

Each file is written to a temporary name, flushed with `fsync`, renamed into
place, and its folder is flushed too. If any of that fails, the run stops with
an error before it posts anything more, so a batch whose preimage could not be
kept is never published.

- **Process exit (TESTED):** the files survive the harness being killed at any
  point, including after Rekor accepted an entry but before its response was
  saved. What was posted is kept: the preimage and the exact bytes sent
  (`transcript/NNNNN.req`). An injected `fsync` failure on a preimage stops the
  run before that batch is posted and leaves an incomplete chain.
- **Host crash or power loss (not tested):** depends on the runner's storage
  honoring `fsync`.
- **After the job:** GitHub discards the runner, so the files outlive the job
  only through the upload, and, for runs on the default branch, the evidence
  pull request described below.

## Checking an archive

1. Download the artifact from the run's page and check its SHA-256 against the
   digest in the run's "Upload results" log ("SHA256 digest of uploaded artifact is ...").
   For a run kept in the repository, the zip is
   `evidence/runs/<run id>-<attempt>/live-rekor-<run id>-<attempt>.zip`; its
   SHA-256 must equal `artifact.sha256` in the `PROVENANCE.json` beside it and
   the digest in the run's log.
2. Unzip it into a new, empty folder.
3. Get Rekor's public key yourself, from Sigstore's `trusted_root.json`
   (distributed through `tuf-repo-cdn.sigstore.dev`; the `tlogs` entry whose
   `baseUrl` is `https://rekor.sigstore.dev`). Save it as a PEM file. If you skip
   this, the script uses its own copy, which is the one pinned in the workflow.
4. Take `verify_live_rekor.py` from a commit on the default branch that you or
   a reviewer have read, not from the archive or from the branch a run used.
   Its SHA-256 is listed in the `SHA256SUMS` at the repository root of that
   commit. A kept run's `PROVENANCE.json` records the SHA-256 of the verifier
   that checked it in the workflow; if the two differ, read the change before
   trusting either.
5. Run, with Python 3.10 or later and the `cryptography` package:

   ```
   python -I verify_live_rekor.py check FOLDER --log-key rekor-from-sigstore.pem
   ```

   To also pin the shard yourself, add `--origin "rekor.sigstore.dev - <tree ID>"`
   with the shard you expect. Without it, the shard is the one in `pins.json`,
   which the log key's checkpoint signatures then authenticate.

   The script imports nothing from this repository, so you can copy it anywhere.
   It prints `VERIFIED` or `REFUSED` with the reason, and exits 0 or 1.
   The trust anchor is the key you pass, or the script's own pinned copy; the
   archive's `rekor.pem` and the key Rekor served are only compared against it.

### What the script checks

All offline, from the folder alone. Everything in this list is **mandatory**:
if any of it is missing or does not verify, `check` and `seal` refuse.

- **Integrity:** `SHA256SUMS` lists exactly the files present and each hash
  matches. Every file has an expected name, is a regular file (no links) and is
  under 1 MiB, and no file holds private key material or a GitHub token.
- **Log identity:** `rekor.pem` is the key you trust, `pins.json` names its log
  ID and shard (and that shard is the one given with `--origin`, if any), and
  that key signed the tree head in `log-info.json` for that shard.
- **The commitment (Layer 2):** for each item, the SHA-256 of
  `preimages/NNNN.json` is the hash in `bodies/NNNN.json`, and the publisher key
  in `publisher.pem` signed the preimage.
- **What it commits to (Layer 2):** each preimage is a GIE batch signed by the
  kernel key that the root-signed `trust.json` names; its checkpoints are signed
  by the same key and match the batch's Merkle root; and each batch carries the
  SHA-256 of the previous preimage, so the published entries form one chain.
  `trust.json` also names the same log key, publisher key and shard.
- **Existence (Layer 1):** each `entries/NNNN.json` holds exactly that body, a
  signed entry timestamp from the log key, an inclusion proof to a root, and a
  checkpoint for that root signed by the log key. Its UUID ends in the body's
  leaf hash and starts with the shard's tree ID. The inclusion proof is checked
  at the shard-local `leaf_index`; the global `log_index` must be that leaf
  index plus one offset, the same for every entry, and `chain.json` must name
  both as the entry does.
- **Append-only:** consistency proofs link the starting tree head to every
  later head. Both ends of each link are tree heads that a checkpoint signed by
  the log key vouches for: the one in `log-info.json`, or an entry's. No two
  heads of the same size differ.
- **Transcript accounting:** every exchange is accounted for, every entry
  Rekor returned during the run verifies, and the kept entries and proofs are
  among the responses it recorded.
- **The run's record:** `live-rekor-output.txt` lists the same entries and
  reaches its final check.

**Supplementary:** the transcript also holds consistency proofs the run asked
for along the way. A proof between two signed heads must verify, or the archive
is refused. A proof that names a head no signed checkpoint in the archive
vouches for cannot be authenticated; the output lists each one by exchange
number as `UNVERIFIED` and nothing relies on it. The output ends with
"Unverified supplementary proofs: none." when there are none.

### Sealing

`seal` runs every check above first. Only if all of them pass does it write the
manifest to `SHA256SUMS.part`, link it to `SHA256SUMS` (never over an existing
file), read the whole folder back, check the manifest again and flush the
folder. If anything fails, at any step, the folder ends with no `SHA256SUMS`
and no `.part` file, the other files are unchanged, and the reason is written
to `SEAL-REFUSED.txt` and the job's summary. The unsealed files are still
uploaded, for diagnosis. `check` refuses a folder that holds
`SEAL-REFUSED.txt`, even if it also holds a manifest, and an archive that is
already sealed is never sealed again or marked.

### Formats and algorithms

- **Canonical JSON** (preimages, bodies, `trust.json`): keys sorted, no spaces
  (`,` and `:` separators), ASCII only, no floats or non-finite numbers, no
  duplicate keys. The SHA-256 of a preimage is taken over exactly these bytes.
- **GIE envelopes** (each batch, each checkpoint inside it, the two trust
  configs): `{"principal", "kind", "payload", "signature"}`. The signature is
  Ed25519 over `GIE-v0.1` followed by a zero byte and the canonical JSON of
  `{"principal", "kind", "payload"}`, written as 128 hex digits; public keys
  are the raw 32 bytes as 64 hex digits. Schema versions are carried in-band:
  batches are kind `v04_batch`, their checkpoints `witness_checkpoint`, the
  trust configs `v02_trust` and `v04_trust`, and `chain.json` names its own
  format, `gie-live-rekor-evidence/1`.
- **Batch fields:** `prev_checkpoint_hash` is `sha256:` plus the hex SHA-256 of
  the previous preimage (null for the first); `root` is `sha256:` plus an
  RFC 6962 Merkle root over the canonical JSON of each checkpoint (leaf =
  SHA-256 of 0x00 and the bytes, node = SHA-256 of 0x01 and both children,
  split at the largest power of two below the count).
- **Trust:** `trust.json` holds the run's root public key and the two
  root-signed configs. `v04_trust.local` is `sha256:` plus the hex SHA-256 of
  the canonical `v02_trust` envelope. `v04_trust.proof` names the log key, the
  publisher key and the shard. This is the run's own organizational trust; it
  never decides which log is trusted (see Log identity above).
- **Publisher signature:** ECDSA P-256 with SHA-256 over the preimage bytes, in
  the hashedrekord v0.0.1 body (`spec.signature.content`, base64 DER), with the
  publisher's PEM key in `spec.signature.publicKey.content` (base64).
- **Rekor (v1):** the log ID is the SHA-256 of the log key in DER
  (SubjectPublicKeyInfo) form. A signed entry timestamp is ECDSA P-256/SHA-256
  over the canonical JSON of `body`, `integratedTime`, `logID` and `logIndex`.
  A checkpoint is a signed note: the shard origin line, the tree size, the
  base64 root, a blank line, then `— <signer> <base64 of key hint and DER
  signature>`, where the key hint is the first 4 bytes of the log ID. The leaf
  hash is the SHA-256 of 0x00 and the body bytes, and the entry UUID is the
  16-hex-digit tree ID followed by that leaf hash. Inclusion proofs follow
  RFC 9162 section 2.1.3.2 at the shard-local leaf index, and consistency
  proofs section 2.1.4.2.
- **Manifest:** `SHA256SUMS` has one line per file, `<hex>  <path>`, sorted by
  path, covering every file but itself.

### Recomputing one hash by hand

```
sha256sum evidence/preimages/0001.json
python -c "import json; print(json.load(open('evidence/bodies/0001.json'))['spec']['data']['hash']['value'])"
```

The two values must be equal. To compare with the public log itself, fetch the
entry by its UUID (in `chain.json`) from
`https://rekor.sigstore.dev/api/v1/log/entries/<uuid>` and check that its
base64 `body` decodes to the bytes of `evidence/bodies/0001.json`.

### What it does not establish

- That Rekor still serves the entries today. Fetch them by UUID for that; this
  is the independent re-check of Layer 1.
- Who held the keys. The root, kernel, monitor and publisher keys are made for
  the run and discarded, so the archive shows the run was internally consistent
  and that Rekor logged exactly these commitments, not that any particular
  party authorized them.
- Independent monitors (Layer 3). Both monitors run inside the same job.

## Status

- **TESTED:** against an offline stand-in for Rekor (`tests/live_fake.py`: a real
  RFC 6962 tree with real signatures, sharded UUIDs and other entries arriving
  between ours), the harness keeps everything above, the files survive the
  process, a process killed right after a post (including after Rekor accepted
  it but before its response was saved) keeps what it posted, an injected
  `fsync` failure stops publication, a run that fails records an incomplete
  chain, and the seal step refuses missing, edited, swapped, extra, linked,
  oversized or incomplete evidence, unsigned starting heads, entries without
  their signed checkpoint, links to unsigned heads and tampered supplementary
  proofs. It also refuses a substituted log or publisher key, a trust config of
  the archive's own making that names another log key, an invalid publisher,
  kernel or root signature, a GitHub token, a shard other than the one the
  checker pinned, and an entry whose global log index is used as its Merkle
  position or whose index offset differs from the others. No check on the
  evidence path is an `assert`, so `python -O` changes nothing (also tested).
  Injected failures at each step of the seal leave no manifest. Name,
  size, count and parser limits are tested at their boundaries. The script's
  Merkle checks are tested against an independent proof generator. The
  preservation path (zip, unpack, verify, stage, check the checkout) runs end
  to end on a sealed archive. See `tests/test_live_evidence.py` and
  `.github/scripts/test_evidence_pr.py`.
- **MODELED:** that real Rekor answers the way the stand-in does. Response
  shapes follow what the v0.4 reader already accepted from the public log in
  run 47647288080. That `upload-artifact` uploads the folder, and the shape of
  the zip GitHub serves back, are read from documentation, not run: the
  unpacking is tested on zips built by Python.
- **Not yet run live:** no publish run has used this code. A first one needs
  Ryan's explicit yes.

## Run 47647288080 (December 6, 2026)

That run predates this code. Its preimages lived only in the run's temporary
folder and were deleted when the run ended, and the code it ran wrote no
inclusion proofs, entry checkpoints or consistency proofs to its archive folder
(read from that code; the archive itself was not opened here). Its five entries can be found
on Rekor by UUID (Layer 1), but what they commit to cannot be checked by anyone
(Layer 2). Nothing here reconstructs or stands in for that missing evidence.

## Keeping it longer

GitHub deletes artifacts after at most 90 days in a public repository. Ryan
chose a separate job that opens a pull request with the archive (December 6,
2026). It is built and tested offline (**TESTED**); it has never run on GitHub.

### How it works

After a publish run on the default branch whose evidence sealed, two more jobs
run in the same workflow:

1. **`evidence-check`** (read-only: `actions: read`, `contents: read`)
   downloads the artifact GitHub stored and checks GitHub's record of it (its
   name, this run, not expired, its size, and its digest where GitHub records one). It checks the zip's
   SHA-256 against the digest the upload step reported, unpacks it as data
   only (no links, no paths outside the folder, no encrypted entries, size and
   count limits, no private key or token patterns), checks that its
   `SHA256SUMS` is the one the seal step wrote, and runs
   `verify_live_rekor.py check` on it, from the run's commit, with the script's
   own pinned Sigstore key.
2. **`evidence-pr`** (the only job with `contents: write` and
   `pull-requests: write`) downloads the artifact again and refuses unless its
   SHA-256 is the one `evidence-check` checked. It adds two files on a new
   branch, `evidence/live-rekor-<run id>-<attempt>`:
   - `evidence/runs/<run id>-<attempt>/live-rekor-<run id>-<attempt>.zip`, the
     artifact byte for byte;
   - `evidence/runs/<run id>-<attempt>/PROVENANCE.json`: the run, its commit
     and workflow ref, the artifact's ID, SHA-256 and size, the manifest's
     SHA-256, the SHA-256 of the verifier that checked it, and two plain
     statements: the custody is this repository only, and no audit lifetime
     has been declared.

   Before committing, it refuses unless those two new plain files are the only
   change in its checkout and the staged zip is exactly the checked bytes. It
   then opens a pull request. It never merges or approves. If opening the pull
   request fails, it deletes its branch. It installs nothing, uses only
   Python's standard library (`.github/scripts/evidence_pr.py`), and never
   unpacks or runs anything from the archive.

Either job's failure is reported in the run's summary ("Evidence NOT
preserved") and as an error. The artifact itself is still kept for 90 days.

Once a kept run is merged, the test suite reads every
`evidence/runs/<run>/` folder back on every push, checks the zip against its
`PROVENANCE.json`, unpacks it and verifies it again against the Sigstore key
(`test_every_preserved_run_in_the_repository_verifies`). No run is kept yet,
so today that test checks zero archives.

### What this does not guarantee

- **The folder limit is code, not a GitHub permission.** A `contents: write`
  token can write anywhere in the repository except `.github/workflows/`
  (that needs a permission this job does not have), and can push to any branch,
  the default branch included, unless a branch rule stops it. Nothing in the
  archive can widen what the job does, since nothing from it runs; a change to
  this workflow or to `evidence_pr.py` could, which is why the two jobs run
  only for runs started from the default branch.
- `actions/checkout` receives the token for its own fetch, even with
  `persist-credentials: false`.
- A pull request opened with the job's token does not start CI by itself (a
  GitHub rule). Check the zip with the steps above before merging.
- **The repository is not independent custody.** Whoever administers it can
  rewrite or delete it. Independent external custody remains a separate
  requirement.
- **No audit lifetime is declared.** How long this evidence must stay
  retrievable is a decision that has not been made, so no retention period is
  claimed or tested (ER-006).

### Repository settings (not changed by this pull request)

- "Allow GitHub Actions to create and approve pull requests" (Settings >
  Actions > General > Workflow permissions) must be on for `evidence-pr` to
  open its pull request. It applies to every workflow in the repository and
  also lets workflows approve pull requests, so it needs its own review before
  it is switched on. Its current state could not be read from here. With it
  off, `evidence-pr` fails, deletes its branch and says so.
- Before that setting is switched on: a branch rule on the default branch
  that requires a pull request, with no bypass for workflows where GitHub
  offers that, so no workflow token can push to it directly (a prerequisite
  in the December 6, 2026 review). Even then the token is not limited to the
  evidence folder; that limit is in the job's code.

### Other options, not built (**PROPOSED**)

| Option | What it takes | Cost |
| --- | --- | --- |
| Download the zip and commit it under `evidence/runs/` by hand in a reviewed PR | No workflow change | A manual step after each publish run |
| Attach the archive to a GitHub release | `contents: write` | A release per run |
| Attest the archive's digest with `actions/attest-build-provenance` | `id-token: write`, `attestations: write` | Keeps the digest, not the bytes, and is itself a public Sigstore entry |
| Push to outside storage (S3, Dropbox) | A repository secret | A credential in the workflow; would give custody outside this repository |

## Proposed invariant

**GIE-012, Evidence Durability** (proposed in ChatGPT's review; **not adopted,
not root-signed, not implemented as a kernel check**): no protected state
transition is independently auditable unless the evidence needed to verify its
authorization, integrity and continuity stays retrievable for its declared
audit lifetime. This folder addresses the live harness's part of it: the
evidence now exists, is checked before upload, and can be kept in the
repository through a reviewed pull request. That is not independent custody.
