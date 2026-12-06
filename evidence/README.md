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
| `evidence/chain.json` | Index of the above, with each file's SHA-256; `status` is `complete` only for a run that finished |
| `SHA256SUMS` | SHA-256 of every other file, written by the seal step only when every check below passed |

The upload is kept for 90 days, the most GitHub allows for a public repository.
See [Keeping it longer](#keeping-it-longer).

## Checking an archive

1. Download the artifact from the run's page and check its SHA-256 against the
   digest in the run's "Upload results" log ("SHA256 digest of uploaded artifact is ...").
2. Unzip it into a folder.
3. Get Rekor's public key yourself, from Sigstore's `trusted_root.json`
   (distributed through `tuf-repo-cdn.sigstore.dev`; the `tlogs` entry whose
   `baseUrl` is `https://rekor.sigstore.dev`). Save it as a PEM file. If you skip
   this, the script uses its own copy, which is the one pinned in the workflow.
4. Run, with Python 3.10 or later and the `cryptography` package:

   ```
   python -I verify_live_rekor.py check FOLDER --log-key rekor-from-sigstore.pem
   ```

   The script imports nothing from this repository, so you can copy it anywhere.
   It prints `VERIFIED` or `REFUSED` with the reason, and exits 0 or 1.

### What the script checks

All offline, from the folder alone:

- **Integrity:** `SHA256SUMS` lists exactly the files present and each hash
  matches. Every file has an expected name, is a regular file (no links) and is
  under 1 MiB, and no file holds private key material.
- **Log identity:** `rekor.pem` is the key you trust, `pins.json` names its log
  ID, and that key signed the tree head in `log-info.json`.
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
  leaf hash.
- **Append-only:** consistency proofs link the starting tree head to every
  later head, and no two heads of the same size differ.
- **Transcript:** every exchange is accounted for; every entry and consistency
  proof Rekor returned during the run verifies, and the kept entries and proofs
  are among those responses.
- **The run's record:** `live-rekor-output.txt` lists the same entries and
  reaches its final check.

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
  process, a process killed right after a post keeps the preimages it posted, a
  run that fails records an incomplete chain, and the seal step refuses missing,
  edited, swapped, extra, linked, oversized or incomplete evidence. The script's
  Merkle checks are tested against an independent proof generator. See
  `tests/test_live_evidence.py`.
- **MODELED:** that real Rekor answers the way the stand-in does. Response
  shapes follow what the v0.4 reader already accepted from the public log in
  run 47647288080. That `upload-artifact` uploads the folder is read from the
  workflow, not run.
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

GitHub deletes artifacts after at most 90 days in a public repository. Ways to
keep a copy past that, none of them built yet (**PROPOSED**):

| Option | What it takes | Cost |
| --- | --- | --- |
| Download the zip and commit it under `evidence/runs/<run id>/` by hand or in a reviewed PR | No workflow change | A manual step after each publish run |
| A separate job that opens a PR with the archive | `contents: write` and `pull-requests: write` for that job | The publishing workflow gains repository write access |
| Attach the archive to a GitHub release | `contents: write` | Same, plus a release per run |
| Attest the archive's digest with `actions/attest-build-provenance` | `id-token: write`, `attestations: write` | Keeps the digest, not the bytes, and is itself a public Sigstore entry |
| Push to outside storage (S3, Dropbox) | A repository secret | A credential in the workflow |

## Proposed invariant

**GIE-012, Evidence Durability** (proposed in ChatGPT's review; **not adopted,
not root-signed, not implemented as a kernel check**): no protected state
transition is independently auditable unless the evidence needed to verify its
authorization, integrity and continuity stays retrievable for its declared
audit lifetime. This folder addresses the live harness's part of it: the
evidence now exists and is checked before upload. How long it stays retrievable
depends on the choice above.
