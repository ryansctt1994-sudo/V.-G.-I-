# ER-001 to ER-006: compliance matrix for PR #4

> Assessed against the **PROPOSED** requirements in
> [evidence-retention-requirements.md](evidence-retention-requirements.md)
> (parent GIE-012, not ratified). This document assesses code; it ratifies,
> authorizes and closes nothing. Feature freeze holds. Production is HOLD.
> No merge, live publication, workflow dispatch or settings change was made
> or is authorized by it.

Candidate: branch `live-rekor-evidence-retention` (PR #4) at `a1b372c`, the
commit that adds this file, or a later commit that changes only this document. The previous candidate, `d1081cd`, was assessed first; the gaps
found there and fixed in this commit are listed under
[Changes made during this assessment](#changes-made-during-this-assessment).

## How to read the dispositions

Each requirement gets two dispositions, using the five labels of the
qualification rule:

- **Implementation**: does the code at this revision do what the clause says,
  shown by tests that run offline, under normal Python and under `python -O`?
- **Qualification**: is that established for real operation? That needs, at
  least, a live publish run of this code on rekor.sigstore.dev (F05), the
  preservation jobs running on GitHub, and the technical and adversarial
  reviews. None of these has happened, so no requirement is qualified. A
  qualification disposition is therefore at most IMPLEMENTED — QUALIFICATION
  PENDING, and repeats PARTIALLY IMPLEMENTED or NOT IMPLEMENTED where the
  implementation is partial or missing.

| Requirement | Implementation | Qualification |
| --- | --- | --- |
| ER-001 Canonical preimage retention | PARTIALLY IMPLEMENTED | PARTIALLY IMPLEMENTED |
| ER-002 Public verification material | IMPLEMENTED AND TESTED | IMPLEMENTED — QUALIFICATION PENDING |
| ER-003 Independent transparency trust anchor | IMPLEMENTED AND TESTED | IMPLEMENTED — QUALIFICATION PENDING |
| ER-004 Falsifiable offline verification | IMPLEMENTED AND TESTED | IMPLEMENTED — QUALIFICATION PENDING |
| ER-005 Transparency coordinate integrity | IMPLEMENTED AND TESTED | IMPLEMENTED — QUALIFICATION PENDING |
| ER-006 Durable evidence custody | PARTIALLY IMPLEMENTED | NOT IMPLEMENTED |

ER-001 is partial because a partial publication is retained only in the
unsealed, 90-day artifact. ER-006 is partial because no audit lifetime is
declared, there is no independently administered custody, and retrieval has
not been shown across any declared scope; the preservation jobs existing does
not close it.

## Where the evidence comes from

- **Code references** are `file:line (function)` at this revision. Legend:
  `V` = `evidence/verify_live_rekor.py`, `LE` = `gie/live_evidence.py`,
  `LR` = `gie/live_rekor04.py`, `EP` = `.github/scripts/evidence_pr.py`,
  `WF` = `.github/workflows/gie-live-rekor.yml`,
  `CI` = `.github/scripts/live_rekor_ci.py`.
- **Test IDs** are `Class.test_name`. Unless marked otherwise they are in
  `tests/test_live_evidence.py`; `TEP` marks
  `.github/scripts/test_evidence_pr.py` and `TCI`
  `.github/scripts/test_live_rekor_ci.py`. **+** is a positive test, **−** a
  negative control.
- **Normal and `-O`:** every test named here runs in both jobs of the GIE
  tests workflow (`.github/workflows/gie-tests.yml`: "Tests and models
  (python)" and "(python -O)"), where a skipped test counts as a failure.
  Results for this commit are under [Test runs](#test-runs).
  `LiveEvidence.test_mandatory_checks_survive_python_O` checks that no check on
  the evidence path (`V`, `EP`, every file under `gie/`) is an `assert`
  statement, which `-O` would remove.
- **What "offline" means:** the harness runs against `tests/live_fake.py`, a
  stand-in for Rekor v1 with a real RFC 6962 tree, real ECDSA signatures,
  80-character sharded UUIDs, global indexes offset by 4000 from leaf
  positions, and other entries arriving between ours. It is not the public
  service. The workflow tests (`Workflow.*`) read the YAML; they do not run it
  on GitHub.

## ER-001: Canonical preimage retention

| Clause | Implementation | Tests | Limits and assumptions |
| --- | --- | --- | --- |
| Preserve canonical checkpoint and batch preimages | `LE:123 (Evidence.preimage)` writes `canonical(batch)`; each batch embeds its kernel-signed checkpoints. `LR:47 (publish)`, `LR:61 (run)` | + `test_evidence_survives_the_process`, `test_preimages_recompute_every_published_hash`, `test_batches_chain_by_preimage_hash` | Rekor's own checkpoints are kept inside `entries/` and `log-info.json`, not as separate files |
| Preserve exact serialized bytes and applicable schema versions | `LE:64 (Evidence.write)` writes bytes once; `LE:80 (keep)` refuses different bytes later. `V:441` refuses non-canonical preimages. Versions are in-band: `chain.json` `format` (`LE:166 finish`), envelope `kind` (`v04_batch`, `witness_checkpoint`), hashedrekord `apiVersion 0.0.1` (`V:445`); documented in `evidence/README.md`, "Formats and algorithms" | + `test_evidence_files_are_written_once`; − `test_edited_preimage_fails_the_published_hash`, `test_duplicate_json_keys_are_refused` | There is no separate schema registry; a version is the `kind` string and the chain `format` |
| Bind retained preimages to their published commitments | `V:448` hash in the body is SHA-256 of the preimage; `V:452` publisher signature over it; `V:474–480` Rekor entry holds exactly that body; `V:404–409` trust config binds the publisher key | + `test_preimages_recompute_every_published_hash`; − `test_edited_preimage_fails_the_published_hash`, `test_swapped_preimages_are_refused`, `test_invalid_publisher_signature_is_refused` | |
| Complete required durable writes before publication | `LR:47` writes the preimage before `publisher(b)`; `LE:200 (Recorder.open)` writes the exact request body (`NNNNN.req`) before the request is sent (`LE:202`). Each write: temp file, `fsync`, rename, directory `fsync` (`LE:64`, `LE:100 sync`) | + `Failures.test_killed_process_keeps_the_preimages_it_posted` | Durability across **process exit** is TESTED (`os._exit` mid-run). **Host crash or power loss is not tested** and depends on the runner's storage honouring `fsync`; GitHub discards the runner after the job, so the files then survive only through the upload |
| Fail closed if mandatory preimage persistence fails | `LE:64 (write)` turns any `OSError` into `Denied`; `LE:100 (sync)` makes a failed directory `fsync` fatal; the run stops before the next post | − `Failures.test_preimage_that_cannot_be_made_durable_stops_publication` (injected `fsync` failure: batch 2 never posted, chain `incomplete`, seal refused) | Only the directory-`fsync` failure path is injected; a failing file `fsync` takes the same `except OSError` branch but is not injected separately |
| Retain partial-publication records | On an exception after Rekor accepted a post: `LR:76–80` copies the prepared bodies from the publisher's cache and writes `chain.json` with `status: incomplete` and the error. On a process kill after the post: the `.req` (exact posted bytes) and the preimage remain. The upload step runs `if: always()` (`WF:131–132`) | + `Failures.test_failure_after_post_records_an_incomplete_chain`, `Failures.test_crash_after_rekor_accepts_keeps_what_was_posted` (post 3 accepted, then killed: `.req` hash equals SHA-256 of preimage 0003; no response, index row or `chain.json`) | **Gap (leaves ER-001 PARTIALLY IMPLEMENTED):** these records live only in the unsealed artifact, kept 90 days. The verifier refuses an incomplete archive by design, so nothing verifies a partial record end to end, and the preservation jobs run only for sealed runs (`WF:149`, `WF:213`), so a partial publication is never kept past 90 days. After a kill, the accepted entry's UUID and response are not kept at all; it can be looked up on Rekor by its leaf hash, recomputed from the kept `.req` |

## ER-002: Public verification material

| Clause | Implementation | Tests | Limits and assumptions |
| --- | --- | --- | --- |
| Retain publisher, kernel and governance public keys | `LE:112 (public_material)`: `publisher.pem`, and `trust.json` holding the root (governance) key and the root-signed configs that name the kernel, witness and monitor keys. `V:394–409` checks them | + `test_no_private_key_material_and_publisher_key_is_public`; − `test_substituted_publisher_key_is_refused` | All of these keys are throwaways made for the run. The archive shows they are consistent, not who held them |
| Retain signed trust configuration and key identifiers | `trust.json` (`v02_trust`, `v04_trust`, root-signed, canonical: `V:398–400`); log ID in `pins.json` (`V:383`); key hint in each checkpoint signature (`V:271 note`) | − `test_invalid_kernel_and_root_signatures_are_refused`, `test_wrong_pinned_key_is_refused` | |
| Preserve signatures and their canonical messages | Kernel signatures inside each preimage over its canonical payload (`V:338 gie_verify`); publisher signature in each body over the preimage (`V:452`); SET, inclusion proof and checkpoint in each entry (`V:298 Log.entry`) | + `test_seal_and_check_run_standalone`; − `test_tampered_entry_timestamp_signature`, `test_invalid_publisher_signature_is_refused`, `test_invalid_kernel_and_root_signatures_are_refused` | |
| Document algorithms and serialization conventions | `evidence/README.md`, "Formats and algorithms" (added in this commit): canonical JSON, GIE envelope signing domain, batch fields and Merkle root, trust binding, publisher signature, Rekor log ID, SET, checkpoint note, leaf hash, UUID, inclusion and consistency proofs, manifest format | (documentation; each statement is what `V` checks, and every check named there has a negative control in ER-004) | Not reviewed by anyone but its author yet |
| Exclude private keys, credentials, tokens and other secrets | Harness: `LE:113` refuses a private publisher key; no private key is passed to `Evidence`. Verifier: `V:66 SECRET`, `V:368` refuses any file with a private-key PEM marker or a GitHub token pattern (token pattern added in this commit). Preservation: `EP:34`, `EP:79 (safe_members)` same patterns | − `test_private_key_material_is_refused`, `test_credentials_are_refused`, `Failures.test_evidence_files_are_written_once`, TEP `Extract.test_credentials_are_refused` | Pattern-based: catches PEM private keys and GitHub token formats only. No repository secret is used by the publish job, which limits what could leak |
| Verifier needs no private keys or privileged environment | `V` imports only the standard library and `cryptography`, nothing from the repository, and runs with `python -I` on the folder alone | + `test_verifier_imports_nothing_from_the_repository`, `test_seal_and_check_run_standalone` | |

## ER-003: Independent transparency trust anchor

| Clause | Implementation | Tests | Limits and assumptions |
| --- | --- | --- | --- |
| Identify the expected log and shard | Log: by key and log ID (`V:383`). Shard: `pins.json` origin, which must match `log-info.json`'s tree ID (`V:385`), every checkpoint's origin line (`V:271 note`) and every 80-character UUID's prefix (`V:313`). A checker can now pin the shard with `--origin` (`V:381`, added in this commit); the output says which named it | + `test_checker_can_pin_the_shard`; TCI `Preflight.test_checkpoint_origin_wrong_host`, `Preflight.test_checkpoint_tree_id_mismatch` | **Assumption:** in the workflow the shard is read at run time from the live checkpoint (`CI:207 pins`), authenticated only by the pinned key's signature; nothing pins it independently there. 64-character UUIDs carry no shard prefix and are accepted |
| Retain the pinned key and its provenance | `rekor.pem`, `pins.json` `key_source` (`V:376`, `V:380`); the pin and its source are in `WF:77–78` and `V:55` | + `Workflow.test_verifier_pins_the_same_key_as_the_workflow`, TCI `Preflight.test_records_the_starting_tree_head_and_key_source`; − TCI `Preflight.test_refuses_without_a_key_source` | The default anchor is the verifier's own copy of the key. It is independent of the archive only if the checker takes the verifier from a reviewed commit, or passes their own key with `--log-key` (README, checking steps 3–4) |
| Verify signed checkpoints, inclusion and required consistency proofs | `V:271 (Log.note)`, `V:298 (Log.entry)`, `V:164 (inclusion_root)`, `V:185 (consistent)`, `V:485–503` mandatory links | + `MerkleProofs.test_inclusion_all_positions`, `MerkleProofs.test_consistency_all_prefix_pairs`; − `test_starting_head_must_be_signed`, `test_every_kept_entry_needs_its_signed_checkpoint`, `test_tampered_inclusion_proof`, `test_tampered_consistency_proof` | |
| Reject unauthorized key substitution | `V:376` `rekor.pem` must equal the checker's key; `V:406` the trust config must name it too; `V:408` publisher key must match | − `test_wrong_pinned_key_is_refused`, `test_trust_anchor_is_chosen_by_the_checker_not_the_archive`, `test_archive_trust_root_cannot_name_its_own_log_key`, `test_substituted_publisher_key_is_refused` | Key rotation is not handled: an archive is checked against one log key |
| Distinguish external log identity from archive-local trust | The log key comes only from the checker (`V:672 main`, `--log-key` or the built-in pin); `trust.json` is the run's own root-signed organizational trust, and may only agree with it (`V:406–409`) | + and − `test_archive_trust_root_cannot_name_its_own_log_key` (a trust config re-signed by a root of the archive's own making is accepted as organizational trust, and refused the moment it names another log key) | The organizational root key is accepted from the archive as is; that is by design for throwaway run keys, and is why it decides nothing external |

## ER-004: Falsifiable offline verification

| Negative control | Implementation | Tests | Limits |
| --- | --- | --- | --- |
| Missing canonical preimage | `V:421–426 (evidence_file)` | − `test_seal_refuses_missing_evidence_and_writes_no_manifest` (preimage, body, entry, chain, trust, pins, log-info, rekor.pem) | |
| Altered canonical preimage | `V:441`, `V:448` | − `test_edited_preimage_fails_the_published_hash`, `test_swapped_preimages_are_refused`, `test_any_changed_byte_breaks_the_manifest` | |
| Substituted verification key | `V:376`, `V:406`, `V:408` | − `test_wrong_pinned_key_is_refused`, `test_trust_anchor_is_chosen_by_the_checker_not_the_archive`, `test_archive_trust_root_cannot_name_its_own_log_key`, `test_substituted_publisher_key_is_refused` | |
| Invalid signature | SET `V:314–316`; checkpoint `V:288–290`; publisher `V:452`; kernel and root `V:338 gie_verify` | − `test_tampered_entry_timestamp_signature`, `test_starting_head_must_be_signed`, `test_invalid_publisher_signature_is_refused`, `test_invalid_kernel_and_root_signatures_are_refused` | A tampered kernel signature inside an archive is caught first by the published hash; `gie_verify` is also tested directly |
| Corrupted inclusion proof | `V:317–318` | − `test_tampered_inclusion_proof`, `test_proof_lengths_are_bounded`, `test_global_index_is_never_used_as_the_leaf_position` | |
| Corrupted consistency proof | `V:185`, `V:503`, transcript `V:559–562` | − `test_tampered_consistency_proof`, `test_tampered_supplementary_proof_between_signed_heads_is_refused` | |
| Missing mandatory authenticated checkpoint | `V:386` start head; `V:319–320` each entry; `V:497` both ends of every mandatory link | − `test_starting_head_must_be_signed`, `test_every_kept_entry_needs_its_signed_checkpoint`, `test_mandatory_consistency_links_only_join_signed_heads` | |
| Incomplete or refused seal | `V:361` refusal marker; `V:414` status must be `complete`; `V:370` manifest required by `check`; `V:588 (seal)` and `V:626 (record_refusal)`: a failed seal leaves no manifest and records why | − `test_unsealed_archive_is_refused_by_check`, `test_incomplete_status_is_refused`, `test_refusal_marker_cannot_be_sealed_over_or_checked`, `test_seal_fails_if_the_archive_changes_while_checked`, `test_seal_fails_if_the_manifest_cannot_be_linked`, `test_seal_removes_the_manifest_if_the_recheck_fails`, `test_seal_removes_the_manifest_if_the_folder_cannot_be_synced`, `test_leftover_partial_manifest_is_refused`, `test_seal_refuses_a_sealed_archive`, `Failures.test_preimage_that_cannot_be_made_durable_stops_publication`; TEP `Extract.test_unsealed_archive_is_refused` | A seal failure is injected at each step in-process; a real disk failure during sealing is not |
| Effective under `python -O` | No `assert` on the evidence path; all checks use `need()` | + `test_mandatory_checks_survive_python_O`; TEP `Source.test_standard_library_only_and_no_asserts`; the whole suite runs in both modes | |
| Unauthenticated supplementary material identified, not relied on | `V:564–567` lists proofs naming an unsigned head as `UNVERIFIED`; `V:644 (describe)` prints them, separate from the mandatory result | + `test_seal_report_separates_mandatory_and_supplementary`; − `test_unauthenticated_supplementary_proof_is_listed_not_relied_on` | Such a proof is listed, not refused; it never counts toward `VERIFIED` |

Other negative controls already in place: unexpected files, links and
directories, oversize files, path traversal, duplicate JSON keys, entries not
from the transcript, parser and size limits (`test_unexpected_files_and_links_are_refused`,
`test_oversize_file_is_refused`, `test_path_traversal_in_chain_is_refused`,
`test_duplicate_json_keys_are_refused`, `test_entry_not_from_the_transcript_is_refused`,
`test_names_the_archive_may_hold`, `test_size_and_count_limits`, `test_parser_boundaries`).

## ER-005: Transparency coordinate integrity

| Clause | Implementation | Tests | Limits and assumptions |
| --- | --- | --- | --- |
| Retain entry UUIDs | `chain.json` `uuid` (`LE:145 entry`); `V:303` the entry's own key must equal it | + `test_both_coordinates_are_kept_under_their_own_names` | |
| Retain global log indexes | `chain.json` `log_index`; `V:477` must equal the entry's `logIndex`, which the SET signs | + `test_both_coordinates_are_kept_under_their_own_names` | |
| Retain shard or tree identity | `pins.json` origin, `log-info.json` `treeID`, each checkpoint's origin line, the UUID prefix (`V:313`) | + `test_both_coordinates_are_kept_under_their_own_names`, `test_checker_can_pin_the_shard` | 64-character UUIDs are accepted without a prefix |
| Retain shard-local leaf positions | `chain.json` `leaf_index`, a separate field (`LE:145 entry`, added in this commit); `V:477` must equal the inclusion proof's `logIndex` | + `test_both_coordinates_are_kept_under_their_own_names`; − `test_global_index_is_never_used_as_the_leaf_position` | |
| Retain signed tree sizes, roots and proof boundaries | `chain.json` `tree_size`, `root`; consistency links name both ends (`V:499`); proof files keep Rekor's bytes | + `test_seal_and_check_run_standalone`; − `test_mandatory_consistency_links_only_join_signed_heads` | |
| Validate the relationship between these fields | `V:324 (Log.coordinates)`, called from `V:321` for every entry, kept and transcript alike: the global index must be at least the leaf index, and the difference must be the same for every entry. Also: UUID ends in the body's leaf hash (`V:311`) and starts with the tree ID (`V:313`); the leaf index lies inside the tree (`V:164`); the checkpoint signs that size and root (`V:319–320`). The offset is printed with the result | + `test_coordinates_keep_one_offset_across_entries`, `test_both_coordinates_are_kept_under_their_own_names`; − `test_coordinates_keep_one_offset_across_entries` (offset differs; global below leaf), `test_global_index_is_never_used_as_the_leaf_position` (`chain.json` and inclusion proof each given the global index) | **Assumption, MODELED:** within one Rekor v1 shard the global index is the leaf index plus a fixed offset (the entries in earlier shards). That follows Rekor's sharding design and the stand-in; no archive from this code has been checked against the real log. If it does not hold, sealing refuses (fails closed). The offset is not checked against the sizes of inactive shards that Rekor reports, which no signed checkpoint in the archive authenticates |

## ER-006: Durable evidence custody

Not closed. The preservation jobs exist and are tested offline; that alone
does not meet this requirement.

| Clause | Disposition | Implementation | Tests | Limits and assumptions |
| --- | --- | --- | --- | --- |
| Declare the intended audit lifetime | NOT IMPLEMENTED | Each kept run's `PROVENANCE.json` says `"audit_lifetime": "not declared"` (`EP:204`), and the evidence pull request says so (added in this commit) | TEP `Stage.test_stage_writes_exact_bytes_and_provenance` (checks the statement) | Choosing a lifetime is Ryan's decision; nothing is claimed until it is made |
| Preserve the exact sealed archive and its digest | IMPLEMENTED — QUALIFICATION PENDING | `WF:146` `evidence-check`, `WF:210` `evidence-pr`; `EP:59 (read_zip)`, `EP:168 (cmd_stage)` copy the zip byte for byte; `EP:238 (cmd_check_tree)` refuses unless the staged blob has the checked SHA-256 and only two new files change | + `test_preservation_end_to_end`, TEP `Stage.test_stage_writes_exact_bytes_and_provenance`; − TEP `Stage.test_staged_content_must_be_the_checked_bytes`, `Stage.test_only_the_two_evidence_files_may_change`, `Stage.test_tracked_files_are_untouchable`, `Extract.test_digests_must_match` | Never run on GitHub. Needs: the repository setting (off, unchanged), main branch protection first, PR #4 merged, and a live run, each on Ryan's separate yes. Only sealed runs are kept |
| Verify archive integrity after retrieval | IMPLEMENTED AND TESTED (offline) | In CI: `evidence-check` downloads GitHub's stored copy, checks its digest and re-verifies it (`WF:178–199`). In the repository: `check_preserved_run` in `tests/test_live_evidence.py` reads each `evidence/runs/<run>/` folder, checks the zip against `PROVENANCE.json`, unpacks it and verifies it again (added in this commit) | + `test_preservation_end_to_end` (reads the kept copy back and verifies it), `test_every_preserved_run_in_the_repository_verifies`; − `test_preservation_end_to_end` (one flipped byte in the kept zip; a fixture archive checked against the Sigstore key) | No run is kept yet, so the repository-wide test checks **zero** archives today. An evidence pull request opened by the workflow's token does not start CI by itself (GitHub rule), so its check runs on the next push or after merge |
| Retain source revision, execution identity, provenance | IMPLEMENTED AND TESTED | `PROVENANCE.json` (`EP:168`): repository, run ID and attempt, run URL, workflow commit, workflow ref (added in this commit, `EP:197`), artifact ID, name, size and SHA-256, manifest SHA-256, verifier path and SHA-256 | + TEP `Stage.test_stage_writes_exact_bytes_and_provenance`, `test_preservation_end_to_end`; − TEP `Stage.test_bad_inputs_are_refused` (bad run ID, commit, repository, server URL, workflow ref) | These are values GitHub hands the job; they are recorded, not signed or attested |
| Make preservation failure explicit | IMPLEMENTED AND TESTED (workflow text) | `WF:201`, `WF:290` failure steps write "Evidence NOT preserved" to the summary and an error; `evidence-pr` deletes its branch if the pull request cannot be opened (`WF:280–284`) | + `Workflow.test_failures_are_reported` | Read from the YAML, not run on GitHub |
| Distinguish repository storage from independent custody | Documented; independent custody NOT IMPLEMENTED | `PROVENANCE.json` `"custody": "this repository only; not independently administered custody"` (`EP:203`); the pull request text and `evidence/README.md` ("What this does not guarantee") say the same | TEP `Stage.test_stage_writes_exact_bytes_and_provenance` | Whoever administers the repository can rewrite or delete it. No outside custodian exists |
| Demonstrate retrieval and verification throughout the claimed scope | NOT IMPLEMENTED | There is no declared scope to demonstrate against, and no kept run to retrieve. The repository-wide re-check is the mechanism that would run on every push | `test_every_preserved_run_in_the_repository_verifies` (zero archives today) | Retrieval is shown only offline and only for a synthetic kept run |

## Points the review asked about

- **Partial publication:** retained (ER-001 last row) in the unsealed artifact
  only. Not sealed, not preserved past 90 days, not verifiable by the
  verifier. Open.
- **Independent trust-anchor selection:** the checker's key, or the
  verifier's built-in pin, is the only log anchor; the archive's key and trust
  config can only agree with it (ER-003). The shard is authenticated by that
  key and can now be pinned by the checker; the workflow itself does not pin
  it independently.
- **Authenticated proof coverage:** the starting head, every entry checkpoint
  and both ends of every mandatory consistency link must be signed by the log
  key; unauthenticated supplementary proofs are listed as `UNVERIFIED` and not
  relied on (ER-004).
- **Shard-local versus global coordinates:** kept as separate fields and
  related by one offset per archive (ER-005, added in this commit). The
  constant-offset rule is MODELED, not observed on the real log.
- **Process exit versus host crash:** process exit TESTED; host crash and
  power loss not tested (ER-001).
- **Refused sealing:** every failure leaves no manifest and a `SEAL-REFUSED.txt`
  that `check` refuses (ER-004).
- **Declared audit lifetime:** not declared (ER-006).

## Changes made during this assessment

Gaps found at `d1081cd` that were small and inside evidence retention, fixed
with tests in this commit:

1. **ER-005:** `chain.json` now keeps the shard-local `leaf_index` beside the
   global `log_index`, and the verifier checks both against the entry and
   requires one offset between them for every entry (`LE:145`, `V:324`,
   `V:477`). Format string unchanged (`gie-live-rekor-evidence/1`): no archive
   in that format exists outside tests yet.
2. **ER-003:** `--origin` lets a checker pin the shard; the output names the
   log ID, the shard, what named it, and the index offset (`V:381`, `V:644`).
3. **ER-002:** the verifier refuses GitHub token patterns as well as private
   keys (`V:66`, `V:368`); `evidence/README.md` gains "Formats and algorithms".
4. **ER-006:** `PROVENANCE.json` records the workflow ref and states the
   custody and the undeclared audit lifetime; the workflow passes
   `--workflow-ref` (`WF:261`); the test suite re-verifies every kept run in
   the repository on every push.
5. **ER-004:** new negative controls for publisher key substitution, invalid
   publisher, kernel and root signatures, and a check that no evidence-path
   check is an `assert`.

Not changed: repository settings, branch protection, the publish job's
behaviour, anything that merges, triggers or publishes.

## Test runs

Local, in the build sandbox (as root, like CI), at this commit:

| Mode | Core suite (`tests/`) | Helper tests (`.github/scripts/`) | Models |
| --- | --- | --- | --- |
| `python` | 188 tests, OK, none skipped | 61 tests, OK | `gie.model`, `gie.model_transparency`, `gie.model_v04` passed |
| `python -O` | 188 tests, OK, none skipped | 61 tests, OK | all three passed |

CI: GIE tests workflow run
[47654444036](https://github.com/ryansctt1994-sudo/V.-G.-I-/actions/runs/47654444036)
on commit `a1b372c`, the commit that made the code changes above: both jobs
green, "Tests and models (python)" (`optimize = 0`) and "(python -O)"
(`optimize = 1`), each 188 core tests OK with none skipped, 61 helper tests
OK, and the three models passing. The commits after it change only this
document and the root `SHA256SUMS`, so the line references above hold for
them too.
