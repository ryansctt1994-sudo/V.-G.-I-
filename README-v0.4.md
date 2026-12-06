# GIE Kernel v0.4 — Distributed Continuity

**TESTED** means a local execution is recorded below or in `test-results-v0.4.txt`.
**MODELED** means a finite abstraction was explored; it is not an implementation
proof. **PROPOSED** means a design, untested integration, or operational assumption.
These labels apply to each paragraph/table row. The archive is a reference
prototype, not a production security certification. No new agent permissions.

## Reproduce the evidence

**TESTED** — on Python 3.13 with cryptography 46.0.4:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -W ignore::ResourceWarning -m unittest discover -s tests -v
```

Actual output (full log in `test-results-v0.4.txt`):

```
Ran 113 tests in 13.189s
OK
EXPECTED LIMIT: all freshness stores rolled back; repeated logical consumption was admitted
Exit status: 0
```

**TESTED** — 76 inherited tests and 37 v0.4 tests. The warning filter suppresses
SQLite resource warnings in preserved legacy tests; it does not suppress failures.
No public network or LLM needed. All simulated Rekor tests use a synthetic log,
real cryptography, and independently generated Merkle consistency proofs.

**MODELED** — `python -m gie.model_v04`, see `model-results-v0.4.txt`:

```
At least one monitor honest: 1032 states, 5576 transitions,
0 invariant violations, 96 conditional recovery states, 0 unrecoverable.
Both monitors compromised: 1976 states, 10739 transitions,
16 double-release states (expected counterexample).
Exit status: 0
```

**TESTED** — public endpoint connectivity command:

```
curl -sS --connect-timeout 5 --max-time 10 https://rekor.sigstore.dev/api/v1/log
curl: (6) Could not resolve host: rekor.sigstore.dev
Exit status: 6
```

**PROPOSED** — live public publication, UUIDs and indices: not obtained; the
attempt failed before uploading. No synthetic identifiers are represented as
public Rekor evidence. See `live-rekor-results.txt`.

## A. Distributed latestness

**TESTED** — `gie/continuity.py` defines a kernel-signed batch preimage:

```json
{
  "domain": "example",
  "policy": "sha256:<policy>",
  "seq": 5,
  "prev_checkpoint_hash": "sha256:<previous signed batch>",
  "state_digest": "sha256:<mutable governance state>",
  "root": "sha256:<RFC6962-style Merkle root of signed checkpoints>",
  "checkpoints": ["<signed checkpoint envelope>"]
}
```

The actual `checkpoints` members are JSON objects, not strings. `seq` is the
publication sequence (consecutive); audit event sequence is independently
monotonic and may skip numbers between publications because a transaction may
contain multiple audit events. The previous hash is the digest of the entire
signed previous batch. Genesis is seq 1, previous null. `validate_batch` rejects
gap, fork, repeated sequence, wrong domain/policy, altered batch root, and
non-increasing checkpoint audit sequence. A retransmission of the *identical*
already observed batch and UUID is idempotent, not a second publication. A new
UUID for an already observed sequence is rejected. See
`test_chain_gap_fork_repeated`, `test_batch_merkle_multiple`.

**PROPOSED / wire limitation** — a Rekor v1 `hashedrekord` stores a signed digest,
not arbitrary plaintext metadata. Each entry cryptographically **commits to**
all the fields above; it does not literally embed them. Monitors need signed
preimages from the synchronous submission or a public feed. A self-describing
public entry format or complete log-derived preimage availability remains open.
Export committed preimages with `python -m gie.export_feed04 PATH_TO_DB > feed.json`
(the CLI is provided, not separately exercised). Never publish private artifact
bytes or verification logs. Domain, hashes, sequence and timestamps are metadata
and may be sensitive in production.

**TESTED** — the new `DistributedKernel` does not use the v0.3 single registry
as freshness authority. Root-signed `v04_trust` pins distinct monitor public keys.
Default N=2, k=2; the prototype requires k=N for any enrollment (N>=2). This
avoids treating an offline honest monitor as dispensable. Each monitor fetches
inclusion independently, validates the batch chain, retains signed tree views,
and returns a signed nonce-bound status. Both must acknowledge the exact batch
before the kernel returns a changed result. On restart compare every reported
head with the local chain (or its exact journaled pending extension); a higher
external sequence or mismatched hash is a veto. Numeric greater-than alone is
insufficient. An enrolled monitor behind a *committed* head also vetoes; only a
known pending suffix may be recovered. No quorum, stale heartbeat, malformed
status, bad signature, or tree disagreement means denial. See
`test_quorum_unreachable`, `test_monitor_replay`, `test_cross_monitor_signed_split_view`,
`test_monitor_silence`, `test_real_lifecycle_and_retry`.

**TESTED** — `test_triple_rollback` backs up/restores the actual kernel SQLite
store, local witness SQLite store, and independent publisher idempotency SQLite
cache (the v0.4 replacement for the former registry in this path). It also rolls
back one monitor, leaving the other intact. Restart is denied. The old v0.3
registry is not instantiated in v0.4; this is not a restoration test of its old
schema. `test_all_monitor_rollback_expected_limit` restores all five stores and
intentionally demonstrates a repeated logical consumption despite an append-only
synthetic log. A valid historical proof is not proof of latestness.

**TESTED** — `gie.poll_monitor.poll` independently searches the pinned publisher
key, retrieves the returned entries, checks signed preimages and inclusion,
and stores the highest validated sequence/hash. `test_scheduled_poll_and_unknown_preimage`
checks normal polling and refusal of an indexed publisher entry missing its
preimage. The deprecated Rekor v1 search index may omit entries (official
OpenAPI, below); neither this polling core nor synchronous observation is an
exhaustive authenticated tail scan. Synchronous acknowledgement is the safety
mechanism for releases issued through this kernel. An out-of-band publication
missed by the index and never seen by either monitor is not guaranteed detected.

**PROPOSED** — `monitor-template/.github/workflows/continuity.yml` and
`monitor-template/SETUP.md` provide a cron auditor intended for a repository
controlled by an independent administrator. GitHub was not provisioned. The
scheduled auditor alone cannot satisfy an interactive quorum; it has no
challenge/response service and scheduling can be delayed. Use separate live
monitors (`gie.monitor_service04`, Unix RPC reference entry point, not exercised
against a live log) with independently administered transport. A hardened remote
RPC bridge, authenticated full-log tailing/mirroring, independent hosting and
external alert delivery are not implemented here. The cron example uses its own
signing secret plus the repository-provided GitHub token. Do not count cron status
as a nonce-bound live response.

## B. Rekor consistency, batching, outage policy

**TESTED** — `consistency()` implements RFC 6962 consistency verification between
old/new roots. The test generator uses RFC SUBPROOF recursion independently.
`test_all_prefix_pairs` verifies all 528 pairs of prefix sizes through 32 leaves,
mutates nonempty proofs, and rejects invalid paths. `test_same_size_fork` and
`test_cross_monitor_signed_split_view` reject same-size inconsistencies, including
between signed monitor reports. Monitors retain a `tree_heads` table containing
previously seen sizes, roots and original signed entry evidence. They compare each
new view against the last one; the kernel compares the monitor views as well.
One pinned shard is supported; shard migration and broader gossip are not tested.

**TESTED** — `test_actual_grouped_publication` batches three authenticated
registration requests into one Rekor commitment containing four checkpoints
(three intermediate checkpoints and the final aggregate result checkpoint).
The operator-side `handle_many()` accepts 1–31 existing low-value requests;
`handle()` rejects internal batch/genesis op names, and high-value `consume` or
`approve_spec` cannot enter a group. No new generator capability or role was
added. Every member retains its original role authentication. All grouped
results are withheld until inclusion and both monitor acknowledgements; exact
group retry returns the same results. Ordinary single requests each publish one
batch. There is no asynchronous unbounded queue. Operators can coalesce low-value
requests outside this kernel, but automatic scheduling is not implemented.

**TESTED** — `gie/rekor04.Publisher` persists the exact ECDSA-signed wire body
before any POST. A retry looks up the exact prepared leaf and reuses the same
bytes; it does not regenerate an ECDSA signature. Synthetic `test_lost_post_response`
confirms one leaf after a lost response. `test_rate_limit_backoff` exercises two
429 responses with Retry-After=3s via an injected sleep recorder. The adapter
attempts at most five times, with exponential delays and bounded numeric
Retry-After (maximum 60s); longer requests fail closed. Public service deduplication,
409 recovery, response normalization and exact UUID lookup behavior still need
live verification. HTTP-date Retry-After is not parsed. `Reader.consistency`
uses the v1 `/api/v1/log/proof` route with pinned shard ID; live interoperability
has not been established.

**TESTED** — outage decision: **halt all operations** rather than queue them.
Only one durable in-flight intent or one bounded group may exist. A failed
external check at startup/operation refuses continuation; if local state was
already committed, the intent retains the result without returning it.
`test_log_outage_recovery` covers precommit unavailability;
`test_outage_after_local_and_witness_commit` covers outage after local commit
and witness acknowledgement, before inclusion; restoration and restart finish
that intent. The configured maximum heartbeat age is a hard bound, so recovery
after excessive silence is deliberately refused and needs independently
controlled reconciliation. No unsafe automatic reset is provided.

**PROPOSED** — live smoke command (only throwaway keys and commitments; external
network required; independently obtain and pin the current public log key,
checkpoint origin and signer, do not trust a key supplied by the unverified
endpoint itself):

```sh
python -m gie.live_rekor04 --log-key /path/to/pinned-log.pem \
  --origin 'rekor.sigstore.dev - <pinned-shard-id>' \
  --signer rekor.sigstore.dev --publish
```

The script attempts genesis, register, verify, authorize, consume, fetch/verify
all proofs, reopen the kernel DB, and retry the exact consumed request. It prints
actual UUID/index/time/tree details if successful. It uses same-process throwaway
identities for an interoperability test, not administrative isolation. Run only
with permission to publish permanent public commitments. The only script
execution in this environment was `--help` (exit 0); no live claim.

References (design, not test evidence):
- RFC 6962 §2.1.2: https://www.rfc-editor.org/rfc/rfc6962.html
- Rekor v1 API (index explicitly incomplete; consistency proof parameters):
  https://github.com/sigstore/rekor/blob/main/openapi.yaml
- Sigstore transparency docs: https://docs.sigstore.dev/logging/overview/

## C. Write-ahead recovery

**TESTED** — `JournalKernel` retains the original role checks, using SQLite
savepoints inside one outer transaction so local application state and the
result-bearing intent commit atomically. A separate durable PREPARED intent is
written before executing any operation. `V04_RESULT` is a signed audit event
binding request digest, result digest and error digest; the state checkpoint
binds that audit head. Group item results are likewise signed and bound by the
aggregate. Cache tampering causes denial (`test_cache_tamper`).

| Label | Crash boundary | Deterministic restart action |
|---|---|---|
| TESTED | after_intent | Resume PREPARED, original signed request |
| TESTED | during_local_transaction | Roll back transaction; resume PREPARED |
| TESTED | after_local | Validate pending batch/result; do not reapply operation |
| TESTED | after_witness | Recognize exact already acknowledged witness state |
| TESTED | after_publish_before_record | Resolve same commitment via publisher cache |
| TESTED | after_uuid_record | Fetch and verify recorded inclusion |
| TESTED | after_inclusion | Recheck proof, then obtain monitor acknowledgements |
| TESTED | after_monitor_a | Reconcile partial quorum; exact idempotent acknowledgement |
| TESTED | after_monitor_b | Reconcile full quorum, then finalize |
| TESTED | after_monitors | Same as above; no return without final commit |
| TESTED | during_final_transaction | Roll back final transaction; resume exact batch |
| TESTED | after_final_before_reply | Return durable original result on identical retry |

**TESTED** — corresponding `test_crash_*` methods inject a BaseException at
each named boundary, reopen the SQLite kernel connection, and assert exactly
one CONSUMED audit event, one new inclusion and identical receipt on retry.
`test_spec_activation_crash` also recovers an interrupted activation with one
epoch increment. These are process-interruption simulations, not OS power-cut,
filesystem fault or distributed-network partitions under arbitrary concurrency.
Publisher lost-response test covers one specific uncertain POST case. SQLite
FULL synchronous semantics, a single writer and honest storage are assumed.

**TESTED** — receipt recovery means an exact signed request can retrieve the
same logical release receipt after restart, not that arbitrary external
production side effects happen exactly once. A deployer must deduplicate on
receipt/authorization identity and verify current admission requirements.
Cache replay after a later specification change is not a new authorization;
old authorization cannot be newly consumed. Never deploy solely because an old
receipt can be retrieved. Actual external deployment admission/deduplication
is **PROPOSED**, not part of this release.

**PROPOSED** — no general recovery from loss of the journal, publisher's durable
prepared body, conflicting monitors, simultaneous destructive rollback before
quorum acknowledgement, corrupted physical storage, or an outage beyond max_age.
Those cases halt; an independently approved recovery ceremony is required.
Returning no result is preferable to guessing. This is not atomic distributed
commit; recovery relies on a durable local intent and idempotent remote operations.

## D. Model and trace check

**MODELED** — finite model in `gie/model_v04.py`: one previously authorized
artifact; one possible destructive rollback of local stores; two monitor heads
represented by exact branch identities; append-only log represented by a set
of included branches; phase machine including intent, local commit, witness,
inclusion, monitor A/B, final commit, response; crash and restart; reachability
mask; Rekor outage; monitor compromise. Fork/gap/repeated-sequence rejection
is represented by absence of accepting transitions (the actual parser is tested
separately). Cryptographic validity, correct local journal and complete quorum
validation are assumptions of the abstraction, not verified algorithms inside it.

**MODELED** — with at most one compromised monitor: finalization requires
inclusion plus matching heads; no state has two historical release deliveries;
all 96 non-rolled-back, uncompromised committed states have a path to delivery
if services recover. Existential reachability is not a fairness/termination proof;
permanent outage can halt forever. With both monitors compromised, 16 reachable
states violate the double-release invariant. `model-results-v0.4.txt` includes
a minimal counterexample path. These counts are bounded, not security metrics.

**TESTED** — `test_trace_refinement_crash_and_recovery` records durable runtime
observations through an actual kernel consume, interruption after monitor A,
reopen/recovery, and returned receipt. It projects concrete monitor sequences,
inclusion and instrumented durable phases onto a model path (stuttering allowed).
A deliberately invalid unwitnessed release projection is rejected. Actual trace
in `test-results-v0.4.txt`. This is one non-happy-path trace conformance check,
not a general refinement proof; model excludes multi-artifact interleavings,
concurrent kernel writers, expiry, malformed cryptographic messages and shard
migration. The separate concrete tests cover selected rejected inputs.

## E. Separation of control and key ceremony

**TESTED** — `check_owners` is a conservative local POSIX provisioning check.
It requires regular singly-linked non-root-owned files, mode without group/world
permissions, no symlink components, no extended POSIX ACLs, private ownership of
immediate directory, and non-group/world-writable ancestors owned by root or
that same principal. Distinct UIDs are required for kernel DB, witness DB,
publisher key and every monitor key. In non-test mode the kernel requires the
paths and expected UIDs in a root-signed trust payload (`ownership: {paths,uids}`),
checks those, and checks the actual kernel DB pathname. Missing ownership proof
fails startup. `test_distinct_real_uids` creates files owned by five distinct
numeric UIDs, then changes ownership to collide and observes rejection.
`test_shared_uid_rejected` and `test_ownership_missing` test refusal. All other
functional tests explicitly use `test_mode=True` with co-located fixture keys;
that constructor flag is not an agent-facing interface.

**PROPOSED / limitation** — this is local discretionary-access validation, not
proof that distinct administrative principals control remote machines. It cannot
rule out host root, capabilities, shared hypervisor, sudo, container breakout,
remote IAM, writable sidecars, TOCTOU, shared backups, or a dishonest provisioning
administrator. The non-test startup check needs a privileged supervisor able to
stat all private paths and drop service privileges before handling requests;
a hardened multi-host provisioning/launch protocol is not implemented or tested.
Do not deploy the callback fixture as a production boundary. Monitor service
and external publisher transport are reference components, not a deployed fleet.

**PROPOSED** — key ceremony (manual; no online rotation in v0.4):

| Key / resource | Custodian | Procedure |
|---|---|---|
| Constitutional root | Offline independent quorum of human custodians | Generate in protected environment; pin root fingerprint out-of-band; sign constitution and trust; archive ceremony evidence. |
| Kernel signing key and DB | Governance administrator | Dedicated UID/HSM; no witness, publisher or monitor secrets; protected backups. |
| Local witness | Independent witness administrator | Separate UID, key, DB and retention. |
| Publisher P-256 key and durable prepared-body cache | Publication administrator | Dedicated key per domain; exact-body retry; only signed kernel batches; no artifact secrets. |
| Monitor A/B (Ed25519) | Two independent administrators | Generate locally; give only public keys to root; maintain independent retained head; sign nonce-bound statuses. |
| Verifier / approver / deployer / runtime | Existing role custodians | Preserve v0.1 role separation; no monitor keys. |

**PROPOSED** — enroll new monitor before granting quorum power: freeze transitions;
independent custodians verify full prior chain and trusted head, seed a new store
from verified historical preimages (normal monitor ingestion enforces freshness,
so historical enrollment requires an explicit offline ceremony not currently
implemented), root-sign new enrollment and policy version; all old/new monitors
acknowledge handover. Revoke compromised monitor only through root-controlled
out-of-band decision, not by decreasing quorum on an agent's request. Persist
revocation and handover externally; never reuse a revoked identity. In v0.4 the
root-signed enrollment is fixed and no automatic enrollment/revocation API exists.

**PROPOSED** — publisher rotation without sequence reset: freeze and witness the
old head; root and old/new publisher principals sign a rotation record binding
old/new public keys, domain, policy, next seq and exact previous batch hash;
anchor and obtain acknowledgements under the old key, then switch publisher
pin in a versioned trust epoch. Preserve previous key for historical proof
verification, allow new key only from authorized sequence, continue sequence and
prev hash. Emergency loss of old key requires root quorum and separate evidence;
no unilateral rotation. The current fixed publisher/shard config **does not**
implement this migration; stop instead of replacing a key and resetting history.

## F. Delivery and integrity

**TESTED** — all 39 files in the prior v0.3 archive compared byte-for-byte with
this tree (its README renamed README-v0.3.md), no differences. README-v0.1,
README-v0.2, README-v0.3 and inherited source/test results are preserved.
The new source files, tests, scheduled workflow, result files and this README
are in the same ZIP. `SHA256SUMS` covers every regular shipped file except itself
(the checksum manifest cannot contain its own stable digest). Hidden workflow
files are included. Verify with:

```sh
sha256sum -c SHA256SUMS
```

**PROPOSED** — the manifest is an integrity inventory, not a signature from an
external root; independently verify the ZIP or sign the manifest for distribution.

## Remaining trust assumptions

| Assumption | Consequence if violated | Label |
|---|---|---|
| At least one of two enrolled monitors is honest, retains its head and is reachable; both reachable for quorum | Both compromised can suppress newer heads and permit repeated consumption | TESTED + MODELED |
| Authentic root/publisher/role keys and pinned log shard, honest cryptographic implementation | Forged policies, attestations or split views can defeat controls | PROPOSED |
| Rekor append-only proof availability; independent observed heads | Missing proof halts; unobserved equivocation or index omission may escape detection | TESTED locally; PROPOSED live |
| Durable single-writer SQLite journal and publisher prepared body survive crashes; outage ends within freshness bound | Recovery may halt; exact external deployment is not guaranteed | TESTED at injected boundaries; MODELED conditionally |
| Independent host administration, restricted privileges, safe transport and retained backups | Shared root/IAM can erase all freshness state | PROPOSED |
| External deployer verifies and deduplicates release IDs; external runtime monitoring | A cached receipt may be replayed outside the kernel; actual side effects are not covered | PROPOSED |
