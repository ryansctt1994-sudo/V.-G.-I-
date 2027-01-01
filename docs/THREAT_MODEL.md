# Threat Model

Being explicit about what is defended, against whom, and what is deferred is the
difference between a security claim and a slogan. This document states the
boundary this slice actually enforces — and, just as importantly, where it stops.

## Assets

- **The protected resource.** Here, a configuration key-value store. Its
  integrity (only authorized changes) and the auditability of changes to it.
- **The authority to change it.** Embodied in grants.
- **The evidence trail.** Receipts and observations that explain what happened.

## Principals

| Principal | Holds | Trusted to |
|---|---|---|
| Intelligence / applications | nothing privileged | propose only |
| Policy + grant authority | grant **private** key | decide and sign grants |
| Resource owner | receipt private key; authority **public** key | apply the exact granted effect |
| Freshness authority | its own store | spend each grant once |
| Witness / evidence | executor **public** key; independent read path | report reality |

## Adversary

The primary adversary is a **compromised or misaligned intelligence domain**: it
can craft arbitrary proposals, replay captured messages, and fabricate
plausible-looking artifacts. It does **not** hold any private key and cannot run
code inside the authorization, execution, or assurance domains.

A secondary concern is **operational recovery gone wrong**: a database snapshot
restored after a grant was spent, or drift/corruption of the resource behind the
owner's back.

### Outside the attacker model (what is NOT defended)

These are explicit so no result is read as more than it is:

- **A privileged host administrator / root / the kernel.** Anyone who can `setuid`
  to the owner's identity, read its `0600` files as root, `ptrace` it, or replace
  the kernel defeats the OS boundary. The isolation tests show a *less-privileged,
  different-uid* requester being denied — nothing more. In particular, the
  "root peer refused" result is an **application-level authorization check** in
  the IPC layer (an allow-list of requester uids); it is **not** evidence of
  protection against a host administrator, who would not need the socket at all.
- **A trusted time source.** Grant expiry uses local wall-clock time.
- **Availability / DoS, side channels, supply chain.** Out of scope for this slice.

## What is defended (and the test that shows it)

1. **No authority by default.** A proposal carries no power. The resource owner
   has no ungated write path; the sole entry point refuses to act without a
   valid grant. → `test_no_ungated_mutation_method_exists`,
   `test_request_without_grant_is_denied`
2. **Grants cannot be forged.** The resource owner verifies the grant signature
   against the authority's public key. An attacker's self-signed grant is
   refused. → `test_forged_grant_from_attacker_key_is_denied`
3. **Grants cannot be edited.** The grant is signed over its canonical bytes;
   altering the effect inside it breaks the signature and the identity binding.
   → `test_tampered_grant_body_is_denied`
4. **A grant authorizes one effect only.** Presenting a valid grant alongside a
   different effect is refused. → `test_grant_for_other_effect_cannot_authorize_this_one`
5. **Replay is refused, even across a snapshot restore of the resource DB —
   including after a crash between commit and coordination.** The coordination
   store (outside the resource's rollback boundary) records a reservation before
   the commit and the commitment after it. → `test_spent_grant_stays_spent_after_resource_rollback`,
   `test_crash_after_commit_then_snapshot_restore_does_not_replay`
6. **Honest retries are idempotent.** Exactly-once application under retry.
   → `test_retry_of_same_grant_is_idempotent`
7. **A receipt is never proof on its own.** The witness requires a valid
   signature, a receipt bound to *this* effect's identity with an `applied`
   outcome, and agreement with a direct read. → `test_witness_catches_drift_between_receipt_and_reality`,
   `test_fabricated_receipt_fails_signature_check`,
   `test_receipt_for_a_different_effect_is_not_trustworthy`
8. **Crashes leave no partial effect; lost acks don't double-apply; ambiguous
   crashes block.** Verified with real process termination (SIGKILL) at explicit
   boundaries and a restart. → `test_crash_recovery`
9. **No client-controlled path exists to substitute.** The effect surface is
   validated and admits no path/descriptor field. → `test_input_hardening`
10. **Revocation honors an explicit cutoff.** The revocation check and the
    reservation are one atomic transaction; a revocation that races the early
    checks is still honored, one after the cutoff is reported `too_late`.
    → `test_revocation`
11. **A malformed request from an allowed peer cannot stop the service.** Every
    per-connection failure is contained; stalled peers time out.
    → `test_ipc_robustness`
12. **Replacement of an unresolved grant is governed.** Fresh policy decision,
    enforced compare-and-set, link only to a genuinely unresolved grant, durable
    resolution record; the original stays blocked / `UNKNOWN`.
    → `test_replacement_governance`
13. **Ambiguous or non-canonicalizable input is refused early.** One validator
    runs in the proposer, in the authority before policy, and in the owner before
    reservation; JSON text from a peer is decoded strictly. → `test_json_boundary`
14. **A committed redemption does not lose its evidence to a crash.** Recovery
    republishes the original receipt from the owner's ledger, validates it first,
    and never executes anything. → `test_publication_recovery`
15. **One proposal has at most one effect**, however many grants are issued for it.
    Grants carry a signed proposal id, and a fresh grant inherits an `UNKNOWN` or
    rolled-back state. → `test_weaver_acceptance::ProposalIdempotencyTest`

### Audited input inventory (basis for the path-substitution claim)

The claim "path/symlink substitution has no input to attack" rests on this
enumeration of every input the owner acts on, not on a general assertion:

| Input | Who controls it | Is it a path the owner opens? |
|-------|-----------------|-------------------------------|
| `effect` (resource, operation, key, value, precondition) | requester | no — logical names, validated shape |
| `grant_token` | authority (signed) | no |
| `request_id` | requester | no |
| resource DB / freshness DB paths | owner, fixed at construction | yes, but not client-supplied |
| socket path, keyfile path | owner/service, fixed | yes, but not client-supplied |
| file descriptors over IPC | — | none passed (no `SCM_RIGHTS`) |

If a future effect type introduces a client-influenced path, this table and the
validator must be revisited; the claim is scoped to the current surface.

### Concurrency guarantee is scoped to the transactional resource

"At most one effect under concurrency" (`test_concurrency`, `test_crash_recovery`)
is a property of the **local SQLite transactional resource**: the atomic
redemption record under `BEGIN IMMEDIATE` is the exactly-once authority. An
external, non-transactional effect is **not** covered by this and needs its own
recovery guarantee; the `UNKNOWN` outcome (EXE-06) is how the system refuses to
claim success it cannot confirm for such effects.

## The combined crash-and-rollback invariant, stated precisely

> A grant's effect is applied at most once, across crashes at any boundary and
> restoration of the resource store from any earlier snapshot — provided the
> coordination store is not itself rolled back.

### The protocol

The coordination store (`vgi/execution/freshness.py`) sits **outside** the
resource's rollback boundary. Under the resource write lock, the owner:

1. returns the stored receipt if a local redemption record exists;
2. **reserves** the grant in the coordination store (`PENDING`) — atomically with
   the revocation check; this is the authorization cutoff;
3. applies the effect and writes the redemption record in **one** resource
   transaction, and commits;
4. **marks** the grant `COMMITTED` in the coordination store.

`recover()` at startup marks `COMMITTED` every grant that has a local record
(repairing a crash between 3 and 4).

### How every retry is classified

| Coordination | Local record | Meaning | Result |
|---|---|---|---|
| none | none | never attempted | reserve and apply |
| any | present | committed here | stored receipt (idempotent) |
| `COMMITTED` | absent | resource rolled back after commit | refused |
| `PENDING` | absent | crashed before commit **or** committed then rolled back | **blocked — `UNKNOWN`** |

### Why the last row blocks instead of guessing

A write made only *after* the commit can be lost to a crash; a write made only
*before* it cannot prove the commit happened. With both stores intact, a
`PENDING` grant with no local record is genuinely ambiguous — and re-executing it
is exactly the defect found in review at `7c8a75a` (commit → crash before the
coordination write → restore the pre-commit snapshot → the grant applied again).
Moving the coordination write earlier alone would only move the gap.

So the system chooses **safety over liveness**: an ambiguous grant is never
re-executed automatically. The cost is real — an honest crash mid-transaction
(e.g. power loss) leaves that grant blocked, and recovery is an investigated,
human decision followed by a **new** grant. The service reports such attempts as
`UNKNOWN`, not `REFUSED`, because the system does not know what happened.

### Publishing receipts after a crash

The owner's ledger is authoritative. The evidence store is a separate database, so
a crash can leave a committed redemption unpublished. The broker keeps no durable
state, so nothing of its own can be lost or wiped: what remains to publish is the
difference between the two. `Broker.recover_publications()` closes it at startup.

- **Nothing is re-executed**, and the published receipt is the original, byte for
  byte in canonical form.
- **Nothing is accepted on trust.** A receipt must be complete, signed by the
  executor, and about the grant and effect it is filed under.
- **Problems are reported, not hidden.** A bad receipt or a conflict leaves
  `complete` false. The report is decided by reading the store back.
- **Corrupt evidence rows** are replaced by the original, and their bytes are kept
  in `quarantine`. Two different receipts validly signed for one grant are a
  conflict, and neither is touched.
- **If publication fails**, the caller gets `PublicationPending`, which says the
  redemption committed and carries the receipt.
- **Ambiguous grants stay `UNKNOWN`.** With no known commit there is no receipt to
  publish. A publication failure never creates a blocked grant.

Expiry limits new authority only. A late retry of a committed grant returns its
original receipt, and an expired grant with an undetermined history is `UNKNOWN`.

**Assumptions and gaps:**

- **A proposal, not its content, is what has at most one effect.** Running the same
  proposal again returns its original receipt, or `UNKNOWN` if its history is
  undeterminable. Two separate proposals for the same change are two decisions, so
  a caller that builds a new proposal after losing an answer can still repeat it.
- **The owner's ledger must survive.** If it is rolled back, a receipt that was
  never published cannot be rebuilt.
- **The executor key must persist.** Receipts signed by a retired key are reported
  as problems. There is no key history.
- **In-process only.** The socket service has no operation for listing committed
  receipts, so a broker in another process cannot run this recovery yet.
- **Tests kill the process, not the machine.** Power loss and disks that
  acknowledge writes they have not made are not tested.
- **The hash-linked ledger is still separate** and is not written by the broker.

### Recovering a blocked grant

**Finding them.** `ResourceOwner.unresolved_grants()` is the operator's worklist
(read-only):

- `blocked` — reserved, no local record. Genuinely undeterminable: the attempt may
  never have committed, or may have committed and been rolled back. Retries report
  `UNKNOWN`.
- `rolled_back` — a redemption transaction for this grant is **known to have
  committed** (`COMMITTED` in the coordination store) and the resource no longer
  has its local record. Retries are `REFUSED`.

  Note what `COMMITTED` does and does not mean: it means the *redemption
  transaction* committed, **not** that the requested mutation applied. A grant
  whose precondition failed also commits a redemption record (outcome `rejected`,
  no mutation). So a `rolled_back` entry is the loss of a known committed
  redemption, which may have been `applied` *or* `rejected`. The coordination store
  does not record which; to tell them apart, consult that grant's receipt in the
  evidence store (the owner's own copy was in the rolled-back resource DB and is
  gone).

(`test_crash_recovery`: clean commit → both empty; ambiguous crash → `blocked`;
commit then restore → `rolled_back`.)

**What a new grant means.** Issuing a new grant after investigation authorizes a
**new attempt**. It is **not** evidence that the original attempt never happened,
and nothing in the system treats it as such:

- The original may have taken effect and been *seen*: an acknowledgement may have
  been delivered, a receipt filed with the evidence store, or another process may
  have read the value before the restore. After commit-then-restore the evidence
  store can hold a genuine signed `applied` receipt for the original grant that the
  resource no longer reflects; the witness correctly reports that as a mismatch.
- For `rolled_back` grants the original *did* commit — that is known, not inferred.
- For `blocked` grants it stays unknown even after the new grant is issued.

So before issuing a replacement, an operator should compare the receipt store, the
ledger and any downstream observers, and record the decision somewhere durable.

**Governed replacement (now a system guarantee, not just a convention).** A
replacement is a grant that carries a signed `supersedes` link to the unresolved
grant. The authorization path enforces three things, so a replacement cannot
quietly become a verbatim re-run:

- It gets its own **fresh policy decision** (every `issue` evaluates policy).
- It **must carry a current-state precondition** (compare-and-set); both the
  authority and the resource owner refuse one that does not. So if the state moved
  after the operator reviewed it, the replacement is `rejected`, not applied —
  it cannot overwrite a newer update.
- It may only supersede a grant that is **actually unresolved** here (known to the
  coordination store, no local record); superseding a cleanly-committed or unknown
  grant is refused.

On redemption the owner records a durable **resolution** (`original`,
`replacement`, the replacement's `applied`/`rejected` outcome) in the coordination
store, re-asserted by `recover()` if a crash interrupts it. `recovery_worklist()`
shows, per unresolved grant, its category and every replacement attempt against it.

Crucially, **the original stays blocked and its own execution stays `UNKNOWN`**
even after a successful replacement. A replacement establishes the desired state;
it is not evidence about whether the original attempt happened. Both facts are
preserved in the worklist. Shown in `test_replacement_governance` (success,
intervening-update rejection, concurrent attempts, crash-before-resolution).

**Not built, stated so it is not assumed:**

- There is no operation to formally *close* a blocked entry; a resolved original
  stays listed as blocked/`UNKNOWN`. That is deliberate (preserve both facts), not
  an oversight — but it means the worklist grows until an external process prunes
  resolved entries.
- A current-state precondition can express "expect this value", not "expect the key
  absent" (`precondition=None` means unconditional). A replacement for a key the
  operator reviewed as absent cannot yet be bound as compare-and-set.
- The one effect type is `set`. A non-idempotent effect (an increment, an external
  side effect) can still double-apply its real-world consequence across a
  replacement, and a compare-and-set on a single key does not fix that. Such
  effects need their own design before they exist.

### The precondition, proven both ways

- Coordination store independent → replay refused
  (`test_spent_grant_stays_spent_after_resource_rollback`,
  `test_crash_after_commit_then_snapshot_restore_does_not_replay`).
- Coordination store rolled back together with the resource → the spent grant
  becomes spendable again
  (`test_counterexample_rolling_back_freshness_too_resurrects_authority`).

In production the coordination store is a separate service, a replicated log, or
a hardware monotonic counter / TPM — something whose state does not travel with a
resource-DB snapshot. This repo models it as a separate file; the independence of
its *durability* is an assumption the tests make explicit, not something a file
can enforce.

## What is deferred (honest limitations)

- **OS isolation is verified only where the tests can run as root.** The
  separate-user tests (`test_os_isolation`) skip without root and three other users;
  an independent review run without root therefore did **not** verify SEC-001..004.
  The in-process API boundary (no public ungated mutator) is tested everywhere.
- **Key custody.** Keys are generated in-memory for the demo. Production keys
  live in an HSM / KMS / the platform keystore, per domain.
- **Clock trust.** Expiry uses local wall-clock time. A hardened deployment needs
  a trusted time source.
- **Availability / DoS.** Out of scope for this slice by design.
- **Side channels, supply chain, and host compromise.** Out of scope here.

The point of the slice is to make the **authority and evidence boundaries**
real, testable, and regression-guarded first.
