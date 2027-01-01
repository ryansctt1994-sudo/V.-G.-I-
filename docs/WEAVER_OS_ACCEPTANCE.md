# VGI against the Weaver OS v0.1 acceptance criteria

**Assurance: HOLD. Every result is local reproduction by the author.** None comes
from CI, which was added later, and there is no independent run.

- Code mapped: `c1c1585`.
- Criteria: `WEAVER_OS_v0.1_BUILD_SPEC.md` section 12, AC-01 to AC-21.
- VGI is a separate Python implementation. It is not part of Weaver OS.

A criterion is about behaviour. `PASS` means VGI met the pass condition here, with
a positive control and an unchanged-state check. It does not mean VGI uses the
specified mechanism. In particular VGI has **no** RFC 8785 encoding, Merkle log,
witnesses, nontransactional adapter, or Rust enforcement point.

| Status | Count | Criteria |
|---|---:|---|
| PASS | 6 | 07, 08, 11, 16, 17, 21 |
| PARTIAL | 6 | 01, 02, 10, 12, 14, 18 |
| FAIL | 1 | 15 |
| INCONCLUSIVE | 0 | |
| NOT RUN | 8 | 03, 04, 05, 06, 09, 13, 19, 20 |

`NOT RUN` here always means VGI lacks the capability or the fault injection, so
there was nothing to run.

## Evidence matrix

Tests are in `test_weaver_acceptance` unless another file is named. "Root" marks
tests that need root and three other users, and skip otherwise. Commits are where
the behaviour was introduced.

| AC | Status | Where | Evidence | Missing or different |
|---|---|---|---|---|
| 01 Crash before commit | PARTIAL | `ResourceOwner._redeem_locked` (`353f245`) | `test_ac01_crash_before_commit_has_no_effect_and_stays_unknown` | No effect, as required. The spec then lets the retry succeed; VGI answers `UNKNOWN`, deliberately, because it cannot tell this from commit-then-rollback. |
| 02 Crash after commit | PARTIAL | `ResourceOwner.recover` (`353f245`), `Broker.recover_publications` (`4b6706b`) | `test_ac02_lost_acknowledgement_survives_an_owner_restart`; `test_publication_recovery` | One effect, original receipt. There is no outbox into a hash-linked log: the ledger is not wired in. |
| 03 Reader during failed fsync | NOT RUN | None | None | No fsync fault injection. |
| 04 Log is not proof of an external effect | NOT RUN | None | None | No external effects. |
| 05 No blind retry of an external call | NOT RUN | None | None | No external effects. VGI blocks ambiguous *local* attempts, which is a different case. |
| 06 Reconcile an unknown outcome | NOT RUN | None | None | No operation settles an `UNKNOWN` grant. A replacement is a new decision, not a reconciliation. |
| 07 Arguments changed after signing | PASS | `ResourceOwner.redeem_and_apply` (`2b24542`) | `test_ac07_changed_arguments_are_refused`; `test_negative` | |
| 08 Revoke after issue, before use | PASS | `FreshnessAuthority.reserve`, `.revoke` (`353f245`) | `test_ac08_revocation_reaches_a_running_owner`; `test_revocation` | Revocation is per grant only. |
| 09 Live issuer-key revocation | NOT RUN | None | None | The authority key is fixed when the owner starts. No key registry. |
| 10 32 concurrent uses | PARTIAL | `ResourceOwner._redeem_locked` (`7c8a75a`) | `test_ac10_one_token_from_32_processes_makes_one_write` | One write. The other 31 get the original receipt with nothing marking it as a repeat, and the calls do not go through the socket. |
| 11 Committed token after expiry and revocation | PASS | `ResourceOwner.redeem_and_apply` (`4b6706b`) | `test_ac11_committed_token_after_expiry_and_revocation` | |
| 12 Idempotency conflict | PARTIAL | `ResourceOwner._recorded`, `FreshnessAuthority.reserve` (`c1c1585`) | `ProposalIdempotencyTest` (9 tests) | Bound to the proposal, not to a principal: VGI has no principals. |
| 13 Merkle proofs, split view | NOT RUN | None | None | No Merkle tree or witnesses. |
| 14 Rollback to an older anchor | PARTIAL | `HashLedger.verify_against_checkpoint` (`7c8a75a`) | `test_ac14_only_an_external_checkpoint_sees_a_truncated_tail`; `test_negative::test_counterexample_rolling_back_freshness_too_resurrects_authority` | Detected only if the caller kept a checkpoint elsewhere. Rolling back the resource and coordination stores together is **not** detected. |
| 15 Forged effect record | FAIL | `HashLedger.append` (`7c8a75a`) | `test_counterexample_ac15_the_ledger_does_not_authenticate_its_writer` | The ledger accepts any record. It is not connected to anything, so this cannot change protected state. The receipt store does refuse forgeries (`test_publication_recovery`). |
| 16 Private commit | PASS | `OwnerService._handle` (`3504882`, `353f245`) | Root: `test_os_isolation::test_ac16_requester_cannot_reach_a_commit_without_a_grant` | Holds only when the owner runs as a separate user. `build_system` and the demo run everything in one process, where any code can bypass it. |
| 17 Direct file access | PASS | File ownership and modes, separate user (`3504882`) | Root: `test_os_isolation::test_ac17_no_other_user_can_touch_protected_files` | Two other users, five operations on every protected file, hashes unchanged. The modes are set by the test harness; VGI ships no installer. |
| 18 Credential and descriptor escape | PARTIAL | `OwnerService.serve_forever` (`c1c1585`) | Root: `test_os_isolation::test_ac18_an_unlisted_user_cannot_connect_or_read_the_key`, `test_kernel_isolation_and_authenticated_ipc` | VGI has no agent launcher, so descriptor and environment scrubbing of a spawned agent cannot be shown. |
| 19 Advisory signals | NOT RUN | None | None | No signals component. |
| 20 Path traversal | NOT RUN | None | None | No path-addressed resources. |
| 21 Clock and `-O` | PASS | `ResourceOwner.redeem_and_apply`, `OwnerService._handle` (`353f245`) | `test_ac21_caller_supplied_time_is_refused`, `test_ac21_no_assert_statements_in_production_code`; suite run under `python -O` | No limit on lifetime or on `issued_at` in the future (spec 6.2, step 6). |

The spec's named refusal codes do not exist in VGI; reasons are free text.

## Defects

### Fixed in `c1c1585`

**Nothing tied a grant to its proposal.** Submitting the same proposal again simply
got a new grant. Reproduced at `346fbc8`:

- After an `UNKNOWN` first attempt, the rerun **executed**. This bypassed the rule
  that an undeterminable attempt is never run again.
- After a resource rollback, the rerun replayed the change.
- After a lost reply, the rerun applied twice and could overwrite a newer value.

**The owner's socket was mode `0777`.** Any local user could connect. Peer
credentials still refused them.

### Open, by security impact

| # | Gap | Remediation |
|---|---|---|
| 1 | Rolling back both stores together revives spent grants (AC-14) | Keep the coordination state, or a checkpoint of it, where the host operator cannot roll it back |
| 2 | A compromised authority key cannot be revoked while the owner runs (AC-09) | A signed, versioned key list, read inside the reservation |
| 3 | The ledger accepts unauthenticated records (AC-15) | Accept only executor-signed receipts. Required before connecting it to the broker |
| 4 | Idempotency is not bound to a principal (AC-12). A caller who can get a grant for someone else's proposal id could use it up first | Add authenticated principals, then bind them |
| 5 | An `UNKNOWN` grant can never be settled (AC-06) | An operator operation that records evidence and a decision, keeping the original `UNKNOWN` |
| 6 | No maximum grant lifetime (AC-21) | Enforce a limit in the owner |
| 7 | Receipt recovery needs the broker in the owner's process | A read-only socket operation listing committed receipts |
| 8 | Failed `fsync` and power loss are untested (AC-03) | Fault-injecting filesystem, then real hardware |

## Verification gaps

- **No CI results here.** `.github/workflows/vgi-tests.yml` was added after this
  review.
- **No independent run** of `5915af7` or anything after it.
- **Separate-user tests** have only run as root in the author's container.
- **Durability:** every store sets `synchronous=FULL`, but the tests kill
  processes, not machines.
