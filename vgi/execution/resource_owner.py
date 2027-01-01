"""The resource owner holds the protected resource and is its only mutator.

Trust-boundary model
--------------------
In production this process runs under its own operating-system identity, with
the resource database owned mode 0600 by that identity. The *only* way to change
the resource is to present a valid grant to `redeem_and_apply`. There is no
ungated setter. (A privileged host administrator is outside the attacker model;
see docs/THREAT_MODEL.md.)

Redemption protocol
-------------------
All verification happens before anything is written. Then, holding the resource
database's write lock (BEGIN IMMEDIATE):

1. If this grant, or its proposal under any other grant, already has a local
   redemption record, return the stored receipt (idempotent retry; concurrent
   racers land here too).
2. Reserve the grant and its proposal in the independent coordination store. That one atomic
   transaction is the authorization cutoff: it refuses a revoked grant, and it
   reports any earlier reservation:
     * COMMITTED, but no local record -> the resource was rolled back: refuse.
     * PENDING,  but no local record -> prior execution cannot be determined
       (crash before commit, or commit then rollback): RecoveryBlocked/UNKNOWN.
3. Apply the effect and write the redemption record in the same transaction;
   commit.
4. After the commit, mark the grant COMMITTED in the coordination store. A crash
   before this step is repaired by `recover()` at the next start, because the
   local record proves the commit happened.

Named boundaries (`before_transaction`, `after_reserve`, `mid_transaction`,
`after_commit`) call an optional hook so tests can kill the process — or race a
revocation — at exactly those points.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from typing import Any

from vgi.contracts import (
    Receipt,
    SignedReceipt,
    canonical,
    effect_identity,
    validate_effect,
)
from vgi.crypto import KeyPair, VerifyKey
from vgi.execution.freshness import COMMITTED, PENDING, FreshnessAuthority
from vgi.governance.grants import GrantToken

# SignedReceipt is defined in vgi.contracts (it crosses the execution/evidence
# boundary). Re-exported here so callers can keep importing it from execution.
__all__ = ["AuthorizationError", "RecoveryBlocked", "ResourceOwner", "SignedReceipt"]


class AuthorizationError(Exception):
    """Raised when a request cannot be authorized. The resource is untouched."""


class RecoveryBlocked(AuthorizationError):
    """Prior execution of this grant cannot be determined (reserved, but no local
    record). The grant is never re-executed automatically; the outcome is UNKNOWN
    until an operator investigates and, if appropriate, issues a new grant."""


class ResourceOwner:
    def __init__(
        self,
        db_path: str,
        *,
        executor_key: KeyPair,
        authority_verify_key: VerifyKey,
        freshness: FreshnessAuthority,
        crash_hook=None,
    ):
        self._path = db_path
        self._key = executor_key
        self._authority = authority_verify_key
        self._freshness = freshness  # the independent coordination store
        # crash_hook(boundary: str) -> None, called at each named boundary.
        self._crash_hook = crash_hook
        self._conn = sqlite3.connect(db_path, timeout=30)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA busy_timeout=30000")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS redemptions ("
            "  grant_id TEXT PRIMARY KEY,"
            "  effect_id TEXT NOT NULL,"
            "  receipt_json TEXT NOT NULL,"
            "  supersedes TEXT,"
            "  proposal_id TEXT NOT NULL UNIQUE"
            ")"
        )
        self._conn.commit()
        self.recover()

    @property
    def executor_verify_key(self) -> VerifyKey:
        return self._key.verify_key

    def _crash(self, boundary: str) -> None:
        if self._crash_hook is not None:
            self._crash_hook(boundary)

    def recover(self) -> int:
        """Startup reconciliation. Every grant with a local redemption record did
        commit here, so mark it COMMITTED in the coordination store (repairing a
        crash between commit and mark), and re-assert any replacement resolution
        (repairing a crash between commit and record_resolution). Grants that are
        PENDING with no local record are deliberately left PENDING: they stay
        blocked."""
        import json

        rows = self._conn.execute(
            "SELECT grant_id, supersedes, receipt_json, proposal_id FROM redemptions"
        ).fetchall()
        reconciled = 0
        for grant_id, supersedes, receipt_json, proposal_id in rows:
            if self._freshness.state(grant_id) != COMMITTED:
                self._freshness.mark_committed(grant_id, proposal_id)
                reconciled += 1
            if supersedes:
                outcome = json.loads(receipt_json)["receipt"]["outcome"]
                self._freshness.record_resolution(supersedes, grant_id, outcome)
        return reconciled

    def committed_receipts(self) -> list:
        """(grant_id, effect_id, signed receipt text) for every redemption committed
        here, oldest first. Read-only, and the authoritative source for republishing
        evidence. The text is returned as stored: the reader must validate it."""
        return self._conn.execute(
            "SELECT grant_id, effect_id, receipt_json FROM redemptions ORDER BY rowid"
        ).fetchall()

    def unresolved_grants(self) -> dict:
        """Grants the coordination store knows about that have no local record.

        This is the operator's worklist after a crash or a restore. Read-only.

        * ``blocked``     — reserved (PENDING), no local record. Prior execution is
          undeterminable: it may never have committed, or it may have committed and
          then been rolled back. Retries report UNKNOWN.
        * ``rolled_back`` — a redemption transaction COMMITTED and the local record
          is gone. "Committed" means the transaction committed, NOT that the
          mutation applied: a rejected precondition also commits a redemption. This
          list cannot distinguish applied from rejected (the coordination store does
          not record the outcome); consult the grant's receipt in the evidence
          store. Retries are refused.

        Neither list is cleared by issuing a new grant, and a replacement should
        authorize the presently-intended effect with a current-state precondition,
        not a verbatim re-run. See THREAT_MODEL.md, "Recovering a blocked grant".
        """
        local = {r[0] for r in self._conn.execute("SELECT grant_id FROM redemptions")}
        return {
            "blocked": [g for g in self._freshness.grants_in_state(PENDING) if g not in local],
            "rolled_back": [
                g for g in self._freshness.grants_in_state(COMMITTED) if g not in local
            ],
        }

    def resolutions_for(self, grant_id: str) -> list:
        """Replacement attempts recorded against an unresolved grant, in order.
        Each: {"replacement": id, "outcome": applied|rejected, "resolved_at": t}."""
        return self._freshness.resolutions_for(grant_id)

    def recovery_worklist(self) -> list:
        """The operator view that records what happened to BOTH grants: every
        unresolved grant, its category, and the replacement attempts against it.

        A grant with an `applied` replacement is marked resolved, yet it stays in
        its unresolved category and its own execution stays UNKNOWN — both facts
        are preserved, because a replacement establishes the desired state, it
        does not prove the original attempt did or did not happen.
        """
        unresolved = self.unresolved_grants()
        worklist = []
        for category in ("blocked", "rolled_back"):
            for gid in unresolved[category]:
                resolutions = self.resolutions_for(gid)
                worklist.append(
                    {
                        "grant_id": gid,
                        "category": category,
                        "original_execution": "UNKNOWN" if category == "blocked" else "LOST",
                        "resolutions": resolutions,
                        "resolved": any(r["outcome"] == "applied" for r in resolutions),
                    }
                )
        return worklist

    # -- the sole public mutation entry point -------------------------------

    def redeem_and_apply(self, request: dict) -> SignedReceipt:
        if not isinstance(request, dict):
            raise AuthorizationError("request must be an object")
        effect = request.get("effect")
        token_dict = request.get("grant_token")
        if effect is None or token_dict is None:
            raise AuthorizationError("request must carry both effect and grant_token")

        # Strict input validation: no malformed effect, no smuggled path field.
        try:
            validate_effect(effect)
        except ValueError as e:
            raise AuthorizationError(f"invalid effect: {e}")

        try:
            token = GrantToken.from_dict(token_dict)
            grant = token.grant

            # Authenticity: signed by the expected authority.
            if token.authority_key_id != self._authority.key_id:
                raise AuthorizationError("grant signed by an unrecognized authority")
            if not self._authority.verify(canonical(grant), token.signature):
                raise AuthorizationError("grant signature is invalid")

            expired = time.time() > float(grant["expires_at"])

            # Effect binding: exactly the authorized effect, nothing "close".
            if effect_identity(effect) != grant["effect_id"]:
                raise AuthorizationError("requested effect does not match grant")
            if effect_identity(grant["effect"]) != grant["effect_id"]:
                raise AuthorizationError("grant is internally inconsistent")

            grant_id = grant["grant_id"]
            seq = int(grant["freshness_seq"])
            supersedes = grant.get("supersedes")
            proposal_id = grant.get("proposal_id")
            if type(proposal_id) is not str or not proposal_id:
                raise AuthorizationError("grant does not name its proposal")
        except AuthorizationError:
            raise
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise AuthorizationError(f"malformed grant token: {type(e).__name__}")

        # A replacement must be compare-and-set, so it cannot overwrite a newer
        # update than the one its operator reviewed.
        if supersedes is not None and effect.get("precondition") is None:
            raise AuthorizationError(
                "replacement grant must carry a current-state precondition"
            )

        # Fast path for honest retries (re-checked under the lock below).
        existing = self._recorded(grant_id, proposal_id, effect)
        if existing is not None:
            return existing

        # Expiry limits NEW authority, so it is checked only now: a late retry of a
        # committed grant has already been given its original receipt, and an
        # expired grant whose history is undeterminable is UNKNOWN, not refused.
        if expired:
            if self._freshness.state(grant_id) == PENDING:
                raise RecoveryBlocked(
                    "grant expired after being reserved, with no local record: "
                    "prior execution cannot be determined (outcome UNKNOWN)"
                )
            raise AuthorizationError("grant has expired")

        self._crash("before_transaction")

        signed = self._redeem_locked(effect, grant_id, seq, supersedes, proposal_id)

        self._crash("after_commit")
        # If a racer committed this proposal under another grant, the receipt names
        # that grant: it is the one that committed.
        grant_id = signed.receipt["grant_id"]
        self._freshness.mark_committed(grant_id, proposal_id)
        # Record the resolution AFTER the commit; recover() re-asserts it if we
        # crash here. It never changes the superseded grant's own state.
        if supersedes is not None:
            self._freshness.record_resolution(
                supersedes, grant_id, signed.receipt["outcome"]
            )
        return signed

    # -- internals ----------------------------------------------------------

    def _recorded(self, grant_id: str, proposal_id: str, effect: dict):
        """The original receipt if this grant, or this proposal under any grant, was
        already redeemed here. One proposal id naming two effects is a conflict."""
        row = self._conn.execute(
            "SELECT effect_id, receipt_json FROM redemptions "
            "WHERE grant_id = ? OR proposal_id = ?",
            (grant_id, proposal_id),
        ).fetchone()
        if row is None:
            return None
        if row[0] != effect_identity(effect):
            raise AuthorizationError("proposal was already redeemed for a different effect")
        return SignedReceipt(**json.loads(row[1]))

    def _redeem_locked(
        self, effect: dict, grant_id: str, seq: int, supersedes: str | None, proposal_id: str
    ) -> SignedReceipt:
        key = effect["key"]
        new_value = effect["value"]
        precondition = effect.get("precondition")
        eid = effect_identity(effect)

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            # (1) Already redeemed here (honest retry, or a racer won).
            dup = self._recorded(grant_id, proposal_id, effect)
            if dup is not None:
                self._conn.commit()
                return dup

            # (1b) A replacement may only supersede a grant that is actually
            # unresolved here: known to the coordination store, with no local
            # record (i.e. blocked or rolled_back). Checked under the lock.
            if supersedes is not None:
                orig_state = self._freshness.state(supersedes)
                orig_local = cur.execute(
                    "SELECT 1 FROM redemptions WHERE grant_id = ?", (supersedes,)
                ).fetchone()
                if orig_state is None or orig_local is not None:
                    self._conn.rollback()
                    raise AuthorizationError(
                        "replacement supersedes a grant that is not unresolved"
                    )

            # (2) Authorization cutoff: atomic revocation check + reservation in the
            # coordination store, outside the resource's rollback boundary.
            reservation = self._freshness.reserve(grant_id, seq, proposal_id)
            if reservation == "revoked":
                raise AuthorizationError("grant has been revoked")
            if reservation == COMMITTED:
                raise AuthorizationError(
                    "grant or proposal committed per coordination store but absent locally; "
                    "resource state was rolled back - refusing replay"
                )
            if reservation == PENDING:
                raise RecoveryBlocked(
                    "grant or proposal was reserved but has no local record: prior execution "
                    "cannot be determined; refusing to re-execute (outcome UNKNOWN)"
                )

            self._crash("after_reserve")

            # (3) Apply + record atomically.
            prior_row = cur.execute(
                "SELECT value FROM config WHERE key = ?", (key,)
            ).fetchone()
            prior_value = prior_row[0] if prior_row else None

            if precondition is not None and prior_value != precondition:
                outcome, final_value = "rejected", prior_value
            else:
                # The effect and its redemption record commit together, or not at
                # all (SEC-013): a failed chronicle write rolls the effect back.
                cur.execute(
                    "INSERT INTO config (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, new_value),
                )
                self._crash("mid_transaction")
                outcome, final_value = "applied", new_value

            receipt = Receipt(
                receipt_id=f"rcpt-{uuid.uuid4().hex[:12]}",
                grant_id=grant_id,
                effect_id=eid,
                outcome=outcome,
                prior_value=prior_value,
                new_value=final_value,
                applied_at=time.time(),
            )
            signed = self._sign_receipt(receipt)
            cur.execute(
                "INSERT INTO redemptions (grant_id, effect_id, receipt_json, supersedes, proposal_id) "
                "VALUES (?, ?, ?, ?, ?)",
                (grant_id, eid, json.dumps(signed.to_dict()), supersedes, proposal_id),
            )
            self._conn.commit()
            return signed
        except Exception:
            self._conn.rollback()
            raise

    def _sign_receipt(self, receipt: Receipt) -> SignedReceipt:
        payload = receipt.to_dict()
        return SignedReceipt(
            receipt=payload,
            signature=self._key.sign(canonical(payload)),
            executor_key_id=self._key.key_id,
        )

    # -- read path used by the owner itself (NOT the independent witness) ----

    def current_value(self, key: str) -> Any:
        row = self._conn.execute(
            "SELECT value FROM config WHERE key = ?", (key,)
        ).fetchone()
        return row[0] if row else None

    def close(self) -> None:
        self._conn.close()
