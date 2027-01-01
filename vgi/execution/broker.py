"""The broker coordinates one protected transaction across the three domains.

It does not hold any authority of its own. It carries a proposal to the grant
authority, carries the resulting grant to the resource owner, publishes the
receipt to the evidence store, and asks the witness to confirm the real effect.
The `TransactionResult` it returns is the full, inspectable evidence trail.

Publication and recovery
------------------------
The owner's commit and the evidence store are separate databases, so a crash can
leave a committed redemption unpublished. The broker keeps NO durable state of
its own, so there is nothing to lose or wipe: what still needs publishing is
always the difference between the owner's ledger (authoritative) and the evidence
store. `recover_publications` closes that difference with the original receipts.
It runs at startup, can be repeated safely, and never executes anything.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from vgi.contracts import Proposal, SignedReceipt, canonical, strict_loads
from vgi.evidence.receipts import ReceiptConflict, ReceiptRejected, ReceiptStore
from vgi.evidence.witness import Reconciliation, Witness
from vgi.execution.resource_owner import ResourceOwner
from vgi.governance.grants import GrantAuthority, GrantToken


class PublicationPending(Exception):
    """The redemption COMMITTED, but its receipt is not in the evidence store.

    Fix the evidence store, then run `recover_publications` or the same proposal
    again; neither applies the change twice. `receipt` is the original; its outcome
    says whether the change was applied or rejected.
    """

    def __init__(self, receipt: SignedReceipt):
        super().__init__(
            f"redemption {receipt.receipt['grant_id']} committed "
            f"(outcome {receipt.receipt['outcome']}) but its receipt is not published"
        )
        self.receipt = receipt


@dataclass(frozen=True)
class PublicationReport:
    """What recovery found, by grant id. `problems` maps a grant to its reason."""

    published: tuple = ()
    already_published: tuple = ()
    repaired: tuple = ()
    problems: dict = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        """Every redemption in the owner's ledger has its original receipt filed."""
        return not self.problems


@dataclass(frozen=True)
class TransactionResult:
    proposal: Proposal
    grant: GrantToken
    receipt: SignedReceipt
    reconciliation: Reconciliation

    @property
    def outcome(self) -> str:
        return self.receipt.receipt["outcome"]

    @property
    def verified(self) -> bool:
        """True only when the effect applied AND an independent read confirms it."""
        return self.outcome in ("applied", "duplicate") and self.reconciliation.trustworthy


class Broker:
    def __init__(
        self,
        *,
        authority: GrantAuthority,
        resource_owner: ResourceOwner,
        receipts: ReceiptStore,
        witness: Witness,
        crash_hook=None,
    ):
        self._authority = authority
        self._owner = resource_owner
        self._receipts = receipts
        self._witness = witness
        self._crash_hook = crash_hook  # crash_hook(boundary), for recovery tests
        # If the evidence store is unusable this raises, and no new work starts.
        self.startup_recovery = self.recover_publications()

    def _crash(self, boundary: str) -> None:
        if self._crash_hook is not None:
            self._crash_hook(boundary)

    def recover_publications(self) -> PublicationReport:
        """Publish every committed receipt that the evidence store lacks.

        A receipt that is bad or in conflict is reported and the rest continue.
        Storage failures propagate. The report is decided by reading the store
        back, not by what the publish calls returned.
        """
        ledger = self._owner.committed_receipts()
        results: dict = {}
        problems: dict = {}
        for grant_id, effect_id, text in ledger:
            try:
                results[grant_id] = self._receipts.publish(
                    text, grant_id=grant_id, effect_id=effect_id
                )
            except (ReceiptRejected, ReceiptConflict) as e:
                problems[grant_id] = str(e)
        for grant_id, _, text in ledger:
            if grant_id in problems:
                continue
            try:
                filed = self._receipts.get(grant_id)
                if filed is None or filed.to_dict() != strict_loads(text):
                    problems[grant_id] = "the original is not in the evidence store"
            except ValueError as e:
                problems[grant_id] = f"filed receipt is invalid: {e}"
        return PublicationReport(
            problems=problems,
            **{
                kind: tuple(g for g, r in results.items() if r == kind and g not in problems)
                for kind in ("published", "already_published", "repaired")
            },
        )

    def run(self, proposal: Proposal) -> TransactionResult:
        grant = self._authority.issue(proposal)  # GrantError if policy denies
        request = {"effect": proposal.effect, "grant_token": grant.to_dict()}
        receipt = self._owner.redeem_and_apply(request)  # AuthorizationError if denied
        self._crash("before_publish")
        try:
            self._receipts.publish(
                canonical(receipt.to_dict()).decode("utf-8"),
                # Rerunning a proposal returns its original receipt, which names the
                # grant that committed, not the one just issued.
                grant_id=receipt.receipt["grant_id"],
                effect_id=grant.grant["effect_id"],
            )
        except Exception as e:
            # The redemption is already committed, so a bare storage error would
            # wrongly read as "it did not happen".
            raise PublicationPending(receipt) from e
        self._crash("after_publish")
        reconciliation = self._witness.reconcile(receipt, proposal.effect)
        return TransactionResult(
            proposal=proposal,
            grant=grant,
            receipt=receipt,
            reconciliation=reconciliation,
        )
