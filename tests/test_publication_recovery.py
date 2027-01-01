"""Receipt publication across crashes (T08, SEC-014).

The resource owner commits an effect and its signed receipt in one transaction.
The broker then publishes that receipt to the evidence store, a separate database.
A crash between the two leaves a committed redemption with no published evidence.

Recovery republishes the ORIGINAL receipt from the owner's ledger. It needs
nothing from the broker, which keeps no durable state, and it never re-executes.

Repeating a `set` does not show in the stored value, so these tests count real
writes to `config` with a database trigger that the code under test knows nothing
about.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from vgi.contracts import canonical
from vgi.crypto import KeyPair
from vgi.evidence.receipts import ReceiptConflict, ReceiptStore
from vgi.evidence.witness import Witness
from vgi.execution.broker import Broker, PublicationPending
from vgi.execution.freshness import COMMITTED, FreshnessAuthority
from vgi.execution.resource_owner import (
    AuthorizationError,
    RecoveryBlocked,
    ResourceOwner,
)
from vgi.governance.grants import GrantAuthority
from vgi.governance.policy import default_config_policy
from vgi.intelligence.proposer import Proposer

NOTHING = {"blocked": [], "rolled_back": []}


class _World:
    """One process's view: fresh objects, no memory of earlier ones, same files."""

    def __init__(self, t, *, owner_hook=None, broker_hook=None, store_hook=None, store_cls=ReceiptStore):
        self.coord = FreshnessAuthority(t.coord_db)
        self.authority = GrantAuthority(
            t.authority_key, default_config_policy(), self.coord, ttl_seconds=t.ttl
        )
        self.owner = ResourceOwner(
            t.resource_db,
            executor_key=t.executor_key,
            authority_verify_key=t.authority_key.verify_key,
            freshness=self.coord,
            crash_hook=owner_hook,
        )
        self.store = store_cls(
            t.receipts_db, executor_verify_key=t.executor_key.verify_key, crash_hook=store_hook
        )
        self.witness = Witness(t.resource_db, executor_verify_key=t.executor_key.verify_key)
        self.broker = Broker(
            authority=self.authority,
            resource_owner=self.owner,
            receipts=self.store,
            witness=self.witness,
            crash_hook=broker_hook,
        )

    def close(self) -> None:
        self.owner.close()
        self.store.close()
        self.coord.close()


class _Base(unittest.TestCase):
    ttl = 300.0

    def setUp(self) -> None:
        self.workdir = tempfile.mkdtemp(prefix="vgi-pub-")
        self.addCleanup(shutil.rmtree, self.workdir, ignore_errors=True)
        self.resource_db = os.path.join(self.workdir, "resource.db")
        self.coord_db = os.path.join(self.workdir, "coord.db")
        self.receipts_db = os.path.join(self.workdir, "receipts.db")
        self.authority_key = KeyPair.generate()
        self.executor_key = KeyPair.generate()
        self._open().close()  # create schemas
        self._sql(
            self.resource_db,
            "CREATE TABLE writes (key TEXT, value TEXT)",
            "CREATE TRIGGER count_insert AFTER INSERT ON config "
            "BEGIN INSERT INTO writes VALUES (new.key, new.value); END",
            "CREATE TRIGGER count_update AFTER UPDATE ON config "
            "BEGIN INSERT INTO writes VALUES (new.key, new.value); END",
        )

    def _open(self, **kw) -> _World:
        world = _World(self, **kw)
        self.addCleanup(world.close)
        return world

    def _sql(self, db: str, *statements, params=()) -> list:
        conn = sqlite3.connect(db, timeout=30)
        try:
            rows = []
            for s in statements:
                rows = conn.execute(s, params).fetchall()
            conn.commit()
            return rows
        finally:
            conn.close()

    def _writes(self) -> int:
        return self._sql(self.resource_db, "SELECT COUNT(*) FROM writes")[0][0]

    def _ledger(self) -> dict:
        """grant_id -> canonical bytes of what the owner originally signed."""
        return {
            g: canonical(json.loads(t))
            for g, t in self._sql(
                self.resource_db, "SELECT grant_id, receipt_json FROM redemptions"
            )
        }

    def _evidence(self) -> dict:
        rows = self._sql(self.receipts_db, "SELECT grant_id, signed_json FROM receipts")
        self.assertEqual(len(rows), len({g for g, _ in rows}), "two receipts for one grant")
        return {g: canonical(json.loads(t)) for g, t in rows}

    def _propose(self, value="debug", key="log.level", precondition=None):
        return Proposer().propose_config_change(key, value, precondition=precondition)

    def _run_and_die(self, proposal=None, **hooks) -> None:
        """Run one transaction in a child that SIGKILLs itself at a boundary."""
        proposal = proposal or self._propose()
        wanted = {name: boundary for name, boundary in hooks.items()}
        pid = os.fork()
        if pid == 0:
            try:
                def killer(at):
                    def hook(boundary):
                        if boundary == at:
                            os.kill(os.getpid(), signal.SIGKILL)
                    return hook

                _World(self, **{n: killer(b) for n, b in wanted.items()}).broker.run(proposal)
            finally:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status), f"child was not killed: {status}")
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)

    def _commit_unpublished(self, n: int) -> None:
        """n redemptions committed by the owner, none of them published."""
        world = self._open()
        for i in range(n):
            p = self._propose(f"v{i}")
            world.owner.redeem_and_apply(
                {"effect": p.effect, "grant_token": world.authority.issue(p).to_dict()}
            )
        world.close()
        self.assertEqual(self._evidence(), {})

    def _assert_reconciled(self, world, *, redemptions: int, writes: int) -> None:
        ledger = self._ledger()
        self.assertEqual(len(ledger), redemptions)
        self.assertEqual(self._evidence(), ledger)  # every original, nothing else
        self.assertEqual(self._writes(), writes)
        self.assertEqual(world.owner.unresolved_grants(), NOTHING)
        for gid in ledger:
            self.assertEqual(world.coord.state(gid), COMMITTED)


@unittest.skipUnless(hasattr(os, "fork"), "needs fork for real process termination")
class CrashDuringPublicationTest(_Base):
    def test_sigkill_at_each_boundary_then_restart(self) -> None:
        for hooks in (
            {"owner_hook": "after_commit"},
            {"broker_hook": "before_publish"},
            {"store_hook": "mid_publish"},
            {"broker_hook": "after_publish"},
        ):
            with self.subTest(**hooks):
                before_r, before_w = len(self._ledger()), self._writes()
                self._run_and_die(**hooks)
                published_before_restart = len(self._evidence()) - before_r
                self.assertEqual(
                    published_before_restart, int(hooks == {"broker_hook": "after_publish"})
                )
                # The grant token died with the process. Recovery runs at startup.
                world = self._open()
                self.assertTrue(world.broker.startup_recovery.complete)
                self._assert_reconciled(
                    world, redemptions=before_r + 1, writes=before_w + 1
                )
                world.close()

    def test_recovered_receipt_is_the_original_and_checks_out(self) -> None:
        proposal = self._propose()
        self._run_and_die(proposal, broker_hook="before_publish")
        (original,) = self._ledger().values()
        world = self._open()
        (gid,) = world.broker.startup_recovery.published
        signed = world.store.get(gid)
        self.assertEqual(canonical(signed.to_dict()), original)
        self.assertTrue(world.witness.reconcile(signed, proposal.effect).trustworthy)

    def test_sigkill_in_the_middle_of_recovery(self) -> None:
        self._commit_unpublished(4)
        for _ in range(2):  # die on the 2nd receipt, then again on the next restart
            pid = os.fork()
            if pid == 0:
                try:
                    seen = []

                    def hook(boundary):
                        seen.append(boundary)
                        if len(seen) == 2:
                            os.kill(os.getpid(), signal.SIGKILL)

                    _World(self, store_hook=hook)
                finally:
                    os._exit(3)
            _, status = os.waitpid(pid, 0)
            self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(len(self._evidence()), 2)  # one durable receipt per attempt
        world = self._open()
        self.assertEqual(len(world.broker.startup_recovery.published), 2)
        self.assertEqual(len(world.broker.startup_recovery.already_published), 2)
        self._assert_reconciled(world, redemptions=4, writes=4)

    def test_ambiguous_crash_stays_blocked_and_publishes_nothing(self) -> None:
        # Negative control: no commit is known, so there is no receipt to publish
        # and recovery must not turn UNKNOWN into anything else.
        self._run_and_die(owner_hook="after_reserve")
        world = self._open()
        report = world.broker.startup_recovery
        self.assertTrue(report.complete)
        self.assertEqual(report.published, ())
        self.assertEqual(self._evidence(), {})
        self.assertEqual(len(world.owner.unresolved_grants()["blocked"]), 1)
        self.assertEqual(self._writes(), 0)


class RecoveryTest(_Base):
    def test_wiped_evidence_store_is_rebuilt_from_originals(self) -> None:
        world = self._open()
        for value, pre in (("a", None), ("b", "a"), ("c", "WRONG")):  # last is rejected
            world.broker.run(self._propose(value, precondition=pre))
        world.close()
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(self.receipts_db + suffix):
                os.remove(self.receipts_db + suffix)
        world = self._open()
        self.assertEqual(len(world.broker.startup_recovery.published), 3)
        self._assert_reconciled(world, redemptions=3, writes=2)
        outcomes = [json.loads(v)["receipt"]["outcome"] for v in self._evidence().values()]
        self.assertEqual(sorted(outcomes), ["applied", "applied", "rejected"])

    def test_wipe_mid_flight_with_the_same_broker_still_running(self) -> None:
        world = self._open()
        world.broker.run(self._propose("a"))
        self._sql(self.receipts_db, "DELETE FROM receipts")
        world.broker.run(self._propose("b"))
        self.assertTrue(world.broker.recover_publications().complete)
        self._assert_reconciled(world, redemptions=2, writes=2)

    def test_repeated_recovery_changes_nothing(self) -> None:
        self._commit_unpublished(3)
        world = self._open()
        self.assertEqual(len(world.broker.startup_recovery.published), 3)

        def state():
            return (
                self._sql(self.receipts_db, "SELECT rowid, * FROM receipts ORDER BY rowid"),
                self._sql(self.resource_db, "SELECT * FROM config"),
                self._sql(self.resource_db, "SELECT * FROM redemptions ORDER BY rowid"),
                self._sql(self.coord_db, "SELECT * FROM grants ORDER BY grant_id"),
            )

        first = state()
        for _ in range(3):
            report = world.broker.recover_publications()
            self.assertEqual((report.published, report.repaired), ((), ()))
            self.assertEqual(len(report.already_published), 3)
            self.assertEqual(state(), first)
            world.close()
            world = self._open()  # and across restarts
        self._assert_reconciled(world, redemptions=3, writes=3)

    def test_concurrent_recoveries_publish_each_receipt_once(self) -> None:
        self._commit_unpublished(5)
        barrier, reports, errors = threading.Barrier(4), [], []

        def worker():
            world = None
            try:
                barrier.wait()
                world = _World(self)
                reports.append(world.broker.startup_recovery)
            except Exception as e:  # pragma: no cover - surfaced below
                errors.append(e)
            finally:
                if world is not None:
                    world.close()

        threads = [threading.Thread(target=worker) for _ in range(4)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(errors, [])
        self.assertTrue(all(r.complete for r in reports))
        self.assertEqual(sum(len(r.published) for r in reports), 5)
        self._assert_reconciled(self._open(), redemptions=5, writes=5)

    def test_receipt_survives_a_resource_rollback_without_replay(self) -> None:
        world = self._open()
        world.broker.run(self._propose("a"))
        self._sql(self.resource_db, "DELETE FROM redemptions", "DELETE FROM config")
        world.close()
        before = self._evidence()
        world = self._open()
        self.assertEqual(self._evidence(), before)  # evidence is never deleted
        self.assertIsNone(world.owner.current_value("log.level"))  # nor re-applied
        self.assertEqual(world.owner.unresolved_grants()["rolled_back"], list(before))

    def test_failed_publication_says_committed_and_is_recoverable(self) -> None:
        world = self._open()
        self._sql(
            self.receipts_db,
            "CREATE TRIGGER down BEFORE INSERT ON receipts "
            "BEGIN SELECT RAISE(ABORT, 'evidence store unavailable'); END",
        )
        with self.assertRaises(PublicationPending) as ctx:
            world.broker.run(self._propose())
        # The caller learns the redemption committed, and gets the real receipt.
        pending = ctx.exception.receipt
        self.assertEqual([canonical(pending.to_dict())], list(self._ledger().values()))
        self.assertEqual(self._evidence(), {})
        with self.assertRaises(sqlite3.DatabaseError):
            world.broker.recover_publications()  # still down: no false success
        self._sql(self.receipts_db, "DROP TRIGGER down")
        self.assertTrue(world.broker.recover_publications().complete)
        self._assert_reconciled(world, redemptions=1, writes=1)


class RecoveryValidatorTest(_Base):
    """Negative controls: bad evidence must be refused and never called success."""

    def _tampered(self, text: str) -> dict:
        doc = json.loads(text)
        r = doc["receipt"]

        def with_receipt(**kw):
            return json.dumps({**doc, "receipt": {**r, **kw}})

        def resigned(key, **kw):
            body = {k: v for k, v in {**r, **kw}.items() if v is not ...}
            return json.dumps(
                {"receipt": body, "signature": key.sign(canonical(body)),
                 "executor_key_id": self.executor_key.key_id}
            )

        return {
            "empty": "",
            "torn in half": text[: len(text) // 2],
            "missing last byte": text[:-1],
            "null": "null",
            "no signature": json.dumps({k: v for k, v in doc.items() if k != "signature"}),
            "null signature": json.dumps({**doc, "signature": None}),
            "extra envelope field": json.dumps({**doc, "note": "x"}),
            "outcome edited": with_receipt(outcome="rejected"),
            "value edited": with_receipt(new_value="evil"),
            "signed by another key": resigned(KeyPair.generate()),
            "another key id": json.dumps({**doc, "executor_key_id": KeyPair.generate().key_id}),
            "outcome is a list": with_receipt(outcome=["applied"]),
            "stored as bytes": text.encode(),
            "duplicate key": text.replace('"outcome":', '"outcome": "rejected", "outcome":', 1),
            # Genuinely signed, but not a complete or coherent receipt for this grant.
            "signed but missing field": resigned(self.executor_key, outcome=...),
            "signed but unknown outcome": resigned(self.executor_key, outcome="maybe"),
            "signed but extra field": resigned(self.executor_key, note="x"),
            "signed but typed value": resigned(self.executor_key, new_value=5),
            "signed but untyped time": resigned(self.executor_key, applied_at="now"),
            "signed for another grant": resigned(self.executor_key, grant_id="grant-x"),
            "signed for another effect": resigned(self.executor_key, effect_id="0" * 64),
        }

    def test_bad_receipts_are_reported_not_published(self) -> None:
        self._commit_unpublished(3)
        rows = self._sql(
            self.resource_db, "SELECT grant_id, receipt_json FROM redemptions ORDER BY rowid"
        )
        gid, good = rows[1]  # the middle one, so a stop-at-first-error bug shows
        for name, bad in self._tampered(good).items():
            with self.subTest(case=name):
                self._sql(self.receipts_db, "DELETE FROM receipts")
                self._sql(
                    self.resource_db,
                    "UPDATE redemptions SET receipt_json = ? WHERE grant_id = ?",
                    params=(bad, gid),
                )
                world = self._open()
                report = world.broker.startup_recovery
                self.assertFalse(report.complete)
                self.assertEqual(list(report.problems), [gid])
                self.assertEqual(set(self._evidence()), {rows[0][0], rows[2][0]})
                self.assertEqual(self._writes(), 3)
                world.close()
        self._sql(
            self.resource_db,
            "UPDATE redemptions SET receipt_json = ? WHERE grant_id = ?",
            params=(good, gid),
        )
        self._assert_reconciled(self._open(), redemptions=3, writes=3)

    def test_direct_publication_of_a_forgery_is_refused(self) -> None:
        self._commit_unpublished(1)
        ((gid, eid, text),) = self._sql(
            self.resource_db, "SELECT grant_id, effect_id, receipt_json FROM redemptions"
        )
        world = self._open()
        self._sql(self.receipts_db, "DELETE FROM receipts")
        for name, bad in self._tampered(text).items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    world.store.publish(bad, grant_id=gid, effect_id=eid)
        self.assertEqual(self._evidence(), {})

    def test_corrupt_evidence_is_repaired_and_the_bad_bytes_kept(self) -> None:
        world = self._open()
        world.broker.run(self._propose())
        ((good,),) = self._sql(self.receipts_db, "SELECT signed_json FROM receipts")
        for column, bad in (
            ("signed_json", good[: len(good) // 2]),
            ("signed_json", good.replace('"applied"', '"rejected"')),
            ("outcome", "rejected"),  # index column disagrees with the signed body
            ("grant_id", "grant-elsewhere"),
        ):
            with self.subTest(column=column, bad=bad[:20]):
                self._sql(
                    self.receipts_db, f"UPDATE receipts SET {column} = ?", params=(bad,)
                )
                report = world.broker.recover_publications()
                self.assertEqual(len(report.repaired), 1)
                self.assertTrue(report.complete)
                self._assert_reconciled(world, redemptions=1, writes=1)
        kept = self._sql(self.receipts_db, "SELECT row_json FROM quarantine ORDER BY rowid")
        self.assertEqual(len(kept), 4)
        self.assertIn(good[: len(good) // 2], json.loads(kept[0][0]))

    def test_evidence_rows_with_swapped_contents_are_repaired(self) -> None:
        world = self._open()
        world.broker.run(self._propose("a"))
        world.broker.run(self._propose("b"))
        rows = self._sql(self.receipts_db, "SELECT rowid, signed_json FROM receipts")
        for (rowid, _), (_, other) in zip(rows, reversed(rows)):
            self._sql(
                self.receipts_db,
                f"UPDATE receipts SET signed_json = ? WHERE rowid = {rowid}",
                params=(other,),
            )
        report = world.broker.recover_publications()
        self.assertTrue(report.complete)
        self.assertEqual(len(report.repaired), 2)
        self._assert_reconciled(world, redemptions=2, writes=2)

    def test_evidence_row_with_a_lost_identifier_is_repaired(self) -> None:
        world = self._open()
        world.broker.run(self._propose())
        self._sql(self.receipts_db, "UPDATE receipts SET receipt_id = NULL")
        self.assertTrue(world.broker.recover_publications().complete)
        self._assert_reconciled(world, redemptions=1, writes=1)

    def test_two_valid_receipts_for_one_grant_is_a_conflict(self) -> None:
        # The executor signed two different stories. Neither is overwritten.
        world = self._open()
        world.broker.run(self._propose())
        ((gid, eid, text),) = self._sql(
            self.receipts_db, "SELECT grant_id, effect_id, signed_json FROM receipts"
        )
        body = {**json.loads(text)["receipt"], "new_value": "other"}
        rival = canonical(
            {"receipt": body, "signature": self.executor_key.sign(canonical(body)),
             "executor_key_id": self.executor_key.key_id}
        ).decode()
        self._sql(self.receipts_db, "UPDATE receipts SET signed_json = ?", params=(rival,))
        with self.assertRaises(ReceiptConflict):
            world.store.publish(text, grant_id=gid, effect_id=eid)
        report = world.broker.recover_publications()
        self.assertFalse(report.complete)
        self.assertEqual(list(report.problems), [gid])
        ((now,),) = self._sql(self.receipts_db, "SELECT signed_json FROM receipts")
        self.assertEqual(now, rival)

    def test_report_requires_the_original_not_just_a_valid_receipt(self) -> None:
        key = self.executor_key

        class SubstitutingStore(ReceiptStore):
            def get(self, grant_id):
                signed = super().get(grant_id)
                body = {**signed.receipt, "new_value": "other"}
                return type(signed)(body, key.sign(canonical(body)), key.key_id)

        self._commit_unpublished(1)
        world = self._open(store_cls=SubstitutingStore)
        self.assertFalse(world.broker.startup_recovery.complete)

    def test_report_believes_the_store_not_the_publish_call(self) -> None:
        class LyingStore(ReceiptStore):
            def publish(self, *a, **kw):
                return "published"

        self._commit_unpublished(2)
        world = self._open(store_cls=LyingStore)
        self.assertFalse(world.broker.startup_recovery.complete)
        self.assertEqual(len(world.broker.startup_recovery.problems), 2)
        self.assertEqual(world.broker.startup_recovery.published, ())


class ExpiryAfterCommitTest(_Base):
    """Expiry limits new authority. It must not misreport what already happened."""

    def _later(self):
        """Move the clock past expiry, without waiting for real time."""
        later = time.time() + 2 * self.ttl
        return mock.patch("vgi.execution.resource_owner.time.time", return_value=later)

    def _request(self, world):
        p = self._propose()
        token = world.authority.issue(p).to_dict()
        return {"effect": p.effect, "grant_token": token}, token["grant"]["grant_id"]

    def test_late_retry_of_a_committed_grant_returns_the_original(self) -> None:
        world = self._open()
        request, _ = self._request(world)
        first = world.owner.redeem_and_apply(request)
        with self._later():
            self.assertEqual(world.owner.redeem_and_apply(request), first)
        self.assertEqual(self._writes(), 1)

    def test_expired_undetermined_grant_is_unknown_not_refused(self) -> None:
        world = self._open()
        request, gid = self._request(world)
        proposal_id = request["grant_token"]["grant"]["proposal_id"]
        world.coord.reserve(gid, 1, proposal_id)  # what a crash after reservation leaves behind
        with self._later(), self.assertRaisesRegex(RecoveryBlocked, "expired"):
            world.owner.redeem_and_apply(request)
        self.assertEqual(self._writes(), 0)

    def test_expired_unused_grant_is_refused_and_never_reserved(self) -> None:
        world = self._open()
        request, gid = self._request(world)
        with self._later(), self.assertRaises(AuthorizationError) as ctx:
            world.owner.redeem_and_apply(request)
        self.assertNotIsInstance(ctx.exception, RecoveryBlocked)
        self.assertIsNone(world.coord.state(gid))
        self.assertEqual(self._writes(), 0)


if __name__ == "__main__":
    unittest.main()
