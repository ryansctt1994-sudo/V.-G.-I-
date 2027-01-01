"""Weaver OS v0.1 acceptance criteria that VGI can exercise without root.

docs/WEAVER_OS_ACCEPTANCE.md maps all of AC-01..AC-21. The criteria that need
several OS users (AC-16, AC-17, AC-18) are in test_os_isolation.

Each refusal is paired with a positive control, and "unchanged" is checked by
counting real writes with a database trigger. This is local reproduction by the
author, not independent qualification.
"""

from __future__ import annotations

import ast
import dataclasses
import multiprocessing as mp
import os
import shutil
import signal
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import vgi
from vgi.contracts import Proposal, canonical
from vgi.crypto import KeyPair
from vgi.evidence.ledger import HashLedger
from vgi.evidence.receipts import ReceiptStore
from vgi.evidence.witness import Witness
from vgi.execution.broker import Broker
from vgi.execution.freshness import FreshnessAuthority
from vgi.execution.ipc import client_request
from vgi.execution.owner_service import OwnerService
from vgi.execution.resource_owner import AuthorizationError, RecoveryBlocked, ResourceOwner
from vgi.governance.grants import GrantAuthority, GrantError, GrantToken
from vgi.governance.policy import default_config_policy
from vgi.intelligence.proposer import Proposer


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="vgi-ac-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.resource_db = os.path.join(self.dir, "resource.db")
        self.coord_db = os.path.join(self.dir, "coord.db")
        self.executor_key = KeyPair.generate()
        self.coord = FreshnessAuthority(self.coord_db)
        self.addCleanup(self.coord.close)
        self.authority = GrantAuthority(KeyPair.generate(), default_config_policy(), self.coord)
        self.owner = self._owner(self.coord)
        self.addCleanup(self.owner.close)
        conn = sqlite3.connect(self.resource_db)
        conn.executescript(
            "CREATE TABLE writes (value TEXT);"
            "CREATE TRIGGER wi AFTER INSERT ON config BEGIN INSERT INTO writes VALUES (new.value); END;"
            "CREATE TRIGGER wu AFTER UPDATE ON config BEGIN INSERT INTO writes VALUES (new.value); END;"
        )
        conn.close()

    def _owner(self, coord, hook=None) -> ResourceOwner:
        return ResourceOwner(
            self.resource_db,
            executor_key=self.executor_key,
            authority_verify_key=self.authority.verify_key,
            freshness=coord,
            crash_hook=hook,
        )

    def _writes(self) -> list:
        conn = sqlite3.connect(self.resource_db, timeout=30)
        try:
            return [r[0] for r in conn.execute("SELECT value FROM writes ORDER BY rowid")]
        finally:
            conn.close()

    def _propose(self, value="debug", precondition=None, key="log.level") -> Proposal:
        return Proposer().propose_config_change(key, value, precondition=precondition)

    def _request(self, proposal: Proposal) -> dict:
        """A request under a NEW grant each time it is called."""
        return {"effect": proposal.effect, "grant_token": self.authority.issue(proposal).to_dict()}


class ProposalIdempotencyTest(_Base):
    """AC-12: one proposal has at most one effect, however many grants it gets."""

    def test_same_proposal_under_a_new_grant_returns_the_original(self) -> None:
        p = self._propose()
        first = self.owner.redeem_and_apply(self._request(p))
        self.assertEqual(self.owner.redeem_and_apply(self._request(p)), first)
        self.assertEqual(self._writes(), ["debug"])
        self.assertEqual(self.owner.unresolved_grants(), {"blocked": [], "rolled_back": []})
        # Control: a separate proposal for the same change is a separate decision.
        self.owner.redeem_and_apply(self._request(self._propose()))
        self.assertEqual(self._writes(), ["debug", "debug"])

    def test_late_rerun_cannot_overwrite_a_newer_value(self) -> None:
        p = self._propose("old")
        self.owner.redeem_and_apply(self._request(p))
        self.owner.redeem_and_apply(self._request(self._propose("new", precondition="old")))
        self.owner.redeem_and_apply(self._request(p))
        self.assertEqual(self.owner.current_value("log.level"), "new")

    def test_rerun_cannot_escape_an_unknown_outcome(self) -> None:
        # The first attempt's history is undeterminable. A fresh grant for the same
        # proposal must not turn UNKNOWN into permission to execute.
        p = self._propose()
        first = self._request(p)
        self.coord.reserve(first["grant_token"]["grant"]["grant_id"], 1, p.proposal_id)
        with self.assertRaises(RecoveryBlocked):
            self.owner.redeem_and_apply(self._request(p))
        self.assertEqual(self._writes(), [])

    def test_rerun_cannot_replay_after_a_resource_rollback(self) -> None:
        p = self._propose()
        self.owner.redeem_and_apply(self._request(p))
        conn = sqlite3.connect(self.resource_db)
        conn.executescript("DELETE FROM redemptions; DELETE FROM config;")
        conn.close()
        with self.assertRaises(AuthorizationError):
            self.owner.redeem_and_apply(self._request(p))
        self.assertEqual(self._writes(), ["debug"])

    def test_one_proposal_id_with_a_different_effect_is_a_conflict(self) -> None:
        p = self._propose("one")
        self.owner.redeem_and_apply(self._request(p))
        other = dataclasses.replace(p, effect={**p.effect, "value": "two"})
        with self.assertRaisesRegex(AuthorizationError, "different effect"):
            self.owner.redeem_and_apply(self._request(other))
        self.assertEqual(self._writes(), ["one"])

    def test_authority_requires_a_proposal_id(self) -> None:
        for bad in ("", None, 7):
            with self.subTest(proposal_id=bad):
                with self.assertRaises(GrantError):
                    self.authority.issue(dataclasses.replace(self._propose(), proposal_id=bad))

    def test_owner_refuses_a_signed_grant_that_names_no_proposal(self) -> None:
        good = self._request(self._propose())
        for bad in (None, "", 7):
            with self.subTest(proposal_id=bad):
                body = {**good["grant_token"]["grant"], "proposal_id": bad}
                token = GrantToken(
                    body, self.authority._key.sign(canonical(body)), self.authority._key.key_id
                )
                with self.assertRaisesRegex(AuthorizationError, "does not name its proposal"):
                    self.owner.redeem_and_apply(
                        {"effect": good["effect"], "grant_token": token.to_dict()}
                    )
        self.assertIsNone(self.coord.state(good["grant_token"]["grant"]["grant_id"]))
        self.assertEqual(self._writes(), [])

    def test_concurrent_grants_for_one_proposal_make_one_write(self) -> None:
        p = self._propose()
        requests = [self._request(p) for _ in range(8)]
        barrier, results = threading.Barrier(8), []

        def worker(request):
            coord = FreshnessAuthority(self.coord_db)
            owner = self._owner(coord)
            try:
                barrier.wait()
                results.append(owner.redeem_and_apply(request).receipt["receipt_id"])
            finally:
                owner.close()
                coord.close()

        threads = [threading.Thread(target=worker, args=(r,)) for r in requests]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(results), 8)
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(self._writes(), ["debug"])
        self.assertEqual(self.owner.unresolved_grants(), {"blocked": [], "rolled_back": []})

    def test_broker_rerun_publishes_and_returns_the_original(self) -> None:
        store = ReceiptStore(
            os.path.join(self.dir, "receipts.db"), executor_verify_key=self.executor_key.verify_key
        )
        self.addCleanup(store.close)
        broker = Broker(
            authority=self.authority,
            resource_owner=self.owner,
            receipts=store,
            witness=Witness(self.resource_db, executor_verify_key=self.executor_key.verify_key),
        )
        p = self._propose()
        first, again = broker.run(p), broker.run(p)
        self.assertEqual(again.receipt, first.receipt)
        self.assertTrue(again.verified)
        self.assertEqual(store.count(), 1)
        self.assertEqual(self._writes(), ["debug"])


class TokenTest(_Base):
    def test_ac07_changed_arguments_are_refused(self) -> None:
        request = self._request(self._propose())
        with self.assertRaises(AuthorizationError):
            self.owner.redeem_and_apply(
                {**request, "effect": {**request["effect"], "value": "evil"}}
            )
        self.assertEqual(self._writes(), [])
        self.owner.redeem_and_apply(request)  # control: unchanged, it applies
        self.assertEqual(self._writes(), ["debug"])

    def test_ac11_committed_token_after_expiry_and_revocation(self) -> None:
        request, unused = self._request(self._propose()), self._request(self._propose("x"))
        first = self.owner.redeem_and_apply(request)
        for r in (request, unused):
            self.coord.revoke(r["grant_token"]["grant"]["grant_id"])
        later = time.time() + 10_000
        with mock.patch("vgi.execution.resource_owner.time.time", return_value=later):
            self.assertEqual(self.owner.redeem_and_apply(request), first)
            with self.assertRaises(AuthorizationError):  # control: never committed
                self.owner.redeem_and_apply(unused)
        self.assertEqual(self._writes(), ["debug"])

    @unittest.skipUnless(hasattr(os, "fork"), "needs fork")
    def test_ac10_one_token_from_32_processes_makes_one_write(self) -> None:
        request = self._request(self._propose())
        ctx = mp.get_context("fork")
        barrier, results = ctx.Barrier(32), ctx.Queue()

        def child():
            coord = FreshnessAuthority(self.coord_db)
            owner = self._owner(coord)
            barrier.wait()
            try:
                results.put(owner.redeem_and_apply(request).receipt["receipt_id"])
            except Exception as e:
                results.put(f"error: {e!r}")

        procs = [ctx.Process(target=child) for _ in range(32)]
        [p.start() for p in procs]
        got = [results.get(timeout=60) for _ in procs]
        [p.join(timeout=60) for p in procs]
        self.assertEqual(len(set(got)), 1, set(got))
        self.assertEqual(self._writes(), ["debug"])

    def test_ac21_no_assert_statements_in_production_code(self) -> None:
        # `python -O` strips them, so a check written as an assert would vanish.
        files = list(Path(vgi.__file__).parent.rglob("*.py"))
        self.assertGreater(len(files), 10)
        found = [
            f"{f.name}:{n.lineno}"
            for f in files
            for n in ast.walk(ast.parse(f.read_text(encoding="utf-8")))
            if isinstance(n, ast.Assert)
        ]
        self.assertEqual(found, [])


@unittest.skipUnless(hasattr(os, "fork"), "needs fork")
class SeparateProcessTest(_Base):
    """The owner runs in another process; clients reach it only by socket."""

    def setUp(self) -> None:
        super().setUp()
        self.sock = os.path.join(self.dir, "owner.sock")
        try:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.bind(os.path.join(self.dir, "probe.sock"))
            probe.close()
        except OSError as e:
            self.skipTest(f"BLOCKED_ENVIRONMENT: cannot bind a Unix socket ({e})")

    def _start(self, kill_at=None) -> int:
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        pid = os.fork()
        if pid == 0:
            try:
                def hook(boundary):
                    if boundary == kill_at:
                        os.kill(os.getpid(), signal.SIGKILL)

                owner = self._owner(FreshnessAuthority(self.coord_db), hook)
                OwnerService(self.sock, owner, allowed_uids={os.geteuid()}).serve_forever()
            finally:
                os._exit(3)
        self.addCleanup(self._stop, pid)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.connect(self.sock)
                return pid
            except OSError:
                time.sleep(0.01)
        self.fail("owner service did not start")

    def _stop(self, pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        except (ProcessLookupError, ChildProcessError):
            pass

    def test_socket_is_private_unless_a_group_is_named(self) -> None:
        self._start()
        self.assertEqual(os.stat(self.sock).st_mode & 0o777, 0o600)

    def test_ac08_revocation_reaches_a_running_owner(self) -> None:
        self._start()
        a, b = self._request(self._propose("a")), self._request(self._propose("b"))
        self.coord.revoke(a["grant_token"]["grant"]["grant_id"])  # from this process
        self.assertEqual(client_request(self.sock, a)["outcome"], "REFUSED")
        self.assertEqual(self._writes(), [])
        self.assertEqual(client_request(self.sock, b)["outcome"], "COMMITTED")
        self.assertEqual(self._writes(), ["b"])

    def test_ac02_lost_acknowledgement_survives_an_owner_restart(self) -> None:
        pid = self._start(kill_at="after_commit")
        p = self._propose()
        request = self._request(p)
        with self.assertRaises(ConnectionError):  # committed, but no answer
            client_request(self.sock, request)
        os.waitpid(pid, 0)
        self._start()
        retry = client_request(self.sock, request)
        rerun = client_request(self.sock, self._request(p))  # same proposal, new grant
        self.assertEqual((retry["outcome"], rerun["outcome"]), ("COMMITTED", "COMMITTED"))
        self.assertEqual(retry["receipt"], rerun["receipt"])
        self.assertEqual(self._writes(), ["debug"])

    def test_ac01_crash_before_commit_has_no_effect_and_stays_unknown(self) -> None:
        # Deliberate divergence: the spec lets the retry succeed. VGI cannot tell
        # this from commit-then-rollback, so it answers UNKNOWN, to a rerun as well.
        pid = self._start(kill_at="mid_transaction")
        p = self._propose()
        request = self._request(p)
        with self.assertRaises(ConnectionError):
            client_request(self.sock, request)
        os.waitpid(pid, 0)
        self._start()
        self.assertEqual(client_request(self.sock, request)["outcome"], "UNKNOWN")
        self.assertEqual(client_request(self.sock, self._request(p))["outcome"], "UNKNOWN")
        self.assertEqual(self._writes(), [])

    def test_ac21_caller_supplied_time_is_refused(self) -> None:
        self._start()
        request = self._request(self._propose())
        self.assertEqual(client_request(self.sock, {**request, "now_unix": 1})["outcome"], "REFUSED")
        self.assertEqual(self._writes(), [])
        self.assertEqual(client_request(self.sock, request)["outcome"], "COMMITTED")


class LedgerLimitTest(unittest.TestCase):
    """What the hash chain does not do. Counter-examples, not achievements."""

    def setUp(self) -> None:
        d = tempfile.mkdtemp(prefix="vgi-ac-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.path = os.path.join(d, "ledger.db")
        self.ledger = HashLedger(self.path)
        self.addCleanup(self.ledger.close)
        for i in range(5):
            self.ledger.append({"n": i})

    def test_ac14_only_an_external_checkpoint_sees_a_truncated_tail(self) -> None:
        anchor = self.ledger.checkpoint()
        self.assertTrue(self.ledger.verify_against_checkpoint(anchor))
        conn = sqlite3.connect(self.path)
        conn.execute("DELETE FROM ledger WHERE seq = 5")
        conn.commit()
        conn.close()
        self.assertTrue(self.ledger.verify_chain())  # the chain alone looks fine
        self.assertFalse(self.ledger.verify_against_checkpoint(anchor))

    def test_counterexample_ac15_the_ledger_does_not_authenticate_its_writer(self) -> None:
        self.ledger.append({"outcome": "applied", "value": "never happened"})
        self.assertTrue(self.ledger.verify_chain())


if __name__ == "__main__":
    unittest.main()
