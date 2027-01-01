"""The JSON trust boundary (SEC-021).

One rule, checked at every layer: an effect is accepted only if it is in the
valid domain AND canonicalizable, and that is decided before policy evaluation,
before signing, and before anything is reserved or executed.

JSON *text* is decoded at the IPC boundary. The proposer and authority receive
Python objects, so the same rule must also hold for native objects that never
passed through a decoder.
"""

from __future__ import annotations

import json
import os
import socket
import struct
import tempfile
import time
import unittest

from vgi.contracts import Effect, Grant, Proposal, canonical, strict_loads, validate_effect
from vgi.execution.owner_service import OwnerService
from vgi.execution.resource_owner import AuthorizationError
from vgi.governance.grants import GrantAuthority, GrantError, GrantToken
from vgi.governance.policy import default_config_policy
from vgi.intelligence.proposer import Proposer
from vgi.system import build_system

INF = float("inf")
NAN = float("nan")


def effect(**overrides) -> dict:
    base = {
        "resource": "config",
        "operation": "set",
        "key": "log.level",
        "value": "debug",
        "precondition": None,
    }
    base.update(overrides)
    return base


class _Str(str):
    pass


# Native objects that must be refused identically by every layer.
BAD_EFFECTS = {
    "value nan": effect(value=NAN),
    "value inf": effect(value=INF),
    # `config.value` is a TEXT column: a non-string is silently converted, so the
    # signed receipt and the stored state would disagree.
    "value int": effect(value=5),
    "value float": effect(value=1.5),
    "value bool": effect(value=True),
    "value null": effect(value=None),  # indistinguishable from an absent key
    "value list": effect(value=["x"]),
    "value object": effect(value={"a": "b"}),
    "value huge int": effect(value=2**70),
    "value lone surrogate": effect(value="\ud800"),
    "value str subclass": effect(value=_Str("debug")),
    "precondition int": effect(precondition=5),
    "precondition nan": effect(precondition=NAN),
    "key lone surrogate": effect(key="\ud800"),
    "extra field": effect(path="/etc/shadow"),
    "non-string field name": {**effect(), 1: "x"},
    "mixed-type extra field names": {**effect(), 1: "x", "path": "y"},
    "not an object": ["config"],
}


class StrictDecoderTest(unittest.TestCase):
    def test_rejects(self) -> None:
        cases = {
            "duplicate key": '{"a":1,"a":2}',
            "duplicate key, equal values": '{"a":1,"a":1}',
            "duplicate key via escape": '{"a":1,"\\u0061":2}',
            "nested duplicate": '{"o":{"a":1,"a":2}}',
            "duplicate inside list": '[{"a":1,"a":2}]',
            "NaN": "NaN",
            "Infinity": '{"v":Infinity}',
            "-Infinity": '{"v":[-Infinity]}',
            "overflow to inf": '{"v":1e400}',
            "overflow to -inf": '{"v":-1e400}',
            "lone surrogate": '"\\ud800"',
            "deep nesting": "[" * 100_000,
            "balanced deep nesting": "[" * 500 + "]" * 500,
            "integer beyond digit limit": "9" * 5000,
            "trailing data": "{} {}",
            "not json": "{nope",
            "invalid utf-8": b"\xff\xfe",
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    strict_loads(text)

    def test_accepts_edge_values_unchanged(self) -> None:
        for text, want in {
            "0": 0,
            "9007199254740993": 2**53 + 1,  # beyond a double's exact range
            "1e308": 1e308,
            "1e-400": 0.0,  # underflow is finite
            '"\\ud83d\\ude00"': "\U0001f600",  # a valid surrogate PAIR
            '{"a":{"a":1}}': {"a": {"a": 1}},  # same key at different depths
            "null": None,
        }.items():
            with self.subTest(text=text):
                got = strict_loads(text)
                self.assertEqual(got, want)
                self.assertIs(type(got), type(want))
        self.assertEqual(str(strict_loads("-0.0")), "-0.0")


class CanonicalBytesTest(unittest.TestCase):
    def test_byte_contract_is_pinned(self) -> None:
        # Golden vectors: changing any of these invalidates existing signatures.
        for obj, want in [
            ({"b": 1, "a": 2}, b'{"a":2,"b":1}'),
            ({"k": "\u00e9"}, b'{"k":"\xc3\xa9"}'),  # raw UTF-8, not \u escapes
            ({"k": "e\u0301"}, b'{"k":"e\xcc\x81"}'),  # no Unicode normalization
            ({"k": '"\\\n\x01'}, b'{"k":"\\"\\\\\\n\\u0001"}'),
            ([1, 1.0, True, None], b"[1,1.0,true,null]"),  # int and float differ
            ([0.0, -0.0], b"[0.0,-0.0]"),  # negative zero is distinct
            (2**70, b"1180591620717411303424"),
            ({"\U0001f600": 1, "\uffff": 2}, b'{"\xef\xbf\xbf":2,"\xf0\x9f\x98\x80":1}'),
        ]:
            with self.subTest(obj=obj):
                self.assertEqual(canonical(obj), want)

    def test_rejects_values_without_one_exact_encoding(self) -> None:
        deep: list = []
        for _ in range(500):
            deep = [deep]
        for name, obj in {
            "nan": NAN,
            "inf": {"v": [INF]},
            "int key (collides with its string form)": {1: "x"},
            "tuple (collides with list)": (1,),
            "bytes": b"x",
            "str subclass": _Str("x"),
            "lone surrogate": "\ud800",
            "too deep": deep,
        }.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    canonical(obj)


class SharedValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.sys = build_system(tempfile.mkdtemp(prefix="vgi-json-"))
        self.addCleanup(self.sys.close)

    def test_contract_rejects(self) -> None:
        for name, bad in BAD_EFFECTS.items():
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    validate_effect(bad)

    def test_non_strings_are_refused_not_coerced_on_both_proposer_paths(self) -> None:
        # Approved breaking change: config values are strings only, and nothing is
        # converted on the caller's behalf. The planner path is where a model plugs
        # in, so its output is equally untrusted.
        for bad in (5, 2**70, True, False, 1.5, NAN, INF, ["x"], {"a": "b"}, None, "\ud800"):
            planned = Proposer(
                planner=lambda _, bad=bad: Effect("config", "set", "log.level", bad)
            )
            with self.subTest(path="direct", value=repr(bad)):
                with self.assertRaises(ValueError):
                    self.sys.proposer.propose_config_change("log.level", bad)
            with self.subTest(path="planner", value=repr(bad)):
                with self.assertRaises(ValueError):
                    planned.plan("raise verbosity")

    def test_non_string_preconditions_are_refused_on_both_proposer_paths(self) -> None:
        for bad in (5, True, 1.5, ["x"], {"a": "b"}):  # None means "no precondition"
            planned = Proposer(
                planner=lambda _, bad=bad: Effect("config", "set", "log.level", "x", bad)
            )
            with self.subTest(path="direct", precondition=repr(bad)):
                with self.assertRaises(ValueError):
                    self.sys.proposer.propose_config_change(
                        "log.level", "x", precondition=bad
                    )
            with self.subTest(path="planner", precondition=repr(bad)):
                with self.assertRaises(ValueError):
                    planned.plan("raise verbosity")

    def test_authority_rejects_before_policy_or_sequence(self) -> None:
        calls: list = []

        class SpyPolicy:
            def evaluate(self, proposal):
                calls.append("policy")
                return default_config_policy().evaluate(proposal)

        class SpyFreshness:
            def issue_seq(self):
                calls.append("seq")
                return 1

        authority = GrantAuthority(self.sys.authority._key, SpyPolicy(), SpyFreshness())
        for name, bad in BAD_EFFECTS.items():
            with self.subTest(case=name):
                # Built directly: a hostile proposer does not use our helper.
                with self.assertRaises(GrantError):
                    authority.issue(Proposal("prop-x", bad, "hostile"))
        self.assertEqual(calls, [])

    def test_owner_rejects_before_reserving(self) -> None:
        good = self.sys.proposer.propose_config_change("log.level", "debug")
        token = self.sys.authority.issue(good).to_dict()
        for name, bad in BAD_EFFECTS.items():
            with self.subTest(case=name):
                with self.assertRaises(AuthorizationError):
                    self.sys.resource_owner.redeem_and_apply(
                        {"effect": bad, "grant_token": token}
                    )
        self.assertIsNone(self.sys.freshness.state(token["grant"]["grant_id"]))
        self.assertIsNone(self.sys.resource_owner.current_value("log.level"))

    def test_owner_rejects_grant_whose_expiry_is_nan(self) -> None:
        # `now > nan` is False, so a NaN expiry would mean "never expires".
        eff = effect()
        body = Grant(
            grant_id="grant-nan",
            effect_id=Proposal("p", eff, "").effect_id,
            effect=eff,
            freshness_seq=1,
            policy_decision_id="d",
            proposal_id="prop-handmade",
            issued_at=time.time(),
            expires_at=NAN,
        ).to_dict()
        raw = json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        key = self.sys.authority._key
        token = GrantToken(body, key.sign(raw), key.key_id).to_dict()
        with self.assertRaises(AuthorizationError):
            self.sys.resource_owner.redeem_and_apply({"effect": eff, "grant_token": token})
        self.assertIsNone(self.sys.freshness.state("grant-nan"))

    def test_strings_that_look_like_numbers_still_round_trip(self) -> None:
        for value in ("5", "1.0", "true", "", "NaN", "\u00e9", "\U0001f600"):
            with self.subTest(value=value):
                result = self.sys.broker.run(
                    self.sys.proposer.propose_config_change("max.retries", value)
                )
                self.assertTrue(result.verified)


class IPCTextBoundaryTest(unittest.TestCase):
    """Hostile JSON text through the real service handler."""

    def setUp(self) -> None:
        try:
            self.client, self.server = socket.socketpair()
        except OSError as e:
            self.skipTest(f"BLOCKED_ENVIRONMENT: cannot create a socketpair ({e})")
        self.addCleanup(self.client.close)
        self.addCleanup(self.server.close)
        self.sys = build_system(tempfile.mkdtemp(prefix="vgi-json-ipc-"))
        self.addCleanup(self.sys.close)
        proposal = self.sys.proposer.propose_config_change("log.level", "debug")
        self.token = self.sys.authority.issue(proposal).to_dict()
        # An otherwise fully VALID request, so only the JSON defect can refuse it.
        self.valid = json.dumps({"effect": proposal.effect, "grant_token": self.token})

    def _send(self, text: str) -> dict:
        body = text.encode("utf-8")
        self.client.sendall(struct.pack("!I", len(body)) + body)
        OwnerService(
            "unused.sock", self.sys.resource_owner, allowed_uids={os.geteuid()}
        ).serve_connection(self.server)
        self.client.settimeout(5)
        header = self.client.recv(4, socket.MSG_WAITALL)
        (n,) = struct.unpack("!I", header)
        return json.loads(self.client.recv(n, socket.MSG_WAITALL))

    def _assert_refused(self, text: str) -> None:
        self.assertNotEqual(text, self.valid)
        self.assertEqual(self._send(text)["outcome"], "REFUSED")
        self.assertIsNone(self.sys.freshness.state(self.token["grant"]["grant_id"]))
        self.assertIsNone(self.sys.resource_owner.current_value("log.level"))

    def test_control_valid_request_commits(self) -> None:
        self.assertEqual(self._send(self.valid)["outcome"], "COMMITTED")

    def test_duplicate_top_level_key(self) -> None:
        self._assert_refused(self.valid[:-1] + ', "request_id": "a", "request_id": "b"}')

    def test_duplicate_nested_value(self) -> None:
        # Last-wins decoding would see only the authorized value.
        self._assert_refused(
            self.valid.replace('"value": "debug"', '"value": "evil", "value": "debug"', 1)
        )

    def test_nan_expiry(self) -> None:
        exp = json.dumps(self.token["grant"]["expires_at"])
        self._assert_refused(self.valid.replace(exp, "NaN", 1))

    def test_overflowing_expiry(self) -> None:
        exp = json.dumps(self.token["grant"]["expires_at"])
        self._assert_refused(self.valid.replace(exp, "1e400", 1))

    def test_deep_nesting(self) -> None:
        self._assert_refused("[" * 200_000)


if __name__ == "__main__":
    unittest.main()
