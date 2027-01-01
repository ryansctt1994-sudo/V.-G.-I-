"""Mutation check: remove one guard at a time; the suite must notice every time.

    python tests/mutants.py        (or: make test-mutants)

Works on temporary copies and never edits this tree. Exits non-zero if any mutant
survives, if a mutant no longer applies, or if the unmutated control fails.
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENC, SCHEMA = "vgi/contracts/encoding.py", "vgi/contracts/schema.py"
STORE, BROKER = "vgi/evidence/receipts.py", "vgi/execution/broker.py"
OWNER, PROPOSER = "vgi/execution/resource_owner.py", "vgi/intelligence/proposer.py"
LEDGER = "vgi/evidence/ledger.py"
COORD, SERVICE = "vgi/execution/freshness.py", "vgi/execution/owner_service.py"

# (what is broken, file, exact source, replacement)
MUTANTS = [
    # -- JSON trust boundary (Increment B) --
    ("duplicate keys accepted", ENC, '        raise ValueError("duplicate object key")', "        pass"),
    ("NaN constant accepted", ENC, '    raise ValueError(f"non-finite JSON constant: {name}")', "    return 0.0"),
    ("non-finite floats accepted", ENC, "        if not math.isfinite(obj):", "        if False:"),
    ("no depth limit", ENC, "    if depth > MAX_DEPTH:", "    if False:"),
    ("non-string keys encoded", ENC, "            if type(key) is not str:", "            if False:"),
    ("unknown types encoded", ENC, '        raise ValueError(f"type {kind.__name__} has no canonical encoding")', "        pass"),
    ("canonical() skips domain check", ENC, "    _check_domain(obj)\n    return json.dumps(", "    return json.dumps("),
    ("strict_loads skips domain check", ENC, "    _check_domain(obj)\n    return obj", "    return obj"),
    ("recursion error escapes", ENC, "    except RecursionError:", "    except ZeroDivisionError:"),
    ("canonical bytes changed", ENC, "        ensure_ascii=False,", "        ensure_ascii=True,"),
    ("non-string value accepted", SCHEMA, '("resource", "operation", "key", "value")', '("resource", "operation", "key")'),
    ("non-string precondition accepted", SCHEMA, '    if effect.get("precondition") is not None and type(effect["precondition"]) is not str:', "    if False:"),
    ("effect not checked canonicalizable", SCHEMA, "    canonical(effect)  # accepted", "    pass  # accepted"),
    ("mixed-type field names", SCHEMA, "    if any(type(k) is not str for k in effect):", "    if False:"),
    ("IPC decodes loosely", "vgi/execution/ipc.py", "return strict_loads(_recv", "return json.loads(_recv"),
    ("authority skips validation", "vgi/governance/grants.py", "            validate_effect(proposal.effect)", "            pass"),
    ("owner skips validation", OWNER, "            validate_effect(effect)", "            pass"),
    ("direct proposer skips validation", PROPOSER, "            precondition=precondition,\n        )\n        validate_effect(effect.to_dict())", "            precondition=precondition,\n        )"),
    ("planner path skips validation", PROPOSER, "self._planner(objective)\n        validate_effect(effect.to_dict())", "self._planner(objective)"),
    ("direct path coerces to str", PROPOSER, "            value=value,", "            value=str(value),"),
    ("ledger ignores rewritten text", LEDGER, '                if canonical(record).decode("utf-8") != record_json:', "                if False:"),
    ("ledger raises on broken text", LEDGER, "            except ValueError:\n                return False", "            except ZeroDivisionError:\n                return False"),
    ("client loses an early refusal", "vgi/execution/ipc.py", "    except BrokenPipeError:", "    except ZeroDivisionError:"),
    # -- receipt validation (Increment C) --
    ("non-text receipt accepted", STORE, "        if not isinstance(text, str):", "        if False:"),
    ("torn envelope accepted", STORE, "set(doc) != _ENVELOPE", "not set(doc) & _ENVELOPE"),
    ("incomplete body accepted", STORE, "        if not isinstance(r, dict) or set(r) != _RECEIPT_FIELDS:", "        if not isinstance(r, dict):"),
    ("untyped identifiers accepted", STORE, "            if type(r[name]) is not str:\n                raise ValueError(f\"{name} must be a string\")", "            pass"),
    ("typed values accepted", STORE, "            if r[name] is not None and type(r[name]) is not str:", "            if False:"),
    ("unknown outcome accepted", STORE, '        if r["outcome"] not in _OUTCOMES:', "        if False:"),
    ("untyped time accepted", STORE, '        if type(r["applied_at"]) is not float:', "        if False:"),
    ("any executor key accepted", STORE, '        if doc["executor_key_id"] != key.key_id:', "        if False:"),
    ("signature not checked", STORE, 'if type(doc["signature"]) is not str or not key.verify(canonical(r), doc["signature"]):', "if False:"),
    ("receipt for another grant accepted", STORE, '        if grant_id is not None and r["grant_id"] != grant_id:', "        if False:"),
    ("receipt for another effect accepted", STORE, '        if effect_id is not None and r["effect_id"] != effect_id:', "        if False:"),
    # -- publication and recovery (Increment C) --
    ("conflict called already published", STORE, "                    if _text(stored) != text:\n                        raise ReceiptConflict(", "                    if False:\n                        raise ReceiptConflict("),
    ("misfiled row treated as sound", STORE, "stored is not None and tuple(columns) == _columns(stored.receipt)", "stored is not None"),
    ("corrupt bytes discarded", STORE, '                    "INSERT INTO quarantine (row_json) VALUES (?)",\n                    (json.dumps(row, default=repr),),', '                    "SELECT ?", ("",),'),
    ("republished on every run", STORE, '                    self._conn.rollback()\n                    return "already_published"', "                    pass"),
    ("published before it is durable", STORE, "            self._conn.commit()\n            return result", "            return result"),
    ("recovery drops the first receipt", BROKER, "        for grant_id, effect_id, text in ledger:", "        for grant_id, effect_id, text in ledger[1:]:"),
    ("recovery drops the last receipt", BROKER, "        for grant_id, effect_id, text in ledger:", "        for grant_id, effect_id, text in ledger[:-1]:"),
    ("recovery stops at first problem", BROKER, "                problems[grant_id] = str(e)", "                problems[grant_id] = str(e)\n                break"),
    ("report trusts the publish call", BROKER, "        for grant_id, _, text in ledger:", "        for grant_id, _, text in []:"),
    ("report accepts any valid receipt", BROKER, "filed is None or filed.to_dict() != strict_loads(text)", "filed is None"),
    ("report always complete", BROKER, "        return not self.problems", "        return True"),
    ("no recovery at startup", BROKER, "        self.startup_recovery = self.recover_publications()", "        self.startup_recovery = PublicationReport()"),
    ("unpublished commit looks like failure", BROKER, "            raise PublicationPending(receipt) from e", "            raise"),
    ("unpublished commit looks like success", BROKER, "            raise PublicationPending(receipt) from e", "            pass"),
    ("owner hides rejected redemptions", OWNER, '"SELECT grant_id, effect_id, receipt_json FROM redemptions ORDER BY rowid"', "\"SELECT grant_id, effect_id, receipt_json FROM redemptions WHERE receipt_json LIKE '%applied\\\"%' ORDER BY rowid\""),
    ("expiry not enforced", OWNER, "        if expired:\n", "        if False:\n"),
    ("expired undetermined grant refused", OWNER, "            if self._freshness.state(grant_id) == PENDING:\n                raise RecoveryBlocked(\n                    \"grant expired", "            if False:\n                raise RecoveryBlocked(\n                    \"grant expired"),
    ("late retry of a commit refused", OWNER, '            expired = time.time() > float(grant["expires_at"])\n', '            expired = time.time() > float(grant["expires_at"])\n            if expired:\n                raise AuthorizationError("grant has expired")\n'),
    # -- one proposal, one effect --
    ("grant does not carry its proposal", "vgi/governance/grants.py", "            proposal_id=proposal.proposal_id,\n", ""),
    ("authority accepts a missing proposal id", "vgi/governance/grants.py", "        if type(proposal.proposal_id) is not str or not proposal.proposal_id:", "        if False:"),
    ("new grant re-runs a committed proposal", OWNER, '"WHERE grant_id = ? OR proposal_id = ?",\n            (grant_id, proposal_id),', '"WHERE grant_id = ?",\n            (grant_id,),'),
    ("new grant escapes UNKNOWN", COORD, '"SELECT state FROM grants WHERE grant_id = ? OR proposal_id = ?",\n                (grant_id, proposal_id),', '"SELECT state FROM grants WHERE grant_id = ?",\n                (grant_id,),'),
    ("proposal id reused for another effect", OWNER, "        if row[0] != effect_identity(effect):", "        if False:"),
    ("the racing grant is marked, not the committed one", OWNER, '        grant_id = signed.receipt["grant_id"]\n', ""),
    ("rerun cannot publish its original receipt", BROKER, 'grant_id=receipt.receipt["grant_id"],', 'grant_id=grant.grant["grant_id"],'),
    ("owner accepts a grant naming no proposal", OWNER, "            if type(proposal_id) is not str or not proposal_id:", "            if False:"),
    ("socket open to every local user", SERVICE, "            os.chmod(self._sock_path, 0o600)", "            os.chmod(self._sock_path, 0o777)"),
]


def run_suite(tree: Path) -> bool:
    try:
        return subprocess.run(
            [sys.executable, "-B", "-W", "ignore", "-m", "unittest", "discover", "-f", "-s", "tests"],
            cwd=tree, capture_output=True, timeout=180,
        ).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="vgi-mutants-"))
    os.chmod(base, 0o755)
    todo: queue.Queue = queue.Queue()
    for m in MUTANTS:
        todo.put(m)
    bad: list = []
    control_failures: list = []

    def worker(n: int) -> None:
        tree = base / str(n)
        for part in ("vgi", "apps", "tests"):
            shutil.copytree(ROOT / part, tree / part, ignore=shutil.ignore_patterns("__pycache__"))
        # Control, in every worker, under the same load: if the unmutated suite can
        # fail, a "caught" mutant proves nothing.
        if not run_suite(tree):
            control_failures.append(n)
            return
        while True:
            try:
                name, file, old, new = todo.get_nowait()
            except queue.Empty:
                return
            source = (tree / file).read_text()
            if source.count(old) != 1:
                bad.append(f"{name}: source text found {source.count(old)} times in {file}")
                continue
            (tree / file).write_text(source.replace(old, new))
            if run_suite(tree):
                bad.append(f"SURVIVED: {name} ({file})")
            (tree / file).write_text(source)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(os.cpu_count() or 2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    shutil.rmtree(base, ignore_errors=True)
    if control_failures:
        print("INVALID: the unmutated suite failed, so no result here counts")
        return 1
    print("\n".join([*bad, f"{len(MUTANTS) - len(bad)}/{len(MUTANTS)} mutants caught"]))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
