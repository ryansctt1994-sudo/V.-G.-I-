"""Run the suite in one named environment and count skips separately from passes.

    python tests/report.py root         # everything must run
    python tests/report.py non-root     # the OS isolation tests may skip
    python tests/report.py no-sockets   # non-root, and socket tests may skip too

unittest exits 0 when tests skip, but a skipped test verifies nothing. This exits 0
only if every test passed or was skipped for a reason that environment explains.
"""

from __future__ import annotations

import collections
import os
import platform
import socket
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NEEDS_ROOT = "needs root and three non-root users"
NEEDS_SOCKETS = "BLOCKED_ENVIRONMENT: cannot "
EXPLAINED_SKIPS = {
    "root": (),
    "non-root": (NEEDS_ROOT,),
    "no-sockets": (NEEDS_ROOT, NEEDS_SOCKETS),
}


class _Result(unittest.TextTestResult):
    passed = 0

    def addSuccess(self, test) -> None:
        super().addSuccess(test)
        self.passed += 1


def _deny_sockets() -> None:
    """Stands in for a sandbox without sockets. It is not one: only Python is told no."""

    def deny(*args, **kwargs):
        raise PermissionError(1, "Operation not permitted")

    socket.socketpair = deny
    socket.socket.bind = deny


def main(argv: list) -> int:
    if len(argv) != 1 or argv[0] not in EXPLAINED_SKIPS:
        print(__doc__, file=sys.stderr)
        return 2
    mode = argv[0]
    if (os.geteuid() == 0) != (mode == "root"):
        print(f"cannot report {mode!r} results as uid {os.geteuid()}", file=sys.stderr)
        return 2
    if mode == "no-sockets":
        _deny_sockets()

    sys.path.insert(0, str(REPO))
    suite = unittest.defaultTestLoader.discover(str(REPO / "tests"))
    total = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2, resultclass=_Result).run(suite)

    reasons = collections.Counter(why.split(" (")[0] for _, why in result.skipped)
    unexplained = [r for r in reasons if not r.startswith(EXPLAINED_SKIPS[mode])]
    skipped = len(result.skipped)
    ok = total > 0 and result.passed + skipped == total and not unexplained
    flag = " -O" if sys.flags.optimize else ""
    print(
        f"{'OK' if ok else 'FAILED'}: {mode}, Python {platform.python_version()}{flag}: "
        f"{total} tests, {result.passed} passed, {skipped} skipped, "
        f"{total - result.passed - skipped} did not pass"
    )
    for reason, count in sorted(reasons.items()):
        print(f"- {count} skipped{' (NOT ALLOWED HERE)' if reason in unexplained else ''}: {reason}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
