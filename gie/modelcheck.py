"""Explicit checks for the bounded models.

`assert` statements are removed when Python runs with -O, which silently turns
a model's invariant checks into no-ops and lets it report success. These checks
always run and raise, so a violated invariant always exits nonzero.
"""


class ModelViolation(AssertionError):
    """A modeled invariant, or an expected model outcome, did not hold."""


def check(condition, message):
    if not condition:
        raise ModelViolation(message)
