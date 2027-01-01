"""The JSON trust boundary: strict decoding and the canonical byte contract.

Canonical byte contract (what every hash and signature is computed over)
------------------------------------------------------------------------
* Accepted types, exactly: null, bool, int, finite float, str, list, and object
  with string keys. Subclasses, tuples, bytes and non-string keys are refused,
  because they would share an encoding with a different value.
* UTF-8. Non-ASCII characters are written raw, not as \\u escapes. No Unicode
  normalization: different code points are different values. Lone surrogates are
  refused.
* Object keys sorted by Unicode code point; no insignificant whitespace.
* `1` and `1.0` are different, and so are `0.0` and `-0.0`. Integers are exact at
  any size Python will print; floats use Python's shortest round-trip `repr`.
* Nesting is limited to MAX_DEPTH.

This is deterministic for this implementation. It is NOT RFC 8785 (JCS): float
formatting and key order can differ, so another implementation must follow these
rules, not a generic "canonical JSON" library.
"""

from __future__ import annotations

import json
import math
from typing import Any

MAX_DEPTH = 64


def _check_domain(obj: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ValueError(f"nesting deeper than {MAX_DEPTH}")
    kind = type(obj)  # exact: a subclass can encode differently from its value
    if obj is None or kind in (bool, int):
        return
    if kind is float:
        if not math.isfinite(obj):
            raise ValueError("non-finite number")
    elif kind is str:
        obj.encode("utf-8")  # UnicodeEncodeError (a ValueError) on lone surrogates
    elif kind is list:
        for item in obj:
            _check_domain(item, depth + 1)
    elif kind is dict:
        for key, value in obj.items():
            if type(key) is not str:
                raise ValueError("object keys must be strings")
            key.encode("utf-8")
            _check_domain(value, depth + 1)
    else:
        raise ValueError(f"type {kind.__name__} has no canonical encoding")


def canonical(obj: Any) -> bytes:
    """Deterministic UTF-8 encoding used for every hash and signature.

    Raises ValueError for anything outside the contract above.
    """
    _check_domain(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _reject_duplicates(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate object key")
    return result


def _reject_constant(name: str) -> None:
    raise ValueError(f"non-finite JSON constant: {name}")


def strict_loads(text: str | bytes) -> Any:
    """Decode JSON text, refusing anything ambiguous or outside the domain.

    Raises ValueError (only) for duplicate keys at any depth, NaN/Infinity,
    numbers that overflow to infinity (`1e400`, which `parse_constant` does not
    see), lone surrogates, excessive nesting, and malformed text.
    """
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    try:
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise ValueError("nesting too deep") from None
    _check_domain(obj)
    return obj
