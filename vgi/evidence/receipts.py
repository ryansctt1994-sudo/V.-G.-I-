"""Durable receipt custody, held by the assurance domain.

Nothing is accepted on trust. A receipt is published only if it is complete,
signed by the executor, and about the grant and effect it is filed under; there
is at most one receipt per grant; and a disagreement is an error, never ignored.

Keeping this in a separate store (separate credentials in production) means
tampering with the resource does not let you quietly rewrite the evidence trail.
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from typing import Optional

from vgi.contracts import Receipt, SignedReceipt, canonical, strict_loads
from vgi.crypto import VerifyKey

_ENVELOPE = {"receipt", "signature", "executor_key_id"}
_RECEIPT_FIELDS = {f.name for f in dataclasses.fields(Receipt)}
_OUTCOMES = {"applied", "rejected"}


class ReceiptRejected(ValueError):
    """Not a complete, authentic receipt for the grant it was presented for."""


class ReceiptConflict(Exception):
    """The executor validly signed two different receipts for one grant."""


def check_receipt(
    text: object, key: VerifyKey, *, grant_id: str | None = None, effect_id: str | None = None
) -> SignedReceipt:
    """Decode and fully validate a signed receipt, or raise ReceiptRejected."""
    try:
        if not isinstance(text, str):
            raise ValueError("stored receipt is not text")
        doc = strict_loads(text)
        if not isinstance(doc, dict) or set(doc) != _ENVELOPE:
            raise ValueError("incomplete signed receipt")
        r = doc["receipt"]
        if not isinstance(r, dict) or set(r) != _RECEIPT_FIELDS:
            raise ValueError("incomplete receipt body")
        for name in ("receipt_id", "grant_id", "effect_id", "outcome", "contract_version"):
            if type(r[name]) is not str:
                raise ValueError(f"{name} must be a string")
        for name in ("prior_value", "new_value"):
            if r[name] is not None and type(r[name]) is not str:
                raise ValueError(f"{name} must be a string or null")
        if r["outcome"] not in _OUTCOMES:
            raise ValueError("unknown outcome")
        if type(r["applied_at"]) is not float:
            raise ValueError("applied_at must be a number")
        if doc["executor_key_id"] != key.key_id:
            raise ValueError("signed by an unrecognized executor key")
        if type(doc["signature"]) is not str or not key.verify(canonical(r), doc["signature"]):
            raise ValueError("signature is invalid")
        if grant_id is not None and r["grant_id"] != grant_id:
            raise ValueError("receipt is for another grant")
        if effect_id is not None and r["effect_id"] != effect_id:
            raise ValueError("receipt is for another effect")
    except ValueError as e:
        raise ReceiptRejected(str(e)) from e
    return SignedReceipt(**doc)


def _text(signed: SignedReceipt) -> str:
    return canonical(signed.to_dict()).decode("utf-8")


def _columns(r: dict) -> tuple:
    return (r["receipt_id"], r["grant_id"], r["effect_id"], r["outcome"])


class ReceiptStore:
    def __init__(self, db_path: str, *, executor_verify_key: VerifyKey, crash_hook=None):
        self._key = executor_verify_key
        self._crash_hook = crash_hook  # crash_hook(boundary), for recovery tests
        self._conn = sqlite3.connect(db_path, timeout=30)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS receipts ("
            "  receipt_id TEXT PRIMARY KEY,"
            "  grant_id TEXT NOT NULL,"
            "  effect_id TEXT NOT NULL,"
            "  outcome TEXT NOT NULL,"
            "  signed_json TEXT NOT NULL"
            ")"
        )
        self._conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS one_receipt_per_grant ON receipts (grant_id)"
        )
        # Corrupt rows are moved here, byte for byte, when the original replaces them.
        self._conn.execute("CREATE TABLE IF NOT EXISTS quarantine (row_json TEXT NOT NULL)")
        self._conn.commit()

    def publish(self, signed_text: str, *, grant_id: str, effect_id: str) -> str:
        """File a receipt exactly once. Returns "published", "already_published",
        or "repaired" (a corrupt row was quarantined and replaced).

        Raises ReceiptRejected if the receipt itself is bad, and ReceiptConflict if
        a different, validly signed receipt is already filed. Neither changes
        anything.
        """
        signed = check_receipt(signed_text, self._key, grant_id=grant_id, effect_id=effect_id)
        r, text = signed.receipt, _text(signed)

        cur = self._conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            result = "published"
            # Match either identifier: a corrupt row may have lost one of them.
            for row in cur.execute(
                "SELECT rowid, receipt_id, grant_id, effect_id, outcome, signed_json "
                "FROM receipts WHERE grant_id = ? OR receipt_id = ?",
                (grant_id, r["receipt_id"]),
            ).fetchall():
                rowid, *columns, stored_text = row
                try:
                    stored = check_receipt(stored_text, self._key)
                except ReceiptRejected:
                    stored = None
                # Sound: authentic, and filed under its own identifiers.
                if stored is not None and tuple(columns) == _columns(stored.receipt):
                    if _text(stored) != text:
                        raise ReceiptConflict(
                            f"a different validly signed receipt is filed for {grant_id}"
                        )
                    self._conn.rollback()
                    return "already_published"
                cur.execute(
                    "INSERT INTO quarantine (row_json) VALUES (?)",
                    (json.dumps(row, default=repr),),
                )
                cur.execute("DELETE FROM receipts WHERE rowid = ?", (rowid,))
                result = "repaired"
            cur.execute(
                "INSERT INTO receipts (receipt_id, grant_id, effect_id, outcome, signed_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (*_columns(r), text),
            )
            if self._crash_hook is not None:
                self._crash_hook("mid_publish")
            self._conn.commit()
            return result
        except Exception:
            self._conn.rollback()
            raise

    def get(self, grant_id: str) -> Optional[SignedReceipt]:
        """The receipt filed for a grant, re-validated on every read."""
        row = self._conn.execute(
            "SELECT signed_json FROM receipts WHERE grant_id = ?", (grant_id,)
        ).fetchone()
        return None if row is None else check_receipt(row[0], self._key, grant_id=grant_id)

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0]

    def close(self) -> None:
        self._conn.close()
