"""Hash-chained audit ledger.  TASK: T02"""

from __future__ import annotations

from sqlalchemy.orm import Session

from offpolicy.schemas import AuditEntry, AuditKind, JsonObject, not_implemented


def entry_hash(prev_hash: str, entry_without_hashes: JsonObject) -> str:
    """SHA-256(prev_hash ‖ JCS(entry)) — use `rfc8785.dumps`, never json.dumps."""
    not_implemented("T02", "ledger.entry_hash")


def append(db: Session, *, kind: AuditKind, payload: JsonObject, session_id: str | None) -> AuditEntry:
    not_implemented("T02", "ledger.append")


def verify_chain(db: Session) -> tuple[bool, int | None, str]:
    """Returns (ok, first_bad_seq, head_hash)."""
    not_implemented("T02", "ledger.verify_chain")
