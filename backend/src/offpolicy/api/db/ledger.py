"""Append-only RFC 8785 audit chain and signed sequence seals."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import rfc8785
from sqlalchemy import Row, Select, column, select
from sqlalchemy.orm import Session

from offpolicy.schemas import GENESIS_HASH, AuditEntry, AuditKind, JsonObject

from .models import AuditLog, AuditSeal
from .signing import SignatureHeader, SignerBackend, default_signer


class AuditIntegrityError(RuntimeError):
    pass


def entry_hash(prev_hash: str, entry_without_hashes: JsonObject) -> str:
    """Hash the ASCII predecessor digest followed by the RFC 8785 entry bytes."""
    return hashlib.sha256(prev_hash.encode("ascii") + rfc8785.dumps(entry_without_hashes)).hexdigest()


def _hash(entry: AuditEntry) -> str:
    body = entry.to_wire()
    del body["prevHash"], body["hash"]
    return entry_hash(entry.prev_hash, body)


def _seal_digest(entry: AuditEntry, header: SignatureHeader) -> bytes:
    return hashlib.sha256(
        rfc8785.dumps(
            {
                "context": "offpolicy.audit-seal/v1",
                "seq": entry.seq,
                "entryHash": entry.hash,
                "header": {"alg": header.alg, "hash": header.hash, "key_id": header.key_id},
            }
        )
    ).digest()


def _default(db: Session) -> SignerBackend:
    bind = db.get_bind()
    url = bind.engine.url
    if url.get_backend_name() != "sqlite" or url.drivername == "sqlite+libsql" or url.query.get("uri"):
        raise ValueError("Pass an explicit signer for this audit database")
    if url.database is None or url.database == ":memory:":
        return default_signer(None)
    return default_signer(Path(url.database).resolve())


type AuditRecord = tuple[
    int,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    str | None,
    bytes | None,
]


def _records(*, tail_only: bool = False) -> Select[*AuditRecord]:
    # Read both tables in one SQLite snapshot, including sequences missing from either side.
    logs = select(AuditLog.seq)
    seals = select(AuditSeal.seq)
    if tail_only:
        logs = select(logs.order_by(AuditLog.seq.desc()).limit(1).subquery().c.seq)
        seals = select(seals.order_by(AuditSeal.seq.desc()).limit(1).subquery().c.seq)
    sequences = logs.union(seals).subquery()
    return (
        select(
            column("seq", AuditLog.seq.type, _selectable=sequences),
            AuditLog.id,
            AuditLog.session_id,
            AuditLog.kind,
            AuditLog.payload_json,
            AuditLog.at,
            AuditLog.prev_hash,
            AuditLog.hash,
            AuditSeal.alg,
            AuditSeal.hash_algorithm,
            AuditSeal.key_id,
            AuditSeal.signature,
        )
        .select_from(sequences)
        .outerjoin(AuditLog, AuditLog.seq == sequences.c.seq)
        .outerjoin(AuditSeal, AuditSeal.seq == sequences.c.seq)
    )


def _verified_entry(row: Row[*AuditRecord], signers: Sequence[SignerBackend]) -> AuditEntry | None:
    seq, id_, session_id, kind, payload, at, prev_hash, hash_, alg, hash_algorithm, key_id, signature = row
    if payload is None or not isinstance(signature, bytes):
        return None
    try:
        entry = AuditEntry.model_validate(
            {
                "seq": seq,
                "id": id_,
                "sessionId": session_id,
                "kind": kind,
                "payload": json.loads(payload),
                "at": at,
                "prevHash": prev_hash,
                "hash": hash_,
            }
        )
        wire = entry.to_wire()
        if wire["at"] != at or rfc8785.dumps(entry.payload).decode("utf-8") != payload or _hash(entry) != entry.hash:
            return None
    except (ValueError, TypeError, RecursionError):
        return None

    for signer in signers:
        header = signer.header
        if (header.alg, header.hash, header.key_id) == (alg, hash_algorithm, key_id):
            return entry if signer.verify(_seal_digest(entry, header), signature) else None
    return None


def append(
    db: Session,
    *,
    kind: AuditKind,
    payload: JsonObject,
    session_id: str | None,
    at: datetime | None = None,
    signer: SignerBackend | None = None,
    trusted_signers: Sequence[SignerBackend] = (),
) -> AuditEntry:
    """Flush an entry and its seal atomically. The caller owns commit and rollback."""
    backend = signer if signer is not None else _default(db)
    records = _records(tail_only=True)
    tail = db.execute(records.order_by(records.selected_columns[0].desc()).limit(1)).first()
    seq, prev_hash = 0, GENESIS_HASH
    if tail is not None:
        head = _verified_entry(tail, (backend, *trusted_signers))
        if head is None:
            raise AuditIntegrityError(f"Invalid audit head at sequence {tail[0]}")
        seq, prev_hash = head.seq + 1, head.hash

    entry = AuditEntry(
        seq=seq,
        id=f"audit_{uuid4().hex}",
        kind=kind,
        session_id=session_id,
        payload=payload,
        at=at if at is not None else datetime.now(UTC),
        prev_hash=prev_hash,
        hash=GENESIS_HASH,
    )
    entry.hash = _hash(entry)
    header = backend.header
    signature = backend.sign(_seal_digest(entry, header))
    db.add_all(
        (
            AuditLog(
                seq=seq,
                id=entry.id,
                kind=entry.kind.value,
                session_id=entry.session_id,
                payload_json=rfc8785.dumps(entry.payload).decode("utf-8"),
                at=entry.to_wire()["at"],
                prev_hash=prev_hash,
                hash=entry.hash,
            ),
            AuditSeal(seq=seq, alg=header.alg, hash_algorithm=header.hash, key_id=header.key_id, signature=signature),
        )
    )
    db.flush()
    return entry


def verify_chain(
    db: Session, *, trusted_signers: Sequence[SignerBackend] | None = None
) -> tuple[bool, int | None, str]:
    """Return (ok, first_bad_seq, last verified hash)."""
    records = _records()
    prev_hash = GENESIS_HASH
    with db.execute(records.order_by(records.selected_columns[0])) as rows:
        for seq, row in enumerate(rows):
            if row[0] != seq:
                return False, seq, prev_hash
            if trusted_signers is None:
                trusted_signers = (_default(db),)
            entry = _verified_entry(row, trusted_signers)
            if entry is None or entry.prev_hash != prev_hash:
                return False, seq, prev_hash
            prev_hash = entry.hash
    return True, None, prev_hash
