from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from offpolicy.api.db import ledger
from offpolicy.api.db.models import AuditSeal, Base
from offpolicy.api.db.signing import Ed25519Signer, HmacSha256Signer
from offpolicy.schemas import GENESIS_HASH, AuditKind

from .conftest import NOW


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_logs SET at = at",
        "UPDATE audit_seals SET alg = alg",
        "DELETE FROM audit_logs",
        "DELETE FROM audit_seals",
        "INSERT OR REPLACE INTO audit_logs SELECT * FROM audit_logs",
        "INSERT OR REPLACE INTO audit_seals SELECT * FROM audit_seals",
    ],
)
def test_audit_db_rejects_in_place_writes(statement: str) -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        assert ledger.verify_chain(db) == (True, None, GENESIS_HASH)
        entry = ledger.append(db, kind=AuditKind.TOOL_CALL, payload={}, session_id=None, at=NOW)
        db.commit()
        with pytest.raises(IntegrityError, match="append-only"):
            db.execute(text(statement))
        db.rollback()
        assert ledger.verify_chain(db) == (True, None, entry.hash)
    engine.dispose()


def test_canonical_hash_and_signer_rotation(tmp_path: Path) -> None:
    path = tmp_path / "ledger.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    previous = HmacSha256Signer(b"synthetic demo key used for tests")
    private_key = Ed25519PrivateKey.generate()
    pem = path.with_name(f"{path.name}.audit-ed25519.pem")
    pem.write_bytes(private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    with Session(engine) as db:
        first = ledger.append(
            db, kind=AuditKind.TOOL_CALL, payload={"z": "مرحبا", "a": 1}, session_id="s1", at=NOW, signer=previous
        )
        body = first.to_wire()
        del body["prevHash"], body["hash"]
        assert first.hash == hashlib.sha256(GENESIS_HASH.encode("ascii") + rfc8785.dumps(body)).hexdigest()
        second = ledger.append(
            db, kind=AuditKind.PROXY_DECISION, payload={}, session_id="s1", trusted_signers=(previous,)
        )
        assert db.execute(select(AuditSeal.alg, AuditSeal.hash_algorithm).order_by(AuditSeal.seq)).all() == [
            ("HMAC-SHA256", "SHA-256"),
            ("Ed25519", "SHA-256"),
        ]
        db.commit()
    engine.dispose()

    reloaded = create_engine(f"sqlite:///{path}")
    with Session(reloaded) as db:
        assert ledger.verify_chain(db, trusted_signers=(previous, Ed25519Signer(private_key))) == (
            True,
            None,
            second.hash,
        )
        assert ledger.verify_chain(db) == (False, 0, GENESIS_HASH)
    reloaded.dispose()


def test_demo_key_and_committed_chain_survive_engine_restart(tmp_path: Path) -> None:
    path = tmp_path / "ledger.db"
    engine = create_engine(f"sqlite:///{path}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        entry = ledger.append(db, kind=AuditKind.TOOL_CALL, payload={}, session_id=None)
        db.commit()
        ledger.append(db, kind=AuditKind.TOOL_CALL, payload={}, session_id=None)
        db.rollback()
    engine.dispose()

    assert path.with_name(f"{path.name}.audit-demo.key").stat().st_mode & 0o777 == 0o600
    restarted = create_engine(f"sqlite:///{path}")
    with Session(restarted) as db:
        assert ledger.verify_chain(db) == (True, None, entry.hash)
    restarted.dispose()


def test_verify_rejects_reordered_log_entries(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'ledger.db'}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        ledger.append(db, kind=AuditKind.TOOL_CALL, payload={"index": 0}, session_id=None)
        ledger.append(db, kind=AuditKind.TOOL_CALL, payload={"index": 1}, session_id=None)
        db.execute(text("DROP TRIGGER audit_logs_reject_update"))
        db.execute(text("UPDATE audit_logs SET seq = 2 WHERE seq = 0"))
        db.execute(text("UPDATE audit_logs SET seq = 0 WHERE seq = 1"))
        db.execute(text("UPDATE audit_logs SET seq = 1 WHERE seq = 2"))
        assert ledger.verify_chain(db) == (False, 0, GENESIS_HASH)
    engine.dispose()


def test_racing_append_can_retry_without_partial_rows(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'ledger.db'}")
    Base.metadata.create_all(engine)
    key = HmacSha256Signer(b"synthetic demo key used for tests")

    class CompetingSigner(HmacSha256Signer):
        def sign(self, digest: bytes) -> bytes:
            with Session(engine) as concurrent:
                ledger.append(
                    concurrent, kind=AuditKind.TOOL_CALL, payload={"winner": True}, session_id=None, signer=key
                )
                concurrent.commit()
            return super().sign(digest)

    with Session(engine) as db:
        with pytest.raises(IntegrityError):
            ledger.append(
                db,
                kind=AuditKind.TOOL_CALL,
                payload={"winner": False},
                session_id=None,
                signer=CompetingSigner(b"synthetic demo key used for tests"),
            )
        db.rollback()
        retry = ledger.append(db, kind=AuditKind.TOOL_CALL, payload={"retry": True}, session_id=None, signer=key)
        assert retry.seq == 1
        assert ledger.verify_chain(db, trusted_signers=(key,)) == (True, None, retry.hash)
    engine.dispose()
