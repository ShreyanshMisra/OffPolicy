"""SQLAlchemy 2.0 models (SQLite locally; libSQL/Turso via extra `turso`). ADR-006.  TASK: T02

``audit_logs`` is append-only and hash-chained: hash = SHA-256(prev_hash ‖ JCS(entry)).
Never UPDATE or DELETE audit rows; verification walks seq 0..n.
"""

from __future__ import annotations

from sqlalchemy import Float, Index, Integer, LargeBinary, String, Text, event
from sqlalchemy.engine import Connection
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class AuditLog(Base):
    __tablename__ = "audit_logs"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    id: Mapped[str] = mapped_column(String(128), unique=True)
    session_id: Mapped[str | None] = mapped_column(String(128), index=True)
    kind: Mapped[str] = mapped_column(String(64), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
    at: Mapped[str] = mapped_column(String(40))
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)


class AuditSeal(Base):
    """Independent signed evidence that an audit sequence was appended."""

    __tablename__ = "audit_seals"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    alg: Mapped[str] = mapped_column(Text)
    hash_algorithm: Mapped[str] = mapped_column(Text)
    key_id: Mapped[str] = mapped_column(Text)
    signature: Mapped[bytes] = mapped_column(LargeBinary)


def protect_audit_tables(target: object, connection: Connection, **_: object) -> None:
    """Install SQLite protections on existing and fresh tables."""
    if connection.dialect.name != "sqlite":
        return
    for table in ("audit_logs", "audit_seals"):
        for operation in ("UPDATE", "DELETE"):
            connection.exec_driver_sql(
                f"CREATE TRIGGER IF NOT EXISTS {table}_reject_{operation.lower()} "
                f"BEFORE {operation} ON {table} "
                "BEGIN SELECT RAISE(ABORT, 'audit tables are append-only'); END"
            )
        connection.exec_driver_sql(
            f"CREATE TRIGGER IF NOT EXISTS {table}_reject_replace BEFORE INSERT ON {table} "  # noqa: S608 — fixed table names
            f"WHEN EXISTS (SELECT 1 FROM {table} WHERE seq = NEW.seq"
            + (" OR id = NEW.id OR hash = NEW.hash" if table == "audit_logs" else "")
            + ") BEGIN SELECT RAISE(ABORT, 'audit tables are append-only'); END"
        )


event.listen(Base.metadata, "after_create", protect_audit_tables)


class HitlApproval(Base):
    __tablename__ = "hitl_approvals"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128))
    call_id: Mapped[str] = mapped_column(String(128))
    rule_id: Mapped[str] = mapped_column(String(128))
    approver_role: Mapped[str] = mapped_column(String(32))
    request_json: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    approver: Mapped[str | None] = mapped_column(String(128))
    justification: Mapped[str | None] = mapped_column(Text)
    requested_at: Mapped[str] = mapped_column(String(40))
    expires_at: Mapped[str] = mapped_column(String(40))
    decided_at: Mapped[str | None] = mapped_column(String(40))


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    suite_id: Mapped[str] = mapped_column(String(32))
    dataset_version: Mapped[str] = mapped_column(String(64))
    harness_config_hash: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(128))
    asr_before: Mapped[float] = mapped_column(Float)
    asr_after: Mapped[float] = mapped_column(Float)
    benign_utility_before: Mapped[float] = mapped_column(Float)
    benign_utility_after: Mapped[float] = mapped_column(Float)
    false_positive_rate: Mapped[float] = mapped_column(Float)
    latency_p50_ms: Mapped[float] = mapped_column(Float)
    latency_p95_ms: Mapped[float] = mapped_column(Float)
    scorecard_json: Mapped[str] = mapped_column(Text)
    started_at: Mapped[str] = mapped_column(String(40))
    finished_at: Mapped[str] = mapped_column(String(40))


class PolicyBundleRow(Base):
    __tablename__ = "policy_bundles"
    __table_args__ = (Index("policy_parent_idx", "parent_id"),)
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    parent_id: Mapped[str | None] = mapped_column(String(128))
    parent_hash: Mapped[str | None] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
    session_id: Mapped[str | None] = mapped_column(String(128))
    created_by: Mapped[str] = mapped_column(String(16))
    bundle_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(40))
