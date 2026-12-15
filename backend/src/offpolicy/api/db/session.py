from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from ..settings import REPO_ROOT, get_settings
from .models import Base


def _sync_sqlite_url(url: str) -> str:
    """The app uses sync SQLAlchemy sessions everywhere, so normalize async driver URLs
    (``sqlite+aiosqlite:///…``) to the sync driver, and anchor relative paths at the repo root
    so the database location does not depend on the process CWD."""
    if url.startswith("sqlite+aiosqlite:///"):
        url = "sqlite:///" + url.removeprefix("sqlite+aiosqlite:///")
    if url.startswith("sqlite:///") and not url.startswith("sqlite:////"):
        relative = url.removeprefix("sqlite:///")
        if not Path(relative).is_absolute():
            url = "sqlite:///" + str((REPO_ROOT / relative).resolve())
    return url


@lru_cache
def get_engine() -> Engine:
    s = get_settings()
    url = _sync_sqlite_url(s.database_url)
    if url.startswith("sqlite:///"):
        s.storage_local_dir.mkdir(parents=True, exist_ok=True)
        if url != "sqlite:///:memory:" and not url.startswith("sqlite:////"):
            Path(url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)
    connect_args = {"auth_token": s.database_auth_token} if s.database_auth_token else {}
    engine = create_engine(url, connect_args=connect_args)
    Base.metadata.create_all(engine)  # idempotent; guarantees tables exist on any fresh engine
    return engine


def init_db() -> None:
    """Dev bootstrap. Production migrations: Alembic (T02)."""
    Base.metadata.create_all(get_engine())


def get_session() -> Iterator[Session]:
    with sessionmaker(get_engine())() as session:
        yield session
