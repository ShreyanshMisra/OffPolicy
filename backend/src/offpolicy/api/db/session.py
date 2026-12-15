from __future__ import annotations

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from ..settings import get_settings
from .models import Base


@lru_cache
def get_engine() -> Engine:
    s = get_settings()
    if s.database_url.startswith("sqlite:///"):
        s.storage_local_dir.mkdir(parents=True, exist_ok=True)
    connect_args = {"auth_token": s.database_auth_token} if s.database_auth_token else {}
    return create_engine(s.database_url, connect_args=connect_args)


def init_db() -> None:
    """Dev bootstrap. Production migrations: Alembic (T02)."""
    Base.metadata.create_all(get_engine())


def get_session() -> Iterator[Session]:
    with sessionmaker(get_engine())() as session:
        yield session
