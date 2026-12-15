"""Artifact storage: local dir (default) or Cloudflare R2 when R2_* is set. ADR-003.

Keys are content-addressed (``<kind>/<sha256>.<ext>``) — immutable and naturally deduplicated.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Protocol

from offpolicy.schemas import not_implemented

from ..settings import Settings


class StorageAdapter(Protocol):
    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        """Returns (key, sha256)."""
        ...

    def get(self, key: str) -> bytes: ...


class LocalStorage:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if not p.is_relative_to(self.root) or p == self.root:
            raise ValueError("storage key escapes root")
        return p

    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        key = f"{kind}/{digest}.{ext}"
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return key, digest

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()


class R2Storage:
    """S3-compatible client (boto3, extra `r2`) against https://<account>.r2.cloudflarestorage.com.  TASK: T02"""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        not_implemented("T02", "R2Storage.put")

    def get(self, key: str) -> bytes:
        not_implemented("T02", "R2Storage.get")


def make_storage(settings: Settings) -> StorageAdapter:
    return R2Storage(settings) if settings.r2_enabled else LocalStorage(settings.storage_local_dir)
