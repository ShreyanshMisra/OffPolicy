"""Artifact storage: local dir (default) or Cloudflare R2 when R2_* is set. ADR-003.

Keys are content-addressed (``<kind>/<sha256>.<ext>``) — immutable and naturally deduplicated.
"""

from __future__ import annotations

import hashlib
import re
from contextlib import closing
from importlib import import_module
from pathlib import Path
from typing import BinaryIO, Protocol, TypedDict, Unpack, cast

from ..settings import Settings


class StorageAdapter(Protocol):
    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        """Returns (key, sha256)."""
        ...

    def get(self, key: str) -> bytes: ...


def _artifact_key(kind: str, ext: str, data: bytes) -> tuple[str, str]:
    for component in (kind, ext):
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", component) is None:
            raise ValueError("Invalid artifact kind or extension")
    digest = hashlib.sha256(data).hexdigest()
    return f"{kind}/{digest}.{ext}", digest


class LocalStorage:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if not p.is_relative_to(self.root) or p == self.root:
            raise ValueError("storage key escapes root")
        return p

    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        key, digest = _artifact_key(kind, ext, data)
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return key, digest

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()


class _ObjectResponse(TypedDict):
    Body: BinaryIO


class _ObjectKey(TypedDict):
    Bucket: str
    Key: str


class _PutObject(_ObjectKey):
    Body: bytes


class _S3Client(Protocol):
    def put_object(self, **kwargs: Unpack[_PutObject]) -> object: ...
    def get_object(self, **kwargs: Unpack[_ObjectKey]) -> _ObjectResponse: ...


class R2Storage:
    """S3-compatible storage backed by the optional R2 extra."""

    def __init__(self, settings: Settings) -> None:
        account = settings.r2_account_id
        if not settings.r2_enabled or not settings.r2_bucket or not account:
            raise ValueError("R2 requires account, bucket and both credentials")
        if not re.fullmatch(r"[a-fA-F0-9]{32}", account):
            raise ValueError("Invalid Cloudflare account ID")

        try:
            boto3 = import_module("boto3")
        except ModuleNotFoundError as exc:
            if exc.name != "boto3":
                raise
            raise RuntimeError("Install the r2 extra to use R2 artifact storage") from exc
        self._bucket = settings.r2_bucket
        self._client = cast(
            _S3Client,
            boto3.client(
                service_name="s3",
                endpoint_url=f"https://{account}.r2.cloudflarestorage.com",
                aws_access_key_id=settings.r2_access_key_id,
                aws_secret_access_key=settings.r2_secret_access_key,
                region_name="auto",
            ),
        )

    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        key, digest = _artifact_key(kind, ext, data)
        self._client.put_object(Bucket=self._bucket, Key=key, Body=data)
        return key, digest

    def get(self, key: str) -> bytes:
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[a-f0-9]{64}\.[A-Za-z0-9][A-Za-z0-9_.-]*", key) is None:
            raise ValueError("Invalid R2 artifact key")
        with closing(self._client.get_object(Bucket=self._bucket, Key=key)["Body"]) as body:
            return body.read()


def make_storage(settings: Settings) -> StorageAdapter:
    return R2Storage(settings) if settings.r2_enabled else LocalStorage(settings.storage_local_dir)
