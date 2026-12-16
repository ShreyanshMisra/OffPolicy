"""Artifact storage: local dir (default) or Cloudflare R2 when R2_* is set. ADR-003.

Keys are content-addressed (``<kind>/<sha256>.<ext>``) — immutable and naturally deduplicated.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from contextlib import closing
from importlib import import_module
from pathlib import Path
from typing import BinaryIO, Protocol, TypedDict, Unpack, cast

from ..settings import Settings

# Every stored object is content-addressed. Reads accept ONLY this shape on every backend, so nothing else that
# lives beside the artifacts (the SQLite DB, the audit/evidence signing keys, bench output) can ever be fetched.
_CONTENT_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[a-f0-9]{64}\.[A-Za-z0-9][A-Za-z0-9_.-]*")

#: What the public download endpoint may serve: kind -> allowed extensions (and the fixed media type per extension).
DOWNLOADABLE_KINDS: dict[str, frozenset[str]] = {
    "multimodal": frozenset({"png"}),
    "pdf": frozenset({"pdf"}),
    "evidence": frozenset({"pdf", "json"}),
}
DOWNLOAD_MEDIA_TYPES: dict[str, str] = {"png": "image/png", "pdf": "application/pdf", "json": "application/json"}


class ArtifactKeyError(ValueError):
    """The key is not a servable, content-addressed artifact key."""


def is_content_key(key: str) -> bool:
    return _CONTENT_KEY.fullmatch(key) is not None  # fullmatch: a trailing newline or NUL can never slip past


def parse_download_key(key: str) -> tuple[str, str, str]:
    """Return (kind, sha256, ext) for a key the public endpoint may serve; raise ArtifactKeyError otherwise."""
    if not is_content_key(key):
        raise ArtifactKeyError("not a content-addressed artifact key")
    kind, rest = key.split("/", 1)
    digest, ext = rest.split(".", 1)
    if ext not in DOWNLOADABLE_KINDS.get(kind, frozenset()):
        raise ArtifactKeyError("artifact kind/extension is not downloadable")
    return kind, digest, ext


def read_download(storage: StorageAdapter, key: str) -> tuple[bytes, str, str]:
    """Fetch a downloadable artifact and prove the bytes are what the key says they are.

    Returns (data, media_type, digest). The digest check also defeats a planted symlink or a swapped file.
    """
    _kind, digest, ext = parse_download_key(key)
    try:
        data = storage.get(key)
    except (OSError, ValueError, KeyError) as exc:
        raise ArtifactKeyError("artifact not found") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise ArtifactKeyError("artifact content does not match its key")
    return data, DOWNLOAD_MEDIA_TYPES[ext], digest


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
        if "\x00" in key or key.startswith(("/", "\\")) or ".." in key.split("/"):
            raise ValueError("storage key escapes root")
        p = (self.root / key).resolve()  # resolve() follows symlinks, so a link pointing outside is caught below
        if p != self.root / key or not p.is_relative_to(self.root) or p == self.root:
            raise ValueError("storage key escapes root")
        return p

    def put(self, kind: str, ext: str, data: bytes) -> tuple[str, str]:
        key, digest = _artifact_key(kind, ext, data)
        p = self._path(key)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return key, digest

    def get(self, key: str) -> bytes:
        if not is_content_key(key):
            raise ValueError("Invalid artifact key")
        kind, name = key.split("/")
        if (self.root / kind).is_symlink() or (self.root / key).is_symlink():
            raise ValueError("Symbolic links are not artifacts")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        root = os.open(self.root, flags)
        try:
            directory = os.open(kind, flags, dir_fd=root)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                with os.fdopen(fd, "rb") as stream:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise ValueError("Invalid storage object")
                    return stream.read()
            finally:
                os.close(directory)
        finally:
            os.close(root)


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
        if not is_content_key(key):
            raise ValueError("Invalid R2 artifact key")
        with closing(self._client.get_object(Bucket=self._bucket, Key=key)["Body"]) as body:
            return body.read()


def make_storage(settings: Settings) -> StorageAdapter:
    return R2Storage(settings) if settings.r2_enabled else LocalStorage(settings.storage_local_dir)
