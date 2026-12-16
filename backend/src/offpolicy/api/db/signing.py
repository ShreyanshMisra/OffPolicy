"""Signing backends for audit seals. Private keys stay outside the database."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key


@dataclass(frozen=True, slots=True)
class SignatureHeader:
    alg: str
    key_id: str
    hash: Literal["SHA-256"] = "SHA-256"


class SignerBackend(Protocol):
    @property
    def header(self) -> SignatureHeader: ...

    def sign(self, digest: bytes) -> bytes: ...

    def verify(self, digest: bytes, signature: bytes) -> bool: ...


class Ed25519Signer:
    def __init__(self, key: Ed25519PrivateKey) -> None:
        self._key = key
        self._public_key = key.public_key()
        key_id = hashlib.sha256(self._public_key.public_bytes_raw()).hexdigest()
        self.header = SignatureHeader(alg="Ed25519", key_id=key_id)

    def sign(self, digest: bytes) -> bytes:
        return self._key.sign(digest)

    def verify(self, digest: bytes, signature: bytes) -> bool:
        try:
            self._public_key.verify(signature, digest)
        except InvalidSignature:
            return False
        return True


class HmacSha256Signer:
    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("Audit HMAC key must have at least 32 bytes")
        self._key = key
        key_id = hashlib.sha256(key).hexdigest()
        self.header = SignatureHeader(alg="HMAC-SHA256", key_id=f"demo-{key_id}")

    def sign(self, digest: bytes) -> bytes:
        return hmac.digest(self._key, digest, "sha256")

    def verify(self, digest: bytes, signature: bytes) -> bool:
        return hmac.compare_digest(self.sign(digest), signature)


_MEMORY_SIGNER = HmacSha256Signer(secrets.token_bytes(32))


def _demo_key(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        pass

    # Publish a complete, mode-0600 key without replacing a concurrent writer's key.
    with NamedTemporaryFile(dir=path.parent) as temporary:
        temporary.write(secrets.token_bytes(32))
        temporary.flush()
        os.fsync(temporary.fileno())
        try:
            os.link(temporary.name, path)
        except FileExistsError:
            pass
    return path.read_bytes()


def ed25519_from_b64(key_b64: str) -> Ed25519Signer:
    """Load an Ed25519PrivateKey from base64-encoded 32-byte raw seed or PEM/DER PKCS8 bytes."""
    raw = base64.b64decode(key_b64.strip(), validate=True)
    if len(raw) == 32:
        return Ed25519Signer(Ed25519PrivateKey.from_private_bytes(raw))
    key = load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key")
    return Ed25519Signer(key)


def default_signer(database: Path | None) -> SignerBackend:
    if database is None:
        return _MEMORY_SIGNER

    path = database.with_name(f"{database.name}.audit-ed25519.pem")
    if path.is_symlink():
        raise ValueError("Invalid audit signing key path")
    try:
        pem = path.read_bytes()
    except FileNotFoundError:
        return HmacSha256Signer(_demo_key(database.with_name(f"{database.name}.audit-demo.key")))

    key = load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 audit signing key")
    return Ed25519Signer(key)
