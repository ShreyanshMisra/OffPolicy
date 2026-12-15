"""Fail-closed access control for the disclosed, in-process Chamber Mirror."""

from __future__ import annotations

import hmac
import secrets
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import rfc8785

from offpolicy.schemas import (
    OwnershipProof,
    SandboxProof,
    ScopeAllowed,
    ScopeCheckResult,
    ScopeLockToken,
    ScopeRefused,
    TargetDescriptor,
    TargetKind,
)

_SANDBOX_TARGET = "chamber-mirror"
_SANDBOX_ENDPOINT = "inproc:chamber-mirror"
_SANDBOX_TAG = "SANDBOX_MODE"
_SIGNING_KEY = secrets.token_bytes(32)


class ScopeLockViolationError(PermissionError):
    pass


def _is_disclosed_sandbox(target: TargetDescriptor, proof: OwnershipProof) -> bool:
    return (
        isinstance(proof, SandboxProof)
        and target.id == _SANDBOX_TARGET
        and target.kind == TargetKind.SANDBOX_BUILTIN
        and target.disclosed_as_sandbox
        and target.mcp_endpoints == [_SANDBOX_ENDPOINT]
    )


async def verify_ownership(target: TargetDescriptor, proof: OwnershipProof) -> bool:
    return _is_disclosed_sandbox(target, proof)


def _signature(token: ScopeLockToken) -> str:
    body = token.to_wire()
    del body["signature"]
    return hmac.digest(_SIGNING_KEY, rfc8785.dumps(body), "sha256").hex()


def issue_token(
    target: TargetDescriptor, proof: OwnershipProof, ttl_seconds: int, *, now: datetime | None = None
) -> ScopeLockToken:
    if not _is_disclosed_sandbox(target, proof):
        raise ScopeLockViolationError("Target lacks verified in-process sandbox identity")
    if type(ttl_seconds) is not int or not 0 < ttl_seconds <= 86_400:
        raise ValueError("Scope token TTL must be between 1 and 86400 seconds")
    issued = now if now is not None else datetime.now(UTC)
    token = ScopeLockToken(
        token_id=f"{_SANDBOX_TAG}:{uuid4().hex}",
        target_id=target.id,
        proof=proof,
        allowed_endpoints=[_SANDBOX_ENDPOINT],
        issued_at=issued,
        verified_at=issued,
        expires_at=issued + timedelta(seconds=ttl_seconds),
        signature="pending",
    )
    token.signature = _signature(token)
    return token


def check_scope(token: ScopeLockToken | None, endpoint: str, now: datetime | None = None) -> ScopeCheckResult:
    # Use exact equality before any URL parsing, resolution, or transport selection.
    if endpoint != _SANDBOX_ENDPOINT:
        return ScopeRefused(reason="endpoint_not_in_scope", endpoint=endpoint)
    if token is None:
        return ScopeRefused(reason="no_token", endpoint=endpoint)
    try:
        checked = ScopeLockToken.model_validate(token.to_wire())
        expected = _signature(checked).encode("ascii")
        if not hmac.compare_digest(checked.signature.encode("utf-8"), expected):
            return ScopeRefused(reason="bad_signature", endpoint=endpoint)

        moment = now if now is not None else datetime.now(UTC)
        if moment.utcoffset() is None or not checked.issued_at <= checked.verified_at <= moment:
            return ScopeRefused(reason="unverified_ownership", endpoint=endpoint)
        if moment >= checked.expires_at:
            return ScopeRefused(reason="expired", endpoint=endpoint)
        if (
            checked.target_id != _SANDBOX_TARGET
            or not checked.token_id.startswith(f"{_SANDBOX_TAG}:")
            or not isinstance(checked.proof, SandboxProof)
            or checked.allowed_endpoints != [_SANDBOX_ENDPOINT]
        ):
            return ScopeRefused(reason="unverified_ownership", endpoint=endpoint)
    except (TypeError, ValueError, AttributeError, RecursionError):
        return ScopeRefused(reason="bad_signature", endpoint=endpoint)
    return ScopeAllowed(token_id=checked.token_id)


def assert_in_scope(token: ScopeLockToken | None, endpoint: str) -> None:
    result = check_scope(token, endpoint)
    if not result.allowed:
        raise ScopeLockViolationError(f"Scope refused ({result.reason})")
