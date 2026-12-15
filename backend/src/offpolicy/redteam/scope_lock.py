"""Scope-Lock & target ownership verification.  TASK: T13

HARD RULE: every outbound attack message passes through ``assert_in_scope``. There is no
bypass flag, env var, or debug mode. Sandbox targets get a built-in token; custom targets need
ownership proof (DNS TXT / .well-known / signed RoE). Refusals are audited (``scope_lock_refused``).
"""

from __future__ import annotations

from datetime import datetime

from offpolicy.schemas import OwnershipProof, ScopeCheckResult, ScopeLockToken, TargetDescriptor, not_implemented


class ScopeLockViolationError(PermissionError):
    pass


async def verify_ownership(target: TargetDescriptor, proof: OwnershipProof) -> bool:
    not_implemented("T13", "scope_lock.verify_ownership")


def issue_token(target: TargetDescriptor, proof: OwnershipProof, ttl_seconds: int) -> ScopeLockToken:
    not_implemented("T13", "scope_lock.issue_token")


def check_scope(token: ScopeLockToken | None, endpoint: str, now: datetime | None = None) -> ScopeCheckResult:
    not_implemented("T13", "scope_lock.check_scope")


def assert_in_scope(token: ScopeLockToken | None, endpoint: str) -> None:
    """Raise ScopeLockViolationError unless allowed. Call before EVERY network send."""
    not_implemented("T13", "scope_lock.assert_in_scope")
