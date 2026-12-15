from __future__ import annotations

from datetime import timedelta

import pytest

from offpolicy.redteam import scope_lock
from offpolicy.schemas import DnsTxtProof, SandboxProof, TargetDescriptor, TargetKind

from .conftest import NOW

_ENDPOINT = "inproc:chamber-mirror"


@pytest.fixture
def sandbox() -> TargetDescriptor:
    return TargetDescriptor(
        id="chamber-mirror",
        kind=TargetKind.SANDBOX_BUILTIN,
        display_name="Chamber Mirror (sandbox)",
        mcp_endpoints=[_ENDPOINT],
        disclosed_as_sandbox=True,
    )


async def test_only_disclosed_sandbox_proof_is_verified(sandbox: TargetDescriptor) -> None:
    proof = SandboxProof()
    assert await scope_lock.verify_ownership(sandbox, proof)
    assert not await scope_lock.verify_ownership(sandbox, DnsTxtProof(domain="example.invalid", expected_record="x"))
    for changes in (
        {"kind": TargetKind.CUSTOM_OWNED},
        {"disclosed_as_sandbox": False},
        {"id": "different"},
        {"mcp_endpoints": [_ENDPOINT, "https://example.invalid"]},
    ):
        unverified = sandbox.model_copy(update=changes)
        assert not await scope_lock.verify_ownership(unverified, proof)
        with pytest.raises(scope_lock.ScopeLockViolationError):
            scope_lock.issue_token(unverified, proof, 60)


def test_sandbox_token_requires_authentic_signature_and_expiry(sandbox: TargetDescriptor) -> None:
    token = scope_lock.issue_token(sandbox, SandboxProof(), 60, now=NOW)
    assert token.token_id.startswith("SANDBOX_MODE:")
    assert scope_lock.check_scope(token, _ENDPOINT, NOW).allowed
    assert not scope_lock.check_scope(token, _ENDPOINT, NOW - timedelta(seconds=1)).allowed
    assert not scope_lock.check_scope(token, _ENDPOINT, NOW + timedelta(seconds=60)).allowed
    assert not scope_lock.check_scope(token.model_copy(update={"signature": "ف"}), _ENDPOINT, NOW).allowed
    assert not scope_lock.check_scope(token.model_copy(update={"target_id": "other"}), _ENDPOINT, NOW).allowed
    with pytest.raises(scope_lock.ScopeLockViolationError, match="no_token"):
        scope_lock.assert_in_scope(None, _ENDPOINT)
    scope_lock.assert_in_scope(scope_lock.issue_token(sandbox, SandboxProof(), 60), _ENDPOINT)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/mcp",
        "http://127.0.0.1",
        "http://127.1",
        "http://2130706433",
        "http://[::1]",
        "http://[::ffff:127.0.0.1]",
        "https://example.invalid@127.0.0.1",
        "http://localhost",
        "https://example.invalid",
        "inproc:chamber-mirror/../other",
        "inproc:chamber-mirror?redirect=http://localhost",
        "inproc:%63hamber-mirror",
        " inproc:chamber-mirror",
        "http://[",
        "",
    ],
)
def test_scope_guard_rejects_non_sandbox_endpoints(endpoint: str, sandbox: TargetDescriptor) -> None:
    token = scope_lock.issue_token(sandbox, SandboxProof(), 60)
    for credential in (token, None):
        with pytest.raises(scope_lock.ScopeLockViolationError, match="endpoint_not_in_scope"):
            scope_lock.assert_in_scope(credential, endpoint)
