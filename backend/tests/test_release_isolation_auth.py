from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from offpolicy import schemas as s
from offpolicy.api import rate_limit
from offpolicy.api import runtime as rt
from offpolicy.api.db.session import get_engine
from offpolicy.api.main import create_app
from offpolicy.api.settings import get_settings
from offpolicy.pdf_forge.evidence_exporter import default_evidence_signer


@pytest.fixture
def isolated_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    storage = tmp_path / "storage"
    storage.mkdir()
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/rel.db")
    monkeypatch.setenv("STORAGE_LOCAL_DIR", str(storage))
    monkeypatch.setenv("JUDGE_DEMO_RATE_LIMIT_PER_MIN", "1000")
    for cached in (get_settings, get_engine, rt.get_runtime, rt.get_hitl_queue):
        cached.cache_clear()
    rate_limit.reset()
    with TestClient(create_app(with_lifespan=False)) as c:
        yield c
    for cached in (get_settings, get_engine, rt.get_runtime, rt.get_hitl_queue):
        cached.cache_clear()
    rate_limit.reset()


def test_per_session_sandbox_and_harness_isolation(isolated_client: TestClient) -> None:
    s1 = {"X-OffPolicy-Session": "judge_alpha"}
    s2 = {"X-OffPolicy-Session": "judge_beta"}

    # Mutate judge_alpha's sandbox and harness toggle
    rug = isolated_client.post("/api/sandbox/rug-pull", json={"variant": "bilingual_description"}, headers=s1)
    assert rug.status_code == 200
    assert isolated_client.post("/api/harness/toggle", json={"enabled": False}, headers=s1).status_code == 200

    # judge_beta remains pristine and harness-enabled
    state_b = isolated_client.get("/api/sandbox/state", headers=s2)
    assert state_b.status_code == 200
    assert state_b.json()["vendor_plugin_manifest_variant"] == "baseline"
    assert rt.session_ctx("judge_beta").harness_enabled is True
    assert rt.session_ctx("judge_alpha").harness_enabled is False


def test_session_lru_is_bounded() -> None:
    for i in range(rt.MAX_ACTIVE_SESSIONS + 10):
        rt.session_ctx(f"lru_sess_{i}")
    assert len(rt.get_runtime().sessions_lru) <= rt.MAX_ACTIVE_SESSIONS


@pytest.mark.asyncio
async def test_judge_auth_token_binds_approver_and_enforces_access_code(
    isolated_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Seed a HITL request in the queue
    q = rt.get_hitl_queue()
    now = datetime.now(UTC)
    req = s.HitlRequest(
        id="hitl_auth_1",
        session_id="judge_sec",
        call_id="call_1",
        rule_id="wire_finance",
        approver_role=s.ApproverRole.FINANCE_APPROVER,
        summary=s.BilingualText(en="Approve AED 25,000", ar="الموافقة على 25,000 درهم"),
        argument_preview={"amount_aed": 25000},
        tainted_arguments=[],
        risk_score=0.5,
        regulatory_basis=[],
        requested_at=now,
        expires_at=now + timedelta(seconds=300),
    )
    await q.enqueue(req)

    monkeypatch.setenv("OFFPOLICY_JUDGE_ACCESS_CODE", "dubai-chamber-2026")
    get_settings.cache_clear()

    headers = {"X-OffPolicy-Session": "judge_sec"}
    # Wrong access code -> 401
    bad_auth = isolated_client.post(
        "/api/auth/session",
        json={"accessCode": "wrong", "approver": "judge@chamber.ae"},
        headers=headers,
    )
    assert bad_auth.status_code == 401

    # Missing token on HITL decision when access code is enabled -> 401
    no_tok = isolated_client.post(
        "/api/hitl/hitl_auth_1/decision",
        json={
            "requestId": "hitl_auth_1",
            "decision": "denied",
            "approver": "spoofed@evil",
            "justification": "test",
            "decidedAt": now.isoformat(),
        },
        headers=headers,
    )
    assert no_tok.status_code == 401

    # Valid access code issues signed token; server overrides body.approver with token identity
    good_auth = isolated_client.post(
        "/api/auth/session",
        json={"accessCode": "dubai-chamber-2026", "approver": "verified-judge@chamber.ae"},
        headers=headers,
    )
    assert good_auth.status_code == 200
    tok = good_auth.json()["judgeToken"]

    dec = isolated_client.post(
        "/api/hitl/hitl_auth_1/decision",
        json={
            "requestId": "hitl_auth_1",
            "decision": "denied",
            "approver": "attempted-spoof@attacker",
            "justification": "Verified refusal",
            "decidedAt": now.isoformat(),
        },
        headers={**headers, "X-OffPolicy-Judge-Token": tok},
    )
    assert dec.status_code == 200
    assert dec.json()["approver"] == "verified-judge@chamber.ae"


def test_ed25519_private_key_b64_signing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = Ed25519PrivateKey.generate()
    b64 = base64.b64encode(priv.private_bytes_raw()).decode("ascii")
    monkeypatch.setenv("STORAGE_LOCAL_DIR", str(tmp_path))
    monkeypatch.setenv("OFFPOLICY_ED25519_PRIVATE_KEY_B64", b64)
    get_settings.cache_clear()

    signer = default_evidence_signer()
    assert signer.header.alg == "Ed25519"
    sig = signer.sign(b"0" * 32)
    assert signer.verify(b"0" * 32, sig)
    get_settings.cache_clear()
