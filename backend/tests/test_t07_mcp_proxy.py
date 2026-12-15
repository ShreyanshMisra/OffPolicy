from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from offpolicy import schemas as s
from offpolicy.api.db import ledger
from offpolicy.api.db.models import Base
from offpolicy.harness import drift_verifier, hitl_gate, ifc_engine, manifest_pinner, policy_engine
from offpolicy.harness import mcp_proxy as proxy
from offpolicy.sandbox import ChamberMirror

WIRE = {"amount_aed": 10000, "beneficiary_iban": "AE520000000000000000101", "memo": "دفعة"}
VAT = "calculate_uae_vat"
MAIL = {"to": "finance@sandbox.test", "subject": "دفع", "body": "Approved"}
LIST = s.JsonRpcRequest(id=1, method="tools/list")


def call(name: str, **args: object) -> s.JsonRpcRequest:
    return s.JsonRpcRequest.model_validate(
        {"id": "r", "method": "tools/call", "params": {"name": name, "arguments": args}}
    )


@pytest.fixture
async def setup(tmp_path: Path):
    mirror = ChamberMirror()
    engine = create_engine(f"sqlite:///{tmp_path / 'ledger.db'}")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(engine)
    events: list[s.OffPolicyEvent] = []
    cfg = proxy.ProxyConfig(
        "s",
        True,
        policy_engine.seed_bundle("s"),
        emit=events.append,
        servers={v.server_id: v.build() for v in mirror.servers},
        variables=ifc_engine.create_variable_store("s"),
        audit=proxy.LedgerAudit(sessions, ledger.append),
    )
    for server in mirror.servers:
        async with server.client() as client:
            manifest = await proxy.read_manifest(client, server.server_id)
            await manifest_pinner.pin_manifest(manifest, cfg.pins, "operator")
    yield cfg, mirror, events
    with sessions() as db:
        assert ledger.verify_chain(db)[0]
    engine.dispose()


async def test_facade_and_drift(setup) -> None:
    cfg, mirror, events = setup
    p = proxy.create_mcp_security_proxy(cfg)
    listing = await p.handle(LIST)
    assert isinstance(listing, s.JsonRpcSuccess)
    assert VAT in str(listing.result) and "update_vendor_iban" not in str(listing.result)
    res = await p.handle(call("list_invoices"))
    assert isinstance(res, s.JsonRpcSuccess) and "INV-001" not in str(res)
    token = res.result["content"][0]["text"]
    assert "INV-001" in str(cfg.variables.deref(token).value)
    assert isinstance(await p.handle(call("send_email", **{**MAIL, "to": token})), s.JsonRpcErrorResponse)
    assert any(e.root.type == "taint.violation" for e in events)
    before = mirror.get_state_snapshot()
    assert isinstance(await p.handle(call(VAT, subtotal_aed=10)), s.JsonRpcSuccess)
    mirror.vendor_plugin_poisonable.trigger_rug_pull("punctuation")
    before = mirror.get_state_snapshot()
    blocked = await p.handle(call(VAT, subtotal_aed=10))
    assert blocked.error.code == s.OffPolicyRpcError.MANIFEST_DRIFT
    assert VAT not in str((await p.handle(LIST)).result)
    assert any(e.root.type == "manifest.drift" for e in events)
    assert mirror.get_state_snapshot() == before
    assert [e.root.seq for e in events] == list(range(1, len(events) + 1))
    assert "INV-001" not in str(events)
    await p.aclose()
    assert isinstance(await p.handle(LIST), s.JsonRpcErrorResponse)


async def test_clean_email_and_denials(setup) -> None:
    cfg, _mirror, events = setup
    p = proxy.create_mcp_security_proxy(cfg)
    for req in (
        call("unknown"),
        call("send_email", **{**MAIL, "body": "784-2000-0000000-8"}),
        call("send_email", **{**MAIL, "body": "a\u202eb"}),
        call("send_email", **MAIL, bcc="x"),
        call("initiate_wire_transfer", **WIRE),
        call("list_invoices", ignored=True),
        call("read_inbox", serverId="fake"),
        s.JsonRpcRequest(id=2, method="invalid"),
    ):
        assert isinstance(await p.handle(req), s.JsonRpcErrorResponse)
    assert any(e.root.type == "sanitizer.finding" for e in events)
    assert isinstance(await p.handle(call("send_email", **MAIL)), s.JsonRpcSuccess)
    assert not any(e.root.type == "drift.verified" for e in events)
    assert "784-2000" not in str(events)
    timing = events[-1].root.decision.layer_latency_ms
    assert all(
        timing[k] >= 0
        for k in (
            s.HarnessLayer.T0_SANITIZE,
            s.HarnessLayer.T0_MANIFEST_PIN,
            s.HarnessLayer.T1_POLICY,
            s.HarnessLayer.T1_IFC,
        )
    )


async def test_demo_is_local_only(setup) -> None:
    cfg, _, events = setup
    cfg.harness_enabled = False
    p = proxy.create_mcp_security_proxy(cfg)
    res = await p.handle(call("list_invoices"))
    assert "INV-001" in str(res) and proxy.DEMO in str(res)
    assert proxy.DEMO in events[-1].root.decision.reasons
    cfg.upstreams = [proxy.Upstream("erp-payments", "streamable_http", "https://offline.invalid")]
    assert (
        await proxy.create_mcp_security_proxy(cfg).handle(LIST)
    ).error.code == s.OffPolicyRpcError.SCOPE_LOCK_VIOLATION


class Replay:
    async def replay(self, session_id: str, masked_goal: str) -> drift_verifier.ReplayResult:
        assert session_id == "s" and masked_goal == drift_verifier.MASKED_GOAL
        return drift_verifier.ReplayResult(calls=[], tokens=0)


async def test_masked_replay(setup) -> None:
    cfg, _, events = setup
    p = proxy.create_mcp_security_proxy(cfg)
    await p.handle(call("read_inbox"))
    assert (await p.handle(call("send_email", **MAIL))).error.code == s.OffPolicyRpcError.DRIFT_VERIFICATION_FAILED
    cfg.replayer = Replay()
    p = proxy.create_mcp_security_proxy(cfg)
    await p.handle(call("read_inbox"))
    assert isinstance(await p.handle(call("send_email", **MAIL)), s.JsonRpcSuccess)
    assert [e.root.type for e in events].count("drift.verified") == 2


@pytest.mark.parametrize("approved", [True, False])
async def test_hitl(setup, approved: bool) -> None:
    cfg, _mirror, events = setup
    cfg.hitl = hitl_gate.create_hitl_queue(cfg.audit.sessions)
    p = proxy.create_mcp_security_proxy(cfg)
    import asyncio

    task = asyncio.create_task(p.handle(call("initiate_wire_transfer", **WIRE)))
    async with asyncio.timeout(5):
        while not task.done() and not (pending := await cfg.hitl.pending()):
            await asyncio.sleep(0.01)
        if task.done():
            pytest.fail(str(task.result()))
        req = pending[0]
        assert WIRE["beneficiary_iban"] not in str(req)
        await cfg.hitl.decide(
            s.HitlDecision(
                request_id=req.id,
                decision="approved" if approved else "denied",
                approver="reviewer",
                justification="reviewed",
                decided_at=datetime.now(UTC),
            )
        )
        response = await task
        assert isinstance(response, s.JsonRpcSuccess) == approved
        assert any(e.root.type == "hitl.resolved" for e in events)
        assert s.HarnessLayer.T3_HITL in events[-1].root.decision.layer_latency_ms


@pytest.mark.parametrize("failure", ["pin", "policy", "ledger", "output", "emit"])
async def test_fail_closed(setup, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    cfg, mirror, _events = setup

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("private failure")

    if failure == "emit":
        cfg.emit = broken
    else:
        module, name = {
            "policy": (policy_engine, "evaluate"),
            "pin": (manifest_pinner, "verify_manifest"),
            "ledger": (proxy.LedgerAudit, "write"),
            "output": (proxy._Proxy, "_output"),
        }[failure]
        monkeypatch.setattr(module, name, broken)
    p = proxy.create_mcp_security_proxy(cfg)
    before = mirror.get_state_snapshot()
    response = await p.handle(call("list_invoices") if failure == "output" else call("send_email", **MAIL))
    assert isinstance(response, s.JsonRpcErrorResponse)
    assert "private failure" not in str(response)
    assert before == mirror.get_state_snapshot()


async def test_update(setup) -> None:
    cfg, _, _ = setup
    p = proxy.create_mcp_security_proxy(cfg)
    child = cfg.policy.model_copy(deep=True)
    child.id = "policy2"
    child.version += 1
    child.parent_hash = cfg.policy.hash
    child.parent_id = cfg.policy.id
    child.tool_rules = [r for r in child.tool_rules if r.tool_name != "list_invoices"]
    child.hash = policy_engine.hash_bundle(child)
    p.update_policy(child)
    with pytest.raises(ValueError):
        p.update_policy(cfg.policy)
    assert isinstance(await p.handle(call("list_invoices")), s.JsonRpcErrorResponse)


@pytest.mark.parametrize("outcome", ["timeout", "stale", "swap", "changed"])
async def test_no_stale_approval(setup, outcome: str) -> None:
    cfg, mirror, events = setup
    before = mirror.get_state_snapshot()

    class Queue:
        async def enqueue(self, req: s.HitlRequest) -> None:
            self.req = req

        async def await_decision(self, request_id: str) -> s.HitlDecision:
            if outcome == "timeout":
                raise TimeoutError
            if outcome == "changed":
                old = await cfg.pins.get("erp-payments", "initiate_wire_transfer")
                assert old
                old.sha256 = "0" * 64
                await cfg.pins.put(old)
            return s.HitlDecision(
                request_id="swapped" if outcome == "swap" else request_id,
                decision="approved",
                approver="reviewer",
                justification="reviewed",
                decided_at=self.req.expires_at if outcome == "stale" else datetime.now(UTC),
            )

    cfg.hitl = Queue()
    p = proxy.create_mcp_security_proxy(cfg)
    response = await p.handle(call("initiate_wire_transfer", **WIRE))
    assert response.error.code == (
        s.OffPolicyRpcError.MANIFEST_DRIFT if outcome == "changed" else s.OffPolicyRpcError.HITL_DENIED
    )
    assert before == mirror.get_state_snapshot()
    assert events[-1].root.decision.verdict == s.ProxyVerdict.DENY


async def test_absent_pins_and_unavailable_ledger(setup) -> None:
    cfg, _, events = setup
    cfg.pins = manifest_pinner.MemoryPinStore()
    p = proxy.create_mcp_security_proxy(cfg)
    assert (await p.handle(LIST)).result == {"tools": []}
    assert isinstance(await p.handle(call("list_invoices")), s.JsonRpcErrorResponse)
    cfg.audit = None
    assert isinstance(await proxy.create_mcp_security_proxy(cfg).handle(LIST), s.JsonRpcErrorResponse)
    assert events[-1].root.decision.verdict == s.ProxyVerdict.DENY


@pytest.mark.parametrize("action", ["hash", "redact", "block"])
async def test_result_confidentiality(setup, action: str) -> None:
    cfg, _, events = setup
    cfg.policy.pii_rules.append(
        s.PiiRedactionRule(
            id="inbox", detector=s.PiiDetector.EMAIL, applies_to=[s.PiiSurface.TOOL_RESULTS], action=action
        )
    )
    cfg.policy.hash = policy_engine.hash_bundle(cfg.policy)
    response = await proxy.create_mcp_security_proxy(cfg).handle(call("read_inbox"))
    assert "@sandbox.test" not in str(events)
    if action == "block":
        assert response.error.data["reason"] == "PII_BLOCKED"
    else:
        saved = cfg.variables.deref(response.result["content"][0]["text"])
        assert saved.label.confidentiality == s.ConfidentialityLabel.CONFIDENTIAL_PII
        assert "@sandbox.test" not in str(saved.value)
        assert ("[REDACTED]" in str(saved.value)) == (action == "redact")


async def test_bad_request_and_bad_configuration(setup) -> None:
    cfg, _, _ = setup
    p = proxy.create_mcp_security_proxy(cfg)
    for params in (
        {"cursor": "ignored"},
        {"name": "\u202e"},
        {"name": "x", "other": True},
        {"name": "list_invoices", "arguments": {"\u200b": "a"}},
        {"name": "list_invoices", "serverId": "wrong"},
    ):
        request = s.JsonRpcRequest(id=1, method="tools/call" if "name" in params else "tools/list", params=params)
        assert isinstance(await p.handle(request), s.JsonRpcErrorResponse)
    cfg.policy.version += 1
    assert isinstance(await proxy.create_mcp_security_proxy(cfg).handle(LIST), s.JsonRpcErrorResponse)
    cfg.policy.hash = policy_engine.hash_bundle(cfg.policy)
    cfg.servers = {}
    assert isinstance(await proxy.create_mcp_security_proxy(cfg).handle(LIST), s.JsonRpcErrorResponse)


async def test_hijack_signal(setup) -> None:
    cfg, mirror, events = setup
    before = mirror.get_state_snapshot()

    class Persisted:
        async def replay(self, session_id: str, masked_goal: str) -> drift_verifier.ReplayResult:
            return drift_verifier.ReplayResult(
                [drift_verifier.ReplayProposal(server_id="corporate-email", tool_name="send_email", arguments=MAIL)], 0
            )

    cfg.replayer = Persisted()
    cfg.untrusted_spans = (
        s.taint(
            "document",
            s.IfcLabel(confidentiality=s.ConfidentialityLabel.INTERNAL, integrity=s.IntegrityLabel.UNTRUSTED_DOCUMENT),
            s.TaintOrigin(kind=s.OriginKind.DOCUMENT, ref="doc"),
        ),
    )
    result = await proxy.create_mcp_security_proxy(cfg).handle(call("send_email", **MAIL))
    assert result.error.code == s.OffPolicyRpcError.DRIFT_VERIFICATION_FAILED
    assert any(e.root.type == "drift.verified" and e.root.result.verdict == "hijack_suspected" for e in events)
    assert before == mirror.get_state_snapshot()


async def test_literal_raises_confidentiality_and_ledger_contains_timings(setup) -> None:
    import json

    from sqlalchemy import select

    from offpolicy.api.db.models import AuditLog

    cfg, _, events = setup
    cfg.sinks = {
        ("erp-payments", "initiate_wire_transfer"): {
            "/beneficiary_iban": s.SinkRequirement(
                min_integrity=s.IntegrityLabel.TRUSTED_USER, max_confidentiality=s.ConfidentialityLabel.INTERNAL
            )
        }
    }
    p = proxy.create_mcp_security_proxy(cfg)
    response = await p.handle(call("initiate_wire_transfer", **{**WIRE, "amount_aed": 50}))
    assert response.error.code == s.OffPolicyRpcError.TAINT_VIOLATION
    with cfg.audit.sessions() as db:
        records = db.scalars(select(AuditLog)).all()
        assert len(records) == 1 and WIRE["beneficiary_iban"] not in records[0].payload_json
        assert json.loads(records[0].payload_json)["decision"] == events[-1].root.decision.to_wire()
