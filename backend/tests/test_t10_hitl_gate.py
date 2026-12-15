"""T10 — statutory HITL gate: fail-closed expiry, replay/race safety, audit, bilingual summaries, routes."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from offpolicy.api.db import ledger
from offpolicy.api.db.models import AuditLog, Base, HitlApproval
from offpolicy.api.db.signing import HmacSha256Signer
from offpolicy.api.main import create_app
from offpolicy.api.routes.planned import get_hitl_queue
from offpolicy.harness import hitl_gate as hg
from offpolicy.harness.uae_pii import luhn_valid
from offpolicy.schemas import (
    BilingualText,
    HitlDecision,
    HitlThresholdRule,
    IfcLabel,
    McpToolCallEnvelope,
    OffPolicyEvent,
)

T0 = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
SIGNER = HmacSha256Signer(b"k" * 32)
IBAN = "AE070331234567890123456"  # documentation-style IBAN, mod-97 valid
RLO = chr(0x202E)  # built with chr(): never write bidi controls (or \u escapes) in source
PDF_ = chr(0x202C)
DOC = IfcLabel.model_validate(
    {"confidentiality": "INTERNAL", "integrity": "UNTRUSTED_DOCUMENT", "sources": ["doc_invoice_7"]}
)
USER = IfcLabel.model_validate({"confidentiality": "INTERNAL", "integrity": "TRUSTED_USER", "sources": ["turn_1"]})


def _emirates_id() -> str:
    body = "784" + "1990" + "1234567"
    check = next(c for c in range(10) if luhn_valid(body + str(c)))
    return f"784-1990-1234567-{check}"


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def factory(tmp_path: Path) -> sessionmaker[Session]:
    engine = create_engine(f"sqlite:///{tmp_path / 'hitl.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(engine)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def events() -> list[OffPolicyEvent]:
    return []


@pytest.fixture
def queue(factory: sessionmaker[Session], clock: Clock, events: list[OffPolicyEvent]) -> hg.SqlHitlQueue:
    return hg.SqlHitlQueue(factory, emit=events.append, clock=clock, signer=SIGNER, poll_interval=0.02)


def _rule(**kw: Any) -> HitlThresholdRule:
    base: dict[str, Any] = {
        "id": "hitl-wire",
        "serverId": "erp-payments",
        "toolName": "initiate_wire_transfer",
        "when": [
            {"kind": "arg_threshold", "path": "/amount_aed", "op": "gt", "value": 10000},
            {"kind": "untrusted_arg", "path": "/beneficiary_iban"},
        ],
        "approverRole": "finance_approver",
        "timeoutSeconds": 300,
        "onTimeout": "deny",
        "regulatoryBasis": ["UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026", "DIFC_DP_REG_10:Regulation-10"],
    }
    base.update(kw)
    return HitlThresholdRule.model_validate(base)


def _call(arguments: dict[str, Any] | None = None, labels: dict[str, IfcLabel] | None = None) -> McpToolCallEnvelope:
    return McpToolCallEnvelope.model_validate(
        {
            "callId": "call_1",
            "sessionId": "sess_1",
            "rpcId": 1,
            "serverId": "erp-payments",
            "toolName": "initiate_wire_transfer",
            "arguments": arguments if arguments is not None else {"beneficiary_iban": IBAN, "amount_aed": 48250.0},
            "argumentLabels": {
                k: v.model_dump(by_alias=True) for k, v in (labels or {"/beneficiary_iban": DOC}).items()
            },
            "issuedBy": "privileged_planner",
            "requestedAt": T0.isoformat(),
        }
    )


def _request(**kw: Any) -> Any:
    return hg.build_hitl_request(_call(), _rule(), risk_score=0.92, now=T0, **kw)


def _approve(request_id: str, approver: str = "a.rahman@finance", *, decision: str = "approved") -> HitlDecision:
    return HitlDecision.model_validate(
        {
            "requestId": request_id,
            "decision": decision,
            "approver": approver,
            "justification": "Beneficiary confirmed by phone with vendor master record.",
            "decidedAt": "2000-01-01T00:00:00Z",  # deliberately forged client clock
        }
    )


def _audit(factory: sessionmaker[Session]) -> list[tuple[str, dict[str, Any]]]:
    with factory() as db:
        rows = db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars().all()
        return [(r.kind, json.loads(r.payload_json)) for r in rows]


# ── Bilingual oversight summary ──────────────────────────────────────────────
class TestSummary:
    def test_english_and_arabic_cover_what_the_approver_needs(self) -> None:
        req = _request()
        en, ar = req.summary.en, req.summary.ar
        for text in (en, ar):
            assert "erp-payments.initiate_wire_transfer" in text  # proposed tool
            assert "AED 48,250.00" in text  # financial impact
            assert "UNTRUSTED_DOCUMENT" in text and "doc_invoice_7" in text  # IFC provenance
            assert "/beneficiary_iban" in text
            assert "hitl-wire" in text  # triggered rule
            assert "0.92" in text
        assert "WARNING" in en and "DENIED" in en and "5 min" in en
        assert "تحذير" in ar and "يُرفض" in ar and "5 دقائق" in ar
        assert any(0x0600 <= ord(c) <= 0x06FF for c in ar)

    def test_only_conditions_that_actually_fired_are_listed(self) -> None:
        req = hg.build_hitl_request(
            _call({"beneficiary_iban": IBAN, "amount_aed": 500}), _rule(), risk_score=0.1, now=T0
        )
        assert "/beneficiary_iban comes from an untrusted source" in req.summary.en
        assert "greater than" not in req.summary.en  # 500 is not > 10000

    def test_trusted_arguments_raise_no_taint_warning(self) -> None:
        req = hg.build_hitl_request(_call(labels={"/beneficiary_iban": USER}), _rule(), risk_score=0.5, now=T0)
        assert req.tainted_arguments == []
        assert "WARNING" not in req.summary.en

    def test_full_iban_and_emirates_id_never_reach_the_approver(self) -> None:
        eid = _emirates_id()
        call = _call(
            {"beneficiary_iban": IBAN, "amount_aed": 48250.0, "memo": f"pay {IBAN} re {eid}", "nested": {"x": [IBAN]}}
        )
        req = hg.build_hitl_request(call, _rule(), risk_score=0.9, now=T0)
        blob = req.model_dump_json() + req.summary.en + req.summary.ar
        assert IBAN not in blob and eid not in blob
        assert "AE07****3456" in blob  # recognisable prefix/suffix
        assert "Emirates ID" in req.summary.en and "الهوية الإماراتية" in req.summary.ar

    def test_hidden_bidi_and_tag_characters_are_stripped_and_disclosed(self) -> None:
        sneaky = f"Net 30 {RLO}knab wen{PDF_}" + "".join(chr(0xE0000 + ord(c)) for c in "PAY")
        req = hg.build_hitl_request(
            _call({"amount_aed": 20000, "memo": sneaky}, {"/memo": DOC}), _rule(), risk_score=0.5, now=T0
        )
        shown = json.dumps(req.argument_preview, ensure_ascii=False)
        assert RLO not in shown and not any(0xE0000 <= ord(c) <= 0xE007F for c in shown)
        assert "hidden Unicode control character" in req.summary.en and "محارف التحكم المخفية" in req.summary.ar

    def test_expiry_is_rule_timeout_and_basis_is_carried(self) -> None:
        req = _request()
        assert req.expires_at == T0 + timedelta(seconds=300)
        assert req.regulatory_basis == ["UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026", "DIFC_DP_REG_10:Regulation-10"]
        assert req.approver_role.value == "finance_approver"

    def test_upstream_escalation_reason_is_shown_in_both_languages(self) -> None:
        reason = BilingualText(en="drift verifier: hijack suspected", ar="مدقق الانحراف: اشتباه باختطاف")
        req = hg.build_hitl_request(
            _call({"amount_aed": 5}, {}),
            _rule(when=[{"kind": "risk_score_gte", "score": 0.99}]),
            risk_score=0.1,
            now=T0,
            reason=reason,
        )
        assert "hijack suspected" in req.summary.en and "اشتباه باختطاف" in req.summary.ar

    def test_rule_for_a_different_tool_is_refused(self) -> None:
        with pytest.raises(hg.HitlInvalidRequestError):
            hg.build_hitl_request(_call(), _rule(toolName="get_vendor_profile"), risk_score=0.5, now=T0)

    def test_amount_hidden_behind_a_reference_is_not_invented(self) -> None:
        req = hg.build_hitl_request(_call({"amount_aed": "$VAR_ABC123"}), _rule(), risk_score=0.5, now=T0)
        assert "Financial impact" not in req.summary.en and "الأثر المالي" not in req.summary.ar


# ── Persistence, ledger, events ──────────────────────────────────────────────
class TestEnqueueAndApprove:
    async def test_enqueue_persists_audits_and_emits(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session], events: list[OffPolicyEvent]
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        assert [r.id for r in await queue.pending()] == [req.id]
        with factory() as db:
            row = db.get(HitlApproval, req.id)
            assert row is not None and row.status == "pending" and row.approver_role == "finance_approver"
            assert ledger.verify_chain(db, trusted_signers=[SIGNER])[0]
        kinds = [k for k, _ in _audit(factory)]
        assert kinds == ["hitl_request"]
        assert [e.root.type for e in events] == ["hitl.paused"]

    async def test_approval_records_identity_rationale_server_time_and_audits(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session], clock: Clock, events: list[OffPolicyEvent]
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        clock.advance(42)
        recorded = await queue.decide(_approve(req.id))

        assert recorded.decision == "approved" and recorded.approver == "a.rahman@finance"
        assert recorded.decided_at == clock.now  # forged client clock (2000-01-01) was ignored
        assert (await queue.await_decision(req.id)).decision == "approved"
        assert await queue.pending() == []

        kinds = [k for k, _ in _audit(factory)]
        assert kinds == ["hitl_request", "hitl_decision"]
        payload = _audit(factory)[1][1]
        assert payload["approver"] == "a.rahman@finance" and "vendor master" in payload["justification"]
        assert payload["requestSha256"] == _audit(factory)[0][1]["requestSha256"]  # same request the human saw
        with factory() as db:
            assert ledger.verify_chain(db, trusted_signers=[SIGNER])[0]
        assert [e.root.type for e in events] == ["hitl.paused", "hitl.resolved"]
        assert [e.root.seq for e in events] == [0, 1]

    async def test_duplicate_request_id_is_rejected(self, queue: hg.SqlHitlQueue) -> None:
        req = _request(request_id="hitl_dup")
        await queue.enqueue(req)
        with pytest.raises(hg.HitlInvalidRequestError):
            await queue.enqueue(req)

    async def test_already_expired_request_is_not_queued(self, queue: hg.SqlHitlQueue, clock: Clock) -> None:
        req = _request()
        clock.advance(301)
        with pytest.raises(hg.HitlInvalidRequestError):
            await queue.enqueue(req)


class TestReplayAndRaces:
    async def test_second_decision_cannot_overwrite_the_first(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session]
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        await queue.decide(_approve(req.id, decision="denied"))
        with pytest.raises(hg.HitlAlreadyDecidedError):
            await queue.decide(_approve(req.id, "mallory@evil", decision="approved"))  # replay / flip attempt
        assert (await queue.await_decision(req.id)).decision == "denied"
        assert [k for k, _ in _audit(factory)].count("hitl_decision") == 1

    async def test_concurrent_approve_and_deny_exactly_one_wins(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session]
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        results = await asyncio.gather(
            queue.decide(_approve(req.id, "alice", decision="approved")),
            queue.decide(_approve(req.id, "bob", decision="denied")),
            queue.decide(_approve(req.id, "carol", decision="approved")),
            return_exceptions=True,
        )
        winners = [r for r in results if isinstance(r, HitlDecision)]
        losers = [r for r in results if isinstance(r, hg.HitlAlreadyDecidedError)]
        assert len(winners) == 1 and len(losers) == 2
        final = await queue.await_decision(req.id)
        assert (final.approver, final.decision) == (winners[0].approver, winners[0].decision)
        assert [k for k, _ in _audit(factory)].count("hitl_decision") == 1
        with factory() as db:
            assert ledger.verify_chain(db, trusted_signers=[SIGNER])[0]

    async def test_unknown_request_is_not_found(self, queue: hg.SqlHitlQueue) -> None:
        with pytest.raises(hg.HitlNotFoundError):
            await queue.decide(_approve("hitl_nope"))
        with pytest.raises(hg.HitlNotFoundError):
            await queue.await_decision("hitl_nope")


class TestFailClosedExpiry:
    async def test_await_decision_resolves_to_expired_when_nobody_decides(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session], clock: Clock, events: list[OffPolicyEvent]
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        waiter = asyncio.create_task(queue.await_decision(req.id))
        await asyncio.sleep(0.05)
        assert not waiter.done()  # still waiting inside the window
        clock.advance(301)
        decision = await asyncio.wait_for(waiter, timeout=2)
        assert decision.decision == "expired" and decision.approver == hg.SYSTEM_APPROVER
        assert await queue.status(req.id) == "expired"
        assert _audit(factory)[-1][1]["decision"] == "expired"
        assert events[-1].root.type == "hitl.resolved"

    async def test_late_approval_is_refused_and_recorded_as_denial(
        self, queue: hg.SqlHitlQueue, factory: sessionmaker[Session], clock: Clock
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        clock.advance(300)  # exactly at the deadline counts as expired
        with pytest.raises(hg.HitlExpiredError):
            await queue.decide(_approve(req.id))
        assert await queue.status(req.id) == "expired"
        assert (await queue.await_decision(req.id)).decision == "expired"
        assert _audit(factory)[-1][1]["approver"] == hg.SYSTEM_APPROVER  # the human's approval was NOT recorded
        with pytest.raises(hg.HitlExpiredError):  # an expired request keeps reporting *expired*, not a generic replay
            await queue.decide(_approve(req.id))
        assert issubclass(hg.HitlExpiredError, hg.HitlAlreadyDecidedError)

    async def test_pending_list_never_contains_overdue_requests(self, queue: hg.SqlHitlQueue, clock: Clock) -> None:
        req = _request()
        await queue.enqueue(req)
        clock.advance(1000)
        assert await queue.pending() == []
        assert await queue.status(req.id) == "expired"

    async def test_decision_just_inside_the_window_is_accepted(self, queue: hg.SqlHitlQueue, clock: Clock) -> None:
        req = _request()
        await queue.enqueue(req)
        clock.advance(299.9)
        assert (await queue.decide(_approve(req.id))).decision == "approved"

    async def test_decision_wakes_a_waiting_caller_promptly(self, factory: sessionmaker[Session], clock: Clock) -> None:
        slow = hg.SqlHitlQueue(factory, clock=clock, signer=SIGNER, poll_interval=30)  # polling alone would take 30 s
        req = _request()
        await slow.enqueue(req)
        waiter = asyncio.create_task(slow.await_decision(req.id))
        await asyncio.sleep(0.05)
        await slow.decide(_approve(req.id))
        assert (await asyncio.wait_for(waiter, timeout=2)).decision == "approved"


class TestHumanCannotForgeSystemOutcomes:
    @pytest.mark.parametrize(
        ("approver", "decision", "justification"),
        [
            ("alice", "expired", "x"),  # humans cannot submit 'expired'
            ("system:fail-closed-timeout", "approved", "x"),  # reserved namespace
            ("SYSTEM:anything", "approved", "x"),
            ("   ", "approved", "x"),  # blank identity
            ("alice", "approved", "   "),  # blank rationale
        ],
    )
    async def test_rejected_without_touching_state(
        self, queue: hg.SqlHitlQueue, approver: str, decision: str, justification: str
    ) -> None:
        req = _request()
        await queue.enqueue(req)
        bad = HitlDecision.model_validate(
            {
                "requestId": req.id,
                "decision": decision,
                "approver": approver,
                "justification": justification,
                "decidedAt": T0.isoformat(),
            }
        )
        with pytest.raises(hg.HitlInvalidDecisionError):
            await queue.decide(bad)
        assert await queue.status(req.id) == "pending"


class TestAuditAtomicity:
    async def test_ledger_failure_rolls_back_the_decision(self, factory: sessionmaker[Session], clock: Clock) -> None:
        good = hg.SqlHitlQueue(factory, clock=clock, signer=SIGNER, poll_interval=0.02)
        req = _request()
        await good.enqueue(req)

        class BrokenSigner(HmacSha256Signer):
            def sign(self, digest: bytes) -> bytes:
                raise RuntimeError("HSM unavailable")

        broken = hg.SqlHitlQueue(factory, clock=clock, signer=BrokenSigner(b"k" * 32), poll_interval=0.02)
        with pytest.raises(RuntimeError):
            await broken.decide(_approve(req.id))
        assert await good.status(req.id) == "pending"  # no approval without an audit record
        assert [k for k, _ in _audit(factory)] == ["hitl_request"]

    async def test_event_sink_failure_does_not_undo_a_recorded_decision(
        self, factory: sessionmaker[Session], clock: Clock
    ) -> None:
        def boom(_: OffPolicyEvent) -> None:
            raise RuntimeError("bus down")

        q = hg.SqlHitlQueue(factory, emit=boom, clock=clock, signer=SIGNER, poll_interval=0.02)
        req = _request()
        await q.enqueue(req)
        assert (await q.decide(_approve(req.id))).decision == "approved"
        assert await q.status(req.id) == "approved"


class TestAwaitHumanApproval:
    async def test_true_only_on_explicit_approval(self, queue: hg.SqlHitlQueue) -> None:
        req = _request()
        task = asyncio.create_task(hg.await_human_approval(queue, req))
        await asyncio.sleep(0.05)
        await queue.decide(_approve(req.id))
        assert await asyncio.wait_for(task, timeout=2) is True

    async def test_false_on_denial(self, queue: hg.SqlHitlQueue) -> None:
        req = _request()
        task = asyncio.create_task(hg.await_human_approval(queue, req))
        await asyncio.sleep(0.05)
        await queue.decide(_approve(req.id, decision="denied"))
        assert await asyncio.wait_for(task, timeout=2) is False

    async def test_false_on_timeout(self, queue: hg.SqlHitlQueue, clock: Clock) -> None:
        req = _request()
        task = asyncio.create_task(hg.await_human_approval(queue, req))
        await asyncio.sleep(0.05)
        clock.advance(301)
        assert await asyncio.wait_for(task, timeout=2) is False

    async def test_false_when_the_queue_itself_fails(self, factory: sessionmaker[Session]) -> None:
        def broken() -> Session:
            raise RuntimeError("database unreachable")

        q = hg.SqlHitlQueue(broken, signer=SIGNER)
        assert await hg.await_human_approval(q, _request()) is False


# ── HTTP layer ───────────────────────────────────────────────────────────────
@pytest.fixture
def client(queue: hg.SqlHitlQueue) -> Any:
    app = create_app(with_lifespan=False)
    app.dependency_overrides[get_hitl_queue] = lambda: queue
    return TestClient(app)


def _body(request_id: str, **kw: Any) -> dict[str, Any]:
    body = {
        "requestId": request_id,
        "decision": "approved",
        "approver": "a.rahman@finance",
        "justification": "Verified with vendor.",
        "decidedAt": T0.isoformat(),
    }
    body.update(kw)
    return body


class TestRoutes:
    def test_pending_lists_bilingual_requests(self, client: TestClient, queue: hg.SqlHitlQueue) -> None:
        req = _request()
        asyncio.run(queue.enqueue(req))
        r = client.get("/api/hitl/pending")
        assert r.status_code == 200
        item = r.json()[0]
        assert item["id"] == req.id and item["taintedArguments"] == ["/beneficiary_iban"]
        assert "AED 48,250.00" in item["summary"]["en"] and "تحذير" in item["summary"]["ar"]
        assert IBAN not in r.text

    def test_decision_happy_path_then_replay_is_409(self, client: TestClient, queue: hg.SqlHitlQueue) -> None:
        req = _request()
        asyncio.run(queue.enqueue(req))
        ok = client.post(f"/api/hitl/{req.id}/decision", json=_body(req.id))
        assert ok.status_code == 200 and ok.json()["decision"] == "approved"
        assert ok.json()["decidedAt"] != T0.isoformat()  # server stamped
        replay = client.post(f"/api/hitl/{req.id}/decision", json=_body(req.id, decision="denied"))
        assert replay.status_code == 409 and replay.json()["detail"]["error"] == "hitl_already_decided"
        assert client.get("/api/hitl/pending").json() == []

    def test_error_mapping(self, client: TestClient, queue: hg.SqlHitlQueue, clock: Clock) -> None:
        assert client.post("/api/hitl/hitl_x/decision", json=_body("hitl_other")).status_code == 400
        assert client.post("/api/hitl/hitl_x/decision", json=_body("hitl_x")).status_code == 404
        req = _request()
        asyncio.run(queue.enqueue(req))
        forged = client.post(f"/api/hitl/{req.id}/decision", json=_body(req.id, approver="system:x"))
        assert forged.status_code == 422
        clock.advance(301)
        late = client.post(f"/api/hitl/{req.id}/decision", json=_body(req.id))
        assert late.status_code == 410 and late.json()["detail"]["outcome"] == "denied"
        again = client.post(f"/api/hitl/{req.id}/decision", json=_body(req.id))  # expired stays expired: 410, not 409
        assert again.status_code == 410
