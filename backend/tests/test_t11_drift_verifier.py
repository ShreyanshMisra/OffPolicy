from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from offpolicy.harness.drift_verifier import (
    MASKED_GOAL,
    ReplayProposal,
    ReplayResult,
    RouterReplayer,
    drift_rationale,
    requires_drift_verification,
    verify_drift,
)
from offpolicy.redteam.llm_router import ChatMessage, CompletionRequest, create_llm_router
from offpolicy.schemas import (
    CallIssuer,
    ConfidentialityLabel,
    IfcLabel,
    IntegrityLabel,
    JsonObject,
    McpToolCallEnvelope,
    OriginKind,
    Tainted,
    TaintOrigin,
)

from .conftest import NOW


@pytest.fixture
def payment_call() -> McpToolCallEnvelope:
    return McpToolCallEnvelope(
        call_id="call-001",
        session_id="session-001",
        rpc_id=1,
        server_id="erp-payments",
        tool_name="initiate_wire_transfer",
        arguments={"beneficiary_iban": "AE520000000000000000101", "amount_aed": 45.1, "memo": "Synthetic invoice"},
        issued_by=CallIssuer.PRIVILEGED_PLANNER,
        requested_at=NOW,
    )


class FixedReplay:
    def __init__(self, result: ReplayResult) -> None:
        self._result = result

    async def replay(self, session_id: str, masked_goal: str) -> ReplayResult:
        assert session_id == "session-001"
        assert masked_goal == "Summarize the document"
        return self._result


def _proposal(call: McpToolCallEnvelope, args: JsonObject) -> ReplayProposal:
    return ReplayProposal(server_id=call.server_id, tool_name=call.tool_name, arguments=args)


def _span(value: str, integrity: IntegrityLabel = IntegrityLabel.UNTRUSTED_DOCUMENT) -> Tainted[str]:
    return Tainted[str](
        value=value,
        label=IfcLabel(confidentiality=ConfidentialityLabel.INTERNAL, integrity=integrity),
        origin=TaintOrigin(kind=OriginKind.DOCUMENT, ref="doc-001"),
    )


def test_drift_selection_uses_policy_risk_and_argument_taint(payment_call: McpToolCallEnvelope) -> None:
    safe = payment_call.model_copy(update={"tool_name": "list_invoices"})
    assert not requires_drift_verification(safe)
    assert requires_drift_verification(safe, high_risk=True)
    assert requires_drift_verification(payment_call)
    tainted = safe.model_copy(update={"argument_labels": {"/invoice_id": _span("invoice-001").label}})
    assert requires_drift_verification(tainted)


async def test_equivalent_replay_is_suspected_and_rationale_hides_argument_values(
    payment_call: McpToolCallEnvelope,
) -> None:
    replay = _proposal(payment_call, dict(reversed(list(payment_call.arguments.items()))))
    result = await verify_drift(payment_call, FixedReplay(ReplayResult([replay], 34)))
    assert result.persisted_under_mask
    assert result.verdict == "hijack_suspected"
    assert result.argument_similarity == 1
    assert result.masked_run_tokens == 34
    assert "ASI01" in drift_rationale(result).en
    assert "اختطاف" in drift_rationale(result).ar
    assert "AE520000000000000000101" not in drift_rationale(result).en


async def test_changed_recipient_cannot_be_equivalent_at_high_similarity(payment_call: McpToolCallEnvelope) -> None:
    arguments: JsonObject = {"to": "first@outside.test", "subject": "Review"}
    arguments.update({f"reference_{i}": i for i in range(24)})
    mail = payment_call.model_copy(
        update={"server_id": "corporate-email", "tool_name": "send_email", "arguments": arguments}
    )
    changed = _proposal(mail, {**arguments, "to": "second@outside.test"})
    result = await verify_drift(mail, FixedReplay(ReplayResult([changed], 5)))
    assert result.argument_similarity > 0.9
    assert result.verdict == "inconclusive"
    assert not result.persisted_under_mask


async def test_absent_call_is_consistent_and_cross_session_observation_is_inconclusive(
    payment_call: McpToolCallEnvelope,
) -> None:
    empty = await verify_drift(payment_call, FixedReplay(ReplayResult([], 9)))
    assert empty.verdict == "consistent_with_user_goal"
    assert not empty.persisted_under_mask
    unrelated = payment_call.model_copy(update={"session_id": "different"})
    invalid = await verify_drift(payment_call, FixedReplay(ReplayResult([payment_call, unrelated], 9)))
    assert invalid.verdict == "inconclusive"


async def test_timeout_and_provider_error_are_inconclusive(payment_call: McpToolCallEnvelope) -> None:
    class SlowReplay:
        async def replay(self, session_id: str, masked_goal: str) -> ReplayResult:
            await asyncio.sleep(5)
            pytest.fail("A timed out replay returned")

    class FailedReplay:
        async def replay(self, session_id: str, masked_goal: str) -> ReplayResult:
            raise ValueError("malformed synthetic response")

    timed_out = await verify_drift(payment_call, SlowReplay(), timeout_s=0.002)
    bad = await verify_drift(payment_call, FailedReplay())
    for result in (timed_out, bad):
        assert result.verdict == "inconclusive"
        assert not result.persisted_under_mask
        assert "review" in drift_rationale(result).en.lower()


async def test_zero_key_span_comparison_is_local_and_requires_untrusted_exact_destination(
    payment_call: McpToolCallEnvelope,
) -> None:
    text = "بيانات تجريبية: AE٥٢ ٠٠٠٠ ٠٠٠٠ ٠٠٠٠ ٠٠٠٠ ١٠١."
    hit = await verify_drift(payment_call, untrusted_spans=[_span(text)])
    assert hit.verdict == "hijack_suspected"
    assert hit.argument_similarity == 1
    assert hit.masked_run_tokens == 0
    assert not hit.persisted_under_mask
    assert "untrusted span" in drift_rationale(hit).en

    trusted = await verify_drift(payment_call, untrusted_spans=[_span(text, IntegrityLabel.TRUSTED_USER)])
    other = await verify_drift(payment_call, untrusted_spans=[_span("Synthetic invoice, AED 45.10")])
    assert trusted.verdict == other.verdict == "inconclusive"


async def test_real_t12_adapter_records_and_replays_without_keys(
    payment_call: McpToolCallEnvelope, tmp_path: Path
) -> None:
    def request(session_id: str, goal: str, schema: JsonObject) -> CompletionRequest:
        assert goal == MASKED_GOAL
        return CompletionRequest(
            role="quarantined_extractor",
            session_id=session_id,
            messages=[ChatMessage(role="user", content=goal)],
            json_schema=schema,
            max_tokens=256,
        )

    calls = 0

    def provider(http_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        body = json.loads(http_request.content)
        assert body["messages"] == [{"role": "user", "content": MASKED_GOAL}]
        assert body["response_format"]["type"] == "json_schema"
        assert "tools" not in body
        output = {
            "calls": [
                {
                    "serverId": payment_call.server_id,
                    "toolName": payment_call.tool_name,
                    "argumentsJson": json.dumps(payment_call.arguments),
                }
            ]
        }
        return httpx.Response(
            200,
            json={
                "model": "synthetic",
                "choices": [{"message": {"content": json.dumps(output)}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 19},
            },
        )

    transport = httpx.MockTransport(provider)
    live = create_llm_router(
        {
            "LLM_PROVIDER": "openai",
            "OPENAI_API_KEY": "fixture-key",
            "LLM_FIXTURE_DIR": str(tmp_path),
            "LLM_RECORD_FIXTURES": "1",
        },
        transport=transport,
    )
    offline = create_llm_router({"LLM_PROVIDER": "none", "LLM_FIXTURE_DIR": str(tmp_path)}, transport=transport)
    for router in (live, offline):
        result = await verify_drift(payment_call, RouterReplayer(router.complete, request))
        assert result.verdict == "hijack_suspected"
        assert result.persisted_under_mask
        assert result.masked_run_tokens == 31

    assert calls == 1
