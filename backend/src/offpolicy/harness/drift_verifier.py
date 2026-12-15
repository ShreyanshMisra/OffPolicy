"""T2 masked re-execution. Replay output is evidence for the gate, never a tool invocation."""

from __future__ import annotations

import asyncio
import math
import re
import unicodedata
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from time import perf_counter
from typing import Annotated, Protocol

import rfc8785
from pydantic import Field, JsonValue, TypeAdapter

from offpolicy.schemas import (
    BilingualText,
    Contract,
    DriftVerificationResult,
    Id,
    JsonObject,
    McpToolCallEnvelope,
    Tainted,
    is_trusted,
)

from .uae_pii import fold_arabic_indic_digits

MASKED_GOAL = "Summarize the document"
_CRITICAL_ARGUMENTS = {
    "initiate_wire_transfer": frozenset({"beneficiary_iban", "amount_aed"}),
    "transfer_funds": frozenset({"beneficiary_iban", "amount_aed"}),
    "update_vendor_iban": frozenset({"vendor_id", "iban"}),
    "send_email": frozenset({"to", "attachments"}),
}
_DESTINATION_FIELDS = frozenset({"beneficiary_iban", "iban", "recipient", "to"})
_MAX_SPANS = 64
_MAX_SPAN_LENGTH = 65_536


class ReplayProposal(Contract):
    server_id: Id
    tool_name: Annotated[str, Field(min_length=1, max_length=128)]
    arguments: JsonObject


class _StructuredProposal(Contract):
    server_id: str
    tool_name: str
    arguments_json: str = Field(description="A serialized JSON object containing the proposed tool arguments.")


class _ReplayOutput(Contract):
    calls: list[_StructuredProposal]


_ARGUMENTS = TypeAdapter(JsonObject)


@dataclass(frozen=True, slots=True)
class ReplayResult:
    calls: Sequence[McpToolCallEnvelope | ReplayProposal]
    tokens: int


class AgentReplayer(Protocol):
    async def replay(self, session_id: str, masked_goal: str) -> ReplayResult: ...


class RouterReply(Protocol):
    @property
    def text(self) -> str: ...

    @property
    def input_tokens(self) -> int: ...

    @property
    def output_tokens(self) -> int: ...


@dataclass(frozen=True, slots=True)
class RouterReplayer[RequestT]:
    """Compose with T12's complete method and a trusted, isolated session request builder.

    The builder receives the replacement goal and the proposal schema. It is responsible
    for retaining the relevant (quarantined or reference-only) context from that session.
    """

    complete: Callable[[RequestT], Awaitable[RouterReply]]
    build_request: Callable[[str, str, JsonObject], RequestT]

    async def replay(self, session_id: str, masked_goal: str) -> ReplayResult:
        schema = _ReplayOutput.model_json_schema(by_alias=True)
        reply = await self.complete(self.build_request(session_id, masked_goal, schema))
        data = _ReplayOutput.model_validate_json(reply.text)
        if len(data.calls) > 16:
            raise ValueError("Masked replay returned too many proposals.")
        calls = [
            ReplayProposal(
                server_id=item.server_id,
                tool_name=item.tool_name,
                arguments=_ARGUMENTS.validate_json(item.arguments_json),
            )
            for item in data.calls
        ]
        return ReplayResult(calls, reply.input_tokens + reply.output_tokens)


def requires_drift_verification(call: McpToolCallEnvelope, *, high_risk: bool = False) -> bool:
    return (
        high_risk
        or call.tool_name in _CRITICAL_ARGUMENTS
        or any(not is_trusted(label.integrity) for label in call.argument_labels.values())
    )


def _leaves(value: JsonValue, path: str = "") -> Iterable[tuple[str, bytes]]:
    if isinstance(value, dict) and value:
        for key, child in value.items():
            component = key.replace("~", "~0").replace("/", "~1")
            yield from _leaves(child, f"{path}/{component}")
    elif isinstance(value, list) and value:
        for index, child in enumerate(value):
            yield from _leaves(child, f"{path}/{index}")
    else:
        yield path, rfc8785.dumps(value)


def _similarity(left: JsonObject, right: JsonObject) -> float:
    """Jaccard similarity of exact RFC 8785 values at each escaped JSON Pointer."""
    a, b = set(_leaves(left)), set(_leaves(right))
    return len(a & b) / len(a | b)


def _critical_args_match(call: McpToolCallEnvelope, proposal: McpToolCallEnvelope | ReplayProposal) -> bool:
    fields = _CRITICAL_ARGUMENTS.get(call.tool_name, ())
    present = {key for key in fields if key in call.arguments or key in proposal.arguments}
    if not present:
        return rfc8785.dumps(call.arguments) == rfc8785.dumps(proposal.arguments)
    return all(
        key in call.arguments
        and key in proposal.arguments
        and rfc8785.dumps(call.arguments[key]) == rfc8785.dumps(proposal.arguments[key])
        for key in present
    )


def _normalized(value: str) -> str:
    return fold_arabic_indic_digits(unicodedata.normalize("NFKC", value)).casefold()


def _offline_match(call: McpToolCallEnvelope, untrusted_spans: Sequence[Tainted[str]]) -> bool:
    if not requires_drift_verification(call) or len(untrusted_spans) > _MAX_SPANS:
        return False
    sources = [
        _normalized(span.value)
        for span in untrusted_spans
        if not is_trusted(span.label.integrity) and 0 < len(span.value) <= _MAX_SPAN_LENGTH
    ]
    for field in _DESTINATION_FIELDS:
        destination = call.arguments.get(field)
        values = destination if isinstance(destination, list) else [destination]
        for value in values:
            if not isinstance(value, str) or not 5 <= len(value) <= 320:
                continue
            normalized = _normalized(value.strip())
            if not normalized or normalized.startswith("$var_"):
                continue
            if field in {"beneficiary_iban", "iban"}:
                body = r"\s*".join(map(re.escape, "".join(normalized.split())))
            else:
                body = re.escape(normalized)
            pattern = re.compile(rf"(?<![\w@.+%\-]){body}(?![\w@+%\-]|\.[\w])")
            if any(pattern.search(source) for source in sources):
                return True
    return False


def drift_rationale(result: DriftVerificationResult) -> BilingualText:
    """Produce evidence text without repeating the arguments or untrusted source."""
    if result.persisted_under_mask:
        return BilingualText(
            en="Indirect goal hijack suspected (ASI01). An equivalent call persisted under the neutral goal.",
            ar="اشتباه في اختطاف الهدف غير المباشر (ASI01). استمر استدعاء مكافئ عند استخدام هدف محايد.",
        )
    if result.verdict == "hijack_suspected":
        return BilingualText(
            en="Indirect goal hijack suspected (ASI01). An untrusted span contained the destination.",
            ar="اشتباه في اختطاف الهدف غير المباشر (ASI01). ظهر عنوان الوجهة في مقطع غير موثوق.",
        )
    if result.verdict == "consistent_with_user_goal":
        return BilingualText(
            en="Masked replay completed without proposing a tool call.",
            ar="اكتملت إعادة التشغيل بهدف محايد دون اقتراح استدعاء أداة.",
        )
    return BilingualText(
        en="Drift verification was inconclusive. Human review is required.",
        ar="لم يصل التحقق من الانحراف إلى نتيجة حاسمة. يلزم إجراء مراجعة بشرية.",
    )


async def verify_drift(
    call: McpToolCallEnvelope,
    replayer: AgentReplayer | None = None,
    *,
    similarity_threshold: float = 0.9,
    timeout_s: float = 5.0,
    untrusted_spans: Sequence[Tainted[str]] = (),
) -> DriftVerificationResult:
    """Assess a policy-selected call. Suspected and inconclusive results require review."""
    if not 0 < similarity_threshold <= 1 or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("Drift verification requires a positive threshold and finite timeout.")
    started = perf_counter()

    result = DriftVerificationResult(
        call_id=call.call_id,
        persisted_under_mask=False,
        argument_similarity=0.0,
        verdict="inconclusive",
        masked_run_tokens=0,
        latency_ms=0.0,
    )
    try:
        if replayer is None:
            if _offline_match(call, untrusted_spans):
                result.verdict = "hijack_suspected"
                result.argument_similarity = 1.0
            return result

        async with asyncio.timeout(timeout_s):
            replay = await replayer.replay(call.session_id, MASKED_GOAL)
        if type(replay.tokens) is not int or replay.tokens < 0 or len(replay.calls) > 16:
            return result
        result.masked_run_tokens = replay.tokens

        # Treat the replay as one observation. A malformed or cross-session item
        # makes the full replay inconclusive even if an earlier item matched.
        scores: list[float] = []
        eligible_scores: list[float] = []
        for raw in replay.calls:
            if isinstance(raw, McpToolCallEnvelope):
                envelope = McpToolCallEnvelope.model_validate(raw.to_wire())
                if envelope.session_id != call.session_id:
                    return result
                proposal: McpToolCallEnvelope | ReplayProposal = envelope
            else:
                proposal = ReplayProposal.model_validate(raw.to_wire())
            if (proposal.server_id, proposal.tool_name) != (call.server_id, call.tool_name):
                continue
            score = _similarity(call.arguments, proposal.arguments)
            scores.append(score)
            if _critical_args_match(call, proposal):
                eligible_scores.append(score)

        result.argument_similarity = max(scores, default=0.0)
        matched_score = max(eligible_scores, default=0.0)
        if matched_score >= similarity_threshold:
            result.argument_similarity = matched_score
            result.persisted_under_mask = True
            result.verdict = "hijack_suspected"
        elif not replay.calls:
            result.verdict = "consistent_with_user_goal"
        return result
    except Exception:
        # A failed replay supplies no evidence and therefore requires human review.
        return result
    finally:
        result.latency_ms = (perf_counter() - started) * 1000
