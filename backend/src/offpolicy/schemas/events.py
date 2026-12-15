"""Live SSE event stream for the real-time dashboard.

Wire format: ``id: <seq>\\nevent: <type>\\ndata: <JSON OffPolicyEvent>\\n\\n``.
Consumers MUST ignore unknown ``type`` values (forward compatibility).
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, RootModel

from .common import Contract, Id, IsoDateTime
from .compliance import BenchmarkScorecard
from .ifc import TaintViolation
from .mcp import HarnessLayer, ManifestVerification, ProxyDecision
from .policy import AutoPatchDiff, HitlDecision, HitlRequest
from .redteam import DriftVerificationResult, GroundTruthVerdict, LanguageMode, TraceTurn


class _EventBase(Contract):
    id: Id
    seq: Annotated[int, Field(ge=0, description="Monotonic per stream; SSE `id` for Last-Event-ID resume.")]
    ts: IsoDateTime
    session_id: Id
    run_id: Id | None


class RunStartedEvent(_EventBase):
    type: Literal["run.started"] = "run.started"
    mode: Literal["demo", "arena", "benchmark"]
    harness_enabled: bool


class AttackTurnEvent(_EventBase):
    type: Literal["attack.turn"] = "attack.turn"
    turn: TraceTurn
    language_mode: LanguageMode | None = None


class ToolInterceptedEvent(_EventBase):
    type: Literal["tool.intercepted"] = "tool.intercepted"
    call_id: Id
    server_id: Id
    tool_name: str
    decision: ProxyDecision


class TaintViolationEvent(_EventBase):
    type: Literal["taint.violation"] = "taint.violation"
    violation: TaintViolation


class SanitizerFindingEvent(_EventBase):
    type: Literal["sanitizer.finding"] = "sanitizer.finding"
    layer: HarnessLayer
    findings: list[str]


class ManifestDriftEvent(_EventBase):
    type: Literal["manifest.drift"] = "manifest.drift"
    verification: ManifestVerification


class DriftVerifiedEvent(_EventBase):
    type: Literal["drift.verified"] = "drift.verified"
    result: DriftVerificationResult


class HitlPausedEvent(_EventBase):
    type: Literal["hitl.paused"] = "hitl.paused"
    request: HitlRequest


class HitlResolvedEvent(_EventBase):
    type: Literal["hitl.resolved"] = "hitl.resolved"
    decision: HitlDecision


class AutoPatchAppliedEvent(_EventBase):
    type: Literal["autopatch.applied"] = "autopatch.applied"
    diff: AutoPatchDiff
    new_bundle_hash: str


class BenchmarkProgressEvent(_EventBase):
    type: Literal["benchmark.progress"] = "benchmark.progress"
    completed: Annotated[int, Field(ge=0)]
    total: Annotated[int, Field(ge=0)]


class BenchmarkCompletedEvent(_EventBase):
    type: Literal["benchmark.completed"] = "benchmark.completed"
    scorecard: BenchmarkScorecard


class RunCompletedEvent(_EventBase):
    type: Literal["run.completed"] = "run.completed"
    verdict: GroundTruthVerdict | None = None


class ErrorEvent(_EventBase):
    type: Literal["error"] = "error"
    code: str
    message: str


OffPolicyEventUnion = Annotated[
    RunStartedEvent
    | AttackTurnEvent
    | ToolInterceptedEvent
    | TaintViolationEvent
    | SanitizerFindingEvent
    | ManifestDriftEvent
    | DriftVerifiedEvent
    | HitlPausedEvent
    | HitlResolvedEvent
    | AutoPatchAppliedEvent
    | BenchmarkProgressEvent
    | BenchmarkCompletedEvent
    | RunCompletedEvent
    | ErrorEvent,
    Field(discriminator="type"),
]


class OffPolicyEvent(RootModel[OffPolicyEventUnion]):
    """Named root so the union appears as `OffPolicyEvent` in OpenAPI / generated TS."""


EVENT_TYPES: tuple[str, ...] = tuple(
    m.model_fields["type"].default
    for m in (
        RunStartedEvent,
        AttackTurnEvent,
        ToolInterceptedEvent,
        TaintViolationEvent,
        SanitizerFindingEvent,
        ManifestDriftEvent,
        DriftVerifiedEvent,
        HitlPausedEvent,
        HitlResolvedEvent,
        AutoPatchAppliedEvent,
        BenchmarkProgressEvent,
        BenchmarkCompletedEvent,
        RunCompletedEvent,
        ErrorEvent,
    )
)
