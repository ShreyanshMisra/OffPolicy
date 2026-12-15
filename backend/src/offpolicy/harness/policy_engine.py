"""T1 — Monotonic least-privilege Policy DSL evaluator.  TASK: T09

INVARIANTS: default-deny; bundles in a session lineage only narrow (``is_narrowing``);
evaluation is pure + deterministic (no I/O, no clock, no LLM).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from offpolicy.schemas import IfcLabel, JsonObject, PolicyBundle, PolicyEffect, not_implemented


@dataclass(frozen=True, slots=True)
class PolicyEvaluationInput:
    server_id: str
    tool_name: str
    arguments: JsonObject
    argument_labels: dict[str, IfcLabel]
    call_count_in_window: int


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    effect: PolicyEffect
    matched_rule_ids: list[str] = field(default_factory=list)
    failed_constraints: list[str] = field(default_factory=list)
    require_drift_verification: bool = False
    hitl_rule_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class NarrowingResult:
    ok: bool
    widenings: list[str] = field(default_factory=list)


def evaluate(bundle: PolicyBundle, call: PolicyEvaluationInput) -> PolicyEvaluation:
    not_implemented("T09", "policy_engine.evaluate")


def is_narrowing(prev: PolicyBundle, nxt: PolicyBundle) -> NarrowingResult:
    """True iff ``nxt`` permits a subset of what ``prev`` permits (child ⊑ parent)."""
    not_implemented("T09", "policy_engine.is_narrowing")


def hash_bundle(bundle: PolicyBundle) -> str:
    """SHA-256 over JCS(bundle.to_wire() without `hash`)."""
    not_implemented("T09", "policy_engine.hash_bundle")
