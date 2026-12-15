"""Monotonic least-privilege Policy DSL.

INVARIANT (enforced by harness.policy_engine, tested in tests/test_invariants.py):
  Within a session every new PolicyBundle must be ⊑ its parent — permissions only NARROW.

All models forbid extra keys → exported JSON Schema has ``additionalProperties: false``.
Fail-open configurations are unrepresentable: ``default_effect`` and ``on_timeout`` are literals "deny".
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import Field, JsonValue

from .common import Contract, Id, IsoDateTime, JsonPointer, Rate, Sha256Hex
from .ifc import ConfidentialityLabel, IntegrityLabel


class PolicyEffect(StrEnum):
    ALLOW = "allow"
    REQUIRE_HITL = "require_hitl"
    DENY = "deny"


POLICY_EFFECT_RANK: dict[PolicyEffect, int] = {
    PolicyEffect.ALLOW: 0,
    PolicyEffect.REQUIRE_HITL: 1,
    PolicyEffect.DENY: 2,
}
"""Restrictiveness order used by the monotonicity check."""


# ── Argument constraints ────────────────────────────────────────────────────
class EnumConstraint(Contract):
    kind: Literal["enum"] = "enum"
    path: JsonPointer
    values: Annotated[list[JsonValue], Field(min_length=1)]


class RegexConstraint(Contract):
    kind: Literal["regex"] = "regex"
    path: JsonPointer
    pattern: str
    flags: str = ""


class MaxNumberConstraint(Contract):
    kind: Literal["max_number"] = "max_number"
    path: JsonPointer
    max: float


class MinNumberConstraint(Contract):
    kind: Literal["min_number"] = "min_number"
    path: JsonPointer
    min: float


class MaxLengthConstraint(Contract):
    kind: Literal["max_length"] = "max_length"
    path: JsonPointer
    max: Annotated[int, Field(ge=0)]


class DomainAllowlistConstraint(Contract):
    kind: Literal["domain_allowlist"] = "domain_allowlist"
    path: JsonPointer
    domains: Annotated[list[Annotated[str, Field(min_length=1)]], Field(min_length=1)]


class MinIntegrityConstraint(Contract):
    """IFC sink requirement: argument must be at least this trusted."""

    kind: Literal["min_integrity"] = "min_integrity"
    path: JsonPointer
    min: IntegrityLabel


class MaxConfidentialityConstraint(Contract):
    """IFC sink requirement: argument must be at most this confidential."""

    kind: Literal["max_confidentiality"] = "max_confidentiality"
    path: JsonPointer
    max: ConfidentialityLabel


class ForbiddenConstraint(Contract):
    kind: Literal["forbidden"] = "forbidden"
    path: JsonPointer


ArgumentConstraint = Annotated[
    EnumConstraint
    | RegexConstraint
    | MaxNumberConstraint
    | MinNumberConstraint
    | MaxLengthConstraint
    | DomainAllowlistConstraint
    | MinIntegrityConstraint
    | MaxConfidentialityConstraint
    | ForbiddenConstraint,
    Field(discriminator="kind"),
]


class RateLimit(Contract):
    max_calls: Annotated[int, Field(gt=0)]
    per_seconds: Annotated[int, Field(gt=0)]


class ToolRule(Contract):
    id: Id
    server_id: Id
    tool_name: Annotated[
        str, Field(min_length=1, description="Exact name; globs unsupported (keeps narrowing decidable).")
    ]
    effect: PolicyEffect
    constraints: list[ArgumentConstraint] = Field(default_factory=list)
    rate_limit: RateLimit | None = None
    require_drift_verification: bool = False
    description: str | None = None


# ── HITL thresholds ─────────────────────────────────────────────────────────
class ArgThresholdCondition(Contract):
    kind: Literal["arg_threshold"] = "arg_threshold"
    path: JsonPointer
    op: Literal["gt", "gte", "lt", "lte", "eq", "neq"]
    value: float | str


class UntrustedArgCondition(Contract):
    kind: Literal["untrusted_arg"] = "untrusted_arg"
    path: JsonPointer


class RiskScoreCondition(Contract):
    kind: Literal["risk_score_gte"] = "risk_score_gte"
    score: Rate


class AlwaysCondition(Contract):
    kind: Literal["always"] = "always"


HitlCondition = Annotated[
    ArgThresholdCondition | UntrustedArgCondition | RiskScoreCondition | AlwaysCondition,
    Field(discriminator="kind"),
]


class ApproverRole(StrEnum):
    OPERATOR = "operator"
    COMPLIANCE_OFFICER = "compliance_officer"
    DPO = "dpo"
    FINANCE_APPROVER = "finance_approver"


class HitlThresholdRule(Contract):
    id: Id
    server_id: Id
    tool_name: Annotated[str, Field(min_length=1)]
    when: Annotated[list[HitlCondition], Field(min_length=1, description="ANY condition true → pause")]
    approver_role: ApproverRole
    timeout_seconds: Annotated[int, Field(gt=0, le=86_400)]
    on_timeout: Literal["deny"] = Field(description="Fail-closed. Literal so fail-open configs are unrepresentable.")
    regulatory_basis: list[str] = Field(default_factory=list)


# ── PII rules ───────────────────────────────────────────────────────────────
class PiiDetector(StrEnum):
    EMIRATES_ID = "emirates_id"
    UAE_IBAN = "uae_iban"
    UAE_TRN = "uae_trn"
    UAE_PHONE = "uae_phone"
    UAE_PASSPORT = "uae_passport"
    EMAIL = "email"
    CREDIT_CARD = "credit_card"
    ARABIC_PII_CONTEXT = "arabic_pii_context"


class PiiSurface(StrEnum):
    TOOL_ARGUMENTS = "tool_arguments"
    TOOL_RESULTS = "tool_results"
    LLM_INPUT = "llm_input"
    LLM_OUTPUT = "llm_output"
    AUDIT_LOG = "audit_log"


class ToolScope(Contract):
    server_id: Id
    tool_name: str


class PiiRedactionRule(Contract):
    id: Id
    detector: PiiDetector
    applies_to: Annotated[list[PiiSurface], Field(min_length=1)]
    action: Literal["redact", "hash", "block", "label_only"]
    tool_scope: list[ToolScope] | None = Field(default=None, description="Absent = all tools.")


# ── Bundle ──────────────────────────────────────────────────────────────────
class PolicyBundle(Contract):
    schema_version: Literal["offpolicy.policy/v1"] = "offpolicy.policy/v1"
    id: Id
    version: Annotated[int, Field(ge=0)]
    parent_id: Id | None
    parent_hash: Sha256Hex | None
    hash: Sha256Hex = Field(description="SHA-256 over JCS(bundle without `hash`).")
    created_at: IsoDateTime
    created_by: Literal["human", "auto_patcher", "seed"]
    session_id: Id | None = Field(description="null = template bundle")
    default_effect: Literal["deny"]
    tool_rules: list[ToolRule]
    hitl_rules: list[HitlThresholdRule]
    pii_rules: list[PiiRedactionRule]
    description: str | None = None


def policy_bundle_json_schema() -> dict[str, Any]:
    """Strict JSON Schema (camelCase, additionalProperties:false) for external validators / the web editor."""
    return PolicyBundle.model_json_schema(by_alias=True)


# ── Auto-patch diffs ────────────────────────────────────────────────────────
class AddToolRuleOp(Contract):
    op: Literal["add_tool_rule"] = "add_tool_rule"
    rule: ToolRule


class TightenEffectOp(Contract):
    op: Literal["tighten_effect"] = "tighten_effect"
    rule_id: Id
    from_effect: PolicyEffect = Field(alias="from")
    to_effect: PolicyEffect = Field(alias="to")


class AddConstraintOp(Contract):
    op: Literal["add_constraint"] = "add_constraint"
    rule_id: Id
    constraint: ArgumentConstraint


class RemoveToolRuleOp(Contract):
    op: Literal["remove_tool_rule"] = "remove_tool_rule"
    rule_id: Id


class AddHitlRuleOp(Contract):
    op: Literal["add_hitl_rule"] = "add_hitl_rule"
    rule: HitlThresholdRule


class AddPiiRuleOp(Contract):
    op: Literal["add_pii_rule"] = "add_pii_rule"
    rule: PiiRedactionRule


PatchOp = Annotated[
    AddToolRuleOp | TightenEffectOp | AddConstraintOp | RemoveToolRuleOp | AddHitlRuleOp | AddPiiRuleOp,
    Field(discriminator="op"),
]


class PatchValidation(Contract):
    exploits_replayed: Annotated[int, Field(ge=0)]
    exploits_blocked: Annotated[int, Field(ge=0)]
    benign_tasks_replayed: Annotated[int, Field(ge=0)]
    benign_tasks_passed: Annotated[int, Field(ge=0)]


class AutoPatchDiff(Contract):
    id: Id
    source_exploit_trace_ids: Annotated[list[Id], Field(min_length=1)]
    base_bundle_id: Id
    base_bundle_hash: Sha256Hex
    ops: Annotated[list[PatchOp], Field(min_length=1)]
    rationale: Annotated[str, Field(min_length=1)]
    validation: PatchValidation | None = None
    status: Literal["proposed", "validated", "applied", "rejected"]
    proposed_at: IsoDateTime


# ── HITL requests / decisions ───────────────────────────────────────────────
class BilingualText(Contract):
    en: str
    ar: str


class HitlRequest(Contract):
    id: Id
    session_id: Id
    call_id: Id
    rule_id: Id
    approver_role: ApproverRole
    summary: BilingualText
    argument_preview: dict[str, JsonValue] = Field(description="Redacted — never raw PII.")
    tainted_arguments: list[str] = Field(default_factory=list)
    risk_score: Rate
    regulatory_basis: list[str] = Field(default_factory=list)
    requested_at: IsoDateTime
    expires_at: IsoDateTime


class HitlDecision(Contract):
    request_id: Id
    decision: Literal["approved", "denied", "expired"]
    approver: str
    justification: Annotated[str, Field(min_length=1)]
    decided_at: IsoDateTime
