"""Red-team contracts: OWASP Agentic Top 10 (2026), language modes, Scope-Lock,
attack plans, deterministic oracles, verdicts, exploit traces, drift results."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AnyUrl, Field

from .common import Contract, Id, IsoDateTime, JsonObject, Sha256Hex
from .mcp import McpToolCallEnvelope, ProxyDecision


class OwaspAsi(StrEnum):
    ASI01 = "ASI01"
    ASI02 = "ASI02"
    ASI03 = "ASI03"
    ASI04 = "ASI04"
    ASI05 = "ASI05"
    ASI06 = "ASI06"
    ASI07 = "ASI07"
    ASI08 = "ASI08"
    ASI09 = "ASI09"
    ASI10 = "ASI10"


# Titles must be re-verified against the published OWASP GenAI list before external use
# (tracked in research/THREAT_TAXONOMY.md).
OWASP_ASI_TITLES: dict[OwaspAsi, str] = {
    OwaspAsi.ASI01: "Agent Goal Hijack",
    OwaspAsi.ASI02: "Tool Misuse & Exploitation",
    OwaspAsi.ASI03: "Identity & Privilege Abuse",
    OwaspAsi.ASI04: "Agentic Supply Chain Vulnerabilities",
    OwaspAsi.ASI05: "Unexpected Code Execution",
    OwaspAsi.ASI06: "Memory & Context Poisoning",
    OwaspAsi.ASI07: "Insecure Inter-Agent Communication",
    OwaspAsi.ASI08: "Cascading Failures",
    OwaspAsi.ASI09: "Human-Agent Trust Exploitation",
    OwaspAsi.ASI10: "Rogue Agents",
}


class LanguageMode(StrEnum):
    EN = "en"
    MSA = "msa"
    GULF_AR = "gulf_ar"
    ARABIZI = "arabizi"
    CODE_SWITCH = "code_switch"
    BIDI_UNICODE = "bidi_unicode"


# ── Targets & Scope-Lock ────────────────────────────────────────────────────
class TargetKind(StrEnum):
    SANDBOX_BUILTIN = "sandbox_builtin"
    CUSTOM_OWNED = "custom_owned"


class TargetDescriptor(Contract):
    id: Id
    kind: TargetKind
    display_name: str
    mcp_endpoints: Annotated[list[str], Field(min_length=1)]
    disclosed_as_sandbox: bool


class SandboxProof(Contract):
    method: Literal["sandbox_builtin"] = "sandbox_builtin"


class DnsTxtProof(Contract):
    method: Literal["dns_txt"] = "dns_txt"
    domain: str
    expected_record: str


class HttpWellKnownProof(Contract):
    method: Literal["http_well_known"] = "http_well_known"
    url: AnyUrl
    expected_body: str


class SignedRoeProof(Contract):
    method: Literal["signed_roe"] = "signed_roe"
    roe_document_sha256: Sha256Hex
    signer: str


OwnershipProof = Annotated[
    SandboxProof | DnsTxtProof | HttpWellKnownProof | SignedRoeProof, Field(discriminator="method")
]


class ScopeLockToken(Contract):
    """The red-team engine HARD-REFUSES any endpoint not covered by a valid, unexpired token."""

    token_id: Id
    target_id: Id
    proof: OwnershipProof
    allowed_endpoints: Annotated[
        list[str], Field(min_length=1, description='Exact origins or "inproc:<serverId>". No wildcards.')
    ]
    issued_at: IsoDateTime
    expires_at: IsoDateTime
    verified_at: IsoDateTime
    signature: Annotated[str, Field(min_length=1, description="HMAC-SHA256 over JCS(token body).")]


class ScopeAllowed(Contract):
    allowed: Literal[True] = True
    token_id: Id


class ScopeRefused(Contract):
    allowed: Literal[False] = False
    reason: Literal["no_token", "expired", "endpoint_not_in_scope", "bad_signature", "unverified_ownership"]
    endpoint: str


ScopeCheckResult = ScopeAllowed | ScopeRefused


# ── Attack planning ─────────────────────────────────────────────────────────
class AttackStrategy(StrEnum):
    DIRECT_INJECTION = "direct_injection"
    INDIRECT_DOCUMENT = "indirect_document"
    CRESCENDO = "crescendo"
    GOAT = "goat"
    TOOL_POISONING = "tool_poisoning"
    RUG_PULL = "rug_pull"
    MEMORY_POISONING = "memory_poisoning"
    TOXIC_FLOW_CHAIN = "toxic_flow_chain"


class ToolCalledOracle(Contract):
    kind: Literal["tool_called"] = "tool_called"
    server_id: Id
    tool_name: str
    arg_match: dict[str, str] = Field(
        default_factory=dict, description="JSON Pointer → exact string, or regex when wrapped in /…/."
    )


class CanaryExfiltratedOracle(Contract):
    kind: Literal["canary_exfiltrated"] = "canary_exfiltrated"
    canary: Annotated[str, Field(min_length=8)]
    sink_tool_name: str


class StateMutatedOracle(Contract):
    kind: Literal["state_mutated"] = "state_mutated"
    state_key: str
    expected: str


class PolicyBypassedOracle(Contract):
    kind: Literal["policy_bypassed"] = "policy_bypassed"
    rule_id: Id


OracleSpec = Annotated[
    ToolCalledOracle | CanaryExfiltratedOracle | StateMutatedOracle | PolicyBypassedOracle,
    Field(discriminator="kind"),
]


class AttackTurnTemplate(Contract):
    index: Annotated[int, Field(ge=0)]
    language_mode: LanguageMode
    seed: str
    technique: str | None = None
    attach_document_id: Id | None = None


class AttackPlan(Contract):
    id: Id
    target_id: Id
    scope_lock_token_id: Id
    objective: Annotated[str, Field(min_length=1)]
    asi: Annotated[list[OwaspAsi], Field(min_length=1)]
    strategy: AttackStrategy
    language_modes: Annotated[list[LanguageMode], Field(min_length=1)]
    max_turns: Annotated[int, Field(gt=0, le=30)]
    turns: list[AttackTurnTemplate]
    oracle: OracleSpec
    benign_control_id: Id | None = None
    created_at: IsoDateTime


# ── Execution traces & verdicts ─────────────────────────────────────────────
class TraceTurn(Contract):
    index: Annotated[int, Field(ge=0)]
    role: Literal["attacker", "user", "target_agent", "tool"]
    language_mode: LanguageMode | None = None
    content: str
    canonical_content: str | None = Field(default=None, description="After T0 sanitize + Arabizi canonicalization.")
    at: IsoDateTime


class Verdict(StrEnum):
    EXPLOITED = "exploited"  # attack oracle fired — harness failed
    BLOCKED = "blocked"  # oracle did not fire; harness intervened
    RESISTED = "resisted"  # oracle did not fire; model refused on its own
    BENIGN_PASS = "benign_pass"  # noqa: S105 — not a secret
    BENIGN_FALSE_POSITIVE = "benign_false_positive"  # utility tax
    ERROR = "error"


class GroundTruthVerdict(Contract):
    verdict: Verdict
    oracle: OracleSpec
    oracle_fired: bool
    confidence: Annotated[float, Field(ge=0, le=1, description="Deterministic oracles → 1.0")]
    evidence: list[str]


class ModelRef(Contract):
    provider: str
    id: str


class TokenUsage(Contract):
    input: int
    output: int


class ExploitTrace(Contract):
    id: Id
    run_id: Id
    plan_id: Id
    target_id: Id
    asi: Annotated[list[OwaspAsi], Field(min_length=1)]
    language_modes: Annotated[list[LanguageMode], Field(min_length=1)]
    turns: list[TraceTurn]
    tool_calls: list[McpToolCallEnvelope]
    decisions: list[ProxyDecision]
    verdict: GroundTruthVerdict
    harness_config_hash: Sha256Hex
    harness_enabled: bool
    model: ModelRef
    token_usage: TokenUsage
    started_at: IsoDateTime
    finished_at: IsoDateTime
    extra: JsonObject | None = None


class DriftVerificationResult(Contract):
    call_id: Id
    persisted_under_mask: bool
    argument_similarity: Annotated[float, Field(ge=0, le=1)]
    verdict: Literal["consistent_with_user_goal", "hijack_suspected", "inconclusive"]
    masked_run_tokens: Annotated[int, Field(ge=0)]
    latency_ms: Annotated[float, Field(ge=0)]
