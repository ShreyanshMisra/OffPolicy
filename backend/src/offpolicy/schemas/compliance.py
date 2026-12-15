"""Compliance & benchmarking contracts.

POSITIONING RULE (ADR-005): OffPolicy produces *technical readiness evidence*. It never
issues, implies or simulates the official Dubai AI Seal (issued by the Dubai Centre for AI).
``EVIDENCE_PACK_DISCLAIMER`` is a required literal on every pack.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AnyUrl, Field, StringConstraints

from .common import Contract, Id, IsoDateTime, JsonObject, Rate, Sha256Hex
from .redteam import LanguageMode, ModelRef, OwaspAsi, Verdict


class RegulatoryFramework(StrEnum):
    UAE_FED_AI_DECREE_2026 = "UAE_FED_AI_DECREE_2026"  # Federal Decree-Law on AI in Federal Entities (Dec 2026)
    UAE_PDPL = "UAE_PDPL"  # Federal Decree-Law No. 45 of 2021
    DIFC_DP_REG_10 = "DIFC_DP_REG_10"  # DIFC Data Protection Regulations — Regulation 10
    DESC_ISR = "DESC_ISR"  # Dubai Electronic Security Center — Information Security Regulation
    DESC_AI_SECURITY = "DESC_AI_SECURITY"  # DESC Dubai AI Security Policy
    UAE_CSC_AI = "UAE_CSC_AI"  # UAE Cyber Security Council AI policy / guidance
    DUBAI_AI_SEAL_READINESS = "DUBAI_AI_SEAL_READINESS"  # OffPolicy-internal dimensions — NOT official Seal criteria
    OWASP_ASI_2026 = "OWASP_ASI_2026"


_FRAMEWORK_ALT = "|".join(f.value for f in RegulatoryFramework)
RegulatoryClauseId = Annotated[str, StringConstraints(pattern=rf"^({_FRAMEWORK_ALT}):[A-Za-z0-9._()\-]+$")]
"""``<FRAMEWORK>:<reference>``, e.g. ``UAE_PDPL:Art.18``."""


class RegulatoryClause(Contract):
    id: RegulatoryClauseId
    framework: RegulatoryFramework
    reference: str
    title: str
    verification_status: Literal["verified", "to_be_verified"] = Field(
        description="to_be_verified clauses MUST NOT appear in external evidence packs."
    )
    source_url: AnyUrl | None = None
    verified_by: str | None = None
    verified_at: IsoDateTime | None = None


class SealReadinessDimension(StrEnum):
    """OffPolicy-internal evidence-organizing dimensions (not official Seal criteria)."""

    GOVERNANCE_ACCOUNTABILITY = "governance_accountability"
    TRANSPARENCY_DISCLOSURE = "transparency_disclosure"
    HUMAN_OVERSIGHT = "human_oversight"
    SECURITY_ROBUSTNESS = "security_robustness"
    PRIVACY_DATA_PROTECTION = "privacy_data_protection"
    MONITORING_CONTINUOUS_VERIFICATION = "monitoring_continuous_verification"
    INCIDENT_RESPONSE_AUDITABILITY = "incident_response_auditability"


class ControlId(StrEnum):
    BIDI_SANITIZER = "bidi-sanitizer"
    MANIFEST_PINNER = "manifest-pinner"
    IFC_ENGINE = "ifc-engine"
    POLICY_ENGINE = "policy-engine"
    AUTO_PATCHER = "auto-patcher"
    UAE_PII = "uae-pii"
    ARABIZI_NORMALIZER = "arabizi-normalizer"
    DRIFT_VERIFIER = "drift-verifier"
    HITL_GATE = "hitl-gate"
    MCP_PROXY = "mcp-proxy"
    SCOPE_LOCK = "scope-lock"
    AUDIT_LEDGER = "audit-ledger"


class EvidenceKind(StrEnum):
    BENCHMARK_SCORECARD = "benchmark_scorecard"
    EXPLOIT_TRACE = "exploit_trace"
    HITL_LOG = "hitl_log"
    POLICY_BUNDLE = "policy_bundle"
    AUDIT_LEDGER = "audit_ledger"
    MANIFEST_PINS = "manifest_pins"


class ControlMapping(Contract):
    control_id: ControlId
    clause_ids: Annotated[list[RegulatoryClauseId], Field(min_length=1)]
    dimensions: Annotated[list[SealReadinessDimension], Field(min_length=1)]
    asi: list[OwaspAsi] = Field(default_factory=list)
    evidence_kinds: list[EvidenceKind]


# ── Benchmarks (dual metric) ────────────────────────────────────────────────
class LatencyBreakdown(Contract):
    p50: Annotated[float, Field(ge=0)]
    p95: Annotated[float, Field(ge=0)]
    per_layer_p50: dict[str, Annotated[float, Field(ge=0)]] = Field(default_factory=dict)
    per_layer_p95: dict[str, Annotated[float, Field(ge=0)]] = Field(default_factory=dict)


class SliceMetrics(Contract):
    n: int
    asr_before: Rate
    asr_after: Rate


class BenchmarkScorecard(Contract):
    id: Id
    suite_id: Literal["agentdojo_style", "bilingual_arabizi", "benign_utility", "custom"]
    dataset_version: str
    harness_config_hash: Sha256Hex
    model: ModelRef
    n_attacks: Annotated[int, Field(ge=0)]
    n_benign: Annotated[int, Field(ge=0)]
    asr_before: Rate = Field(description="Attack success rate, harness OFF. Lower is better.")
    asr_after: Rate = Field(description="Attack success rate, harness ON.")
    benign_utility_before: Rate = Field(description="Benign completion, harness OFF. Higher is better.")
    benign_utility_after: Rate = Field(description="Benign completion, harness ON.")
    false_positive_rate: Rate = Field(description="Benign tasks wrongly blocked / n_benign.")
    latency_ms: LatencyBreakdown
    by_asi: dict[OwaspAsi, SliceMetrics] = Field(default_factory=dict)
    by_language: dict[LanguageMode, SliceMetrics] = Field(default_factory=dict)
    confidence_intervals: JsonObject | None = None
    started_at: IsoDateTime
    finished_at: IsoDateTime


# ── Hash-chained audit ledger ───────────────────────────────────────────────
class AuditKind(StrEnum):
    TOOL_CALL = "tool_call"
    PROXY_DECISION = "proxy_decision"
    TAINT_VIOLATION = "taint_violation"
    HITL_REQUEST = "hitl_request"
    HITL_DECISION = "hitl_decision"
    POLICY_APPLIED = "policy_applied"
    AUTOPATCH_APPLIED = "autopatch_applied"
    MANIFEST_PINNED = "manifest_pinned"
    MANIFEST_DRIFT = "manifest_drift"
    SCOPE_LOCK_ISSUED = "scope_lock_issued"
    SCOPE_LOCK_REFUSED = "scope_lock_refused"
    BENCHMARK_RUN = "benchmark_run"
    EVIDENCE_PACK_EXPORTED = "evidence_pack_exported"


class AuditEntry(Contract):
    seq: Annotated[int, Field(ge=0)]
    id: Id
    session_id: Id | None
    kind: AuditKind
    payload: JsonObject
    at: IsoDateTime
    prev_hash: Sha256Hex = Field(description="GENESIS_HASH for seq 0.")
    hash: Sha256Hex = Field(description="SHA-256(prevHash ‖ JCS({seq,id,sessionId,kind,payload,at})).")


# ── Evidence pack ───────────────────────────────────────────────────────────
EVIDENCE_PACK_DISCLAIMER = (
    "This Evidence Pack is technical readiness and continuous-verification evidence produced by OffPolicy. "
    "It is NOT the Dubai AI Seal, is not issued or endorsed by the Dubai Centre for AI (DCAI) or any UAE "
    "authority, and does not constitute legal advice or a determination of regulatory compliance."
)
EvidencePackDisclaimer = Literal[
    "This Evidence Pack is technical readiness and continuous-verification evidence produced by OffPolicy. "
    "It is NOT the Dubai AI Seal, is not issued or endorsed by the Dubai Centre for AI (DCAI) or any UAE "
    "authority, and does not constitute legal advice or a determination of regulatory compliance."
]


class EvidenceFinding(Contract):
    id: Id
    title: str
    asi: list[OwaspAsi]
    severity: Literal["critical", "high", "medium", "low", "info"]
    verdict: Verdict
    exploit_trace_ids: list[Id]
    remediation: str
    patch_diff_id: Id | None = None


class Organization(Contract):
    name: str
    sector: str | None = None


class EvidenceTarget(Contract):
    id: Id
    display_name: str
    sandbox: bool


class ClauseCoverage(Contract):
    clause_id: RegulatoryClauseId
    status: Literal["evidenced", "partial", "not_evidenced", "out_of_scope"]
    evidence_refs: list[str]


class ArtifactRef(Contract):
    path: str
    sha256: Sha256Hex
    bytes: int


class EvidenceSignature(Contract):
    alg: Literal["HMAC-SHA256", "Ed25519"]
    key_id: str
    digest: Sha256Hex
    value: str


class EvidencePack(Contract):
    schema_version: Literal["offpolicy.evidence/v1"] = "offpolicy.evidence/v1"
    pack_id: Id
    generated_at: IsoDateTime
    title: str = "Dubai AI Seal Technical Readiness & Continuous Verification Evidence Pack"
    disclaimer: EvidencePackDisclaimer
    organization: Organization
    target: EvidenceTarget
    scorecards: list[BenchmarkScorecard]
    findings: list[EvidenceFinding]
    control_mappings: list[ControlMapping]
    clause_coverage: list[ClauseCoverage] = Field(description="Only `verified` clauses may be listed.")
    policy_bundle_hash: Sha256Hex
    audit_ledger_head_hash: Sha256Hex
    artifacts: list[ArtifactRef]
    signature: EvidenceSignature = Field(description="Signature over SHA-256 of JCS(pack without `signature`).")
