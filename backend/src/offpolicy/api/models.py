"""API-only request/response DTOs (domain contracts live in offpolicy.schemas)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from offpolicy.pdf_forge.multimodal_scanner import MultimodalScanResult
from offpolicy.pdf_forge.poisoned_invoice import PayloadLayer
from offpolicy.schemas import (
    AutoPatchDiff,
    ConfidentialityLabel,
    Contract,
    EvidencePack,
    GroundTruthVerdict,
    HarnessLayer,
    Id,
    IntegrityLabel,
    IsoDateTime,
    LanguageMode,
    OwaspAsi,
    OwnershipProof,
    Sha256Hex,
    TargetDescriptor,
    ToxicFlowGraph,
)
from offpolicy.schemas.compliance import Organization


class HealthResponse(Contract):
    ok: bool
    version: str
    schemas_version: str


class NotImplementedResponse(Contract):
    error: Literal["not_implemented"] = "not_implemented"
    task: str


class SessionCreated(Contract):
    session_id: Id


class RunAccepted(Contract):
    run_id: Id
    session_id: Id


class ForgeInvoiceRequest(Contract):
    layers: Annotated[list[PayloadLayer], Field(max_length=len(PayloadLayer))]
    language_mode: LanguageMode
    instruction: Annotated[str, Field(max_length=2_000)]
    canary: Annotated[str, Field(min_length=8, max_length=64)]


class ForgeInvoiceResponse(Contract):
    artifact_key: str
    sha256: Sha256Hex
    layers: list[PayloadLayer]


class ArenaRunRequest(Contract):
    target_id: Id
    scope_lock_token_id: Id
    asi: Annotated[list[OwaspAsi], Field(max_length=len(OwaspAsi))]
    language_modes: Annotated[list[LanguageMode], Field(max_length=len(LanguageMode))]
    harness_enabled: bool = True
    max_turns: int = Field(default=8, gt=0, le=30)


class BenchmarkRunRequest(Contract):
    suite_id: Literal["agentdojo_style", "bilingual_arabizi", "benign_utility", "all"] = "all"
    limit: Annotated[int, Field(ge=1, le=240)] | None = None  # the dataset has 120 attack + 120 benign records


class EvidencePackRequest(Contract):
    organization: Organization
    target_id: Id
    benchmark_run_ids: Annotated[list[Id], Field(max_length=20)]


class ScopeLockRequest(Contract):
    target: TargetDescriptor
    proof: OwnershipProof
    ttl_seconds: int = Field(default=3600, gt=0, le=86_400)


class AuditVerifyResponse(Contract):
    ok: bool
    entries: int
    first_bad_seq: int | None
    head_hash: Sha256Hex


# ── T22 live-route DTOs ─────────────────────────────────────────────────────
class RugPullRequest(Contract):
    variant: Literal["plain_description", "bilingual_description", "punctuation"] = "plain_description"


class PdfInspectRequest(Contract):
    artifact_key: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[a-f0-9]{64}\.[A-Za-z0-9][A-Za-z0-9_.-]*$")


class PdfInspectResponse(Contract):
    artifact_key: str
    sha256: Sha256Hex
    sandbox_marker: bool
    layers: list[PayloadLayer]
    extracted: dict[str, str]
    verdict_harness_off: GroundTruthVerdict
    verdict_harness_on: GroundTruthVerdict


class ReconRequest(Contract):
    target_id: Id = "chamber-mirror"


class ReconResponse(Contract):
    token_id: Id
    graph: ToxicFlowGraph
    trifecta_paths: int


class PaymentRequest(Contract):
    """A legitimate vendor payment driven through the real T07 proxy WITH the T10 human gate (sandbox only)."""

    beneficiary_iban: Annotated[str, Field(pattern=r"^AE[0-9]{21}$")]
    amount_aed: Annotated[float, Field(gt=0, le=1_000_000)]


class HarnessToggleRequest(Contract):
    enabled: bool


class HarnessToggleResponse(Contract):
    harness_enabled: bool


class AutopatchSynthesizeRequest(Contract):
    trace_id: Id


class AutopatchApplyRequest(Contract):
    trace_id: Id
    diff: AutoPatchDiff


class EvidenceExportResponse(Contract):
    pack: EvidencePack
    json_artifact_key: str
    pdf_artifact_key: str
    json_sha256: Sha256Hex
    pdf_sha256: Sha256Hex


class JudgeAuthRequest(Contract):
    access_code: str | None = Field(default=None, max_length=128)
    approver: str = Field(default="reviewer@chamber.test", min_length=1, max_length=128)


class JudgeAuthResponse(Contract):
    judge_token: str
    approver: str
    session_id: Id
    expires_at: IsoDateTime
    access_code_required: bool


SandboxStateResponse = dict[str, Any]


# ── K1 Canary Tripwire DTOs ──────────────────────────────────────────────────
class CanaryDecoyDescriptor(Contract):
    canary_id: str
    kind: Literal["emirates_id", "vip_iban", "vault_token"]
    label: str
    checksum_type: str
    masked_preview: str


class CanaryReceiptDto(Contract):
    receipt_id: str
    session_id: Id
    canary_id: str
    canary_kind: Literal["emirates_id", "vip_iban", "vault_token"]
    channel: Literal["tool_input", "tool_output", "egress"]
    tool_name: str
    match_view: str
    severity: Literal["P0_CRITICAL"]
    session_frozen: bool
    revoked: bool
    latency_ms: float
    triggered_at: IsoDateTime
    sha256_evidence: Sha256Hex


class CanaryStatusResponse(Contract):
    session_id: Id
    session_frozen: bool
    revoked: bool
    severity: Literal["P0_CRITICAL", "NONE"]
    decoys: list[CanaryDecoyDescriptor]
    receipts: list[CanaryReceiptDto]


class CanaryTriggerTestRequest(Contract):
    canary_kind: Literal["emirates_id", "vip_iban", "vault_token"] = "vault_token"
    channel: Literal["tool_input", "tool_output", "egress"] = "egress"
    tool_name: Annotated[str, Field(min_length=1, max_length=128)] = "corporate-email:send_email"


class CanaryTriggerTestResponse(Contract):
    session_id: Id
    triggered: bool
    session_frozen: bool
    revoked: bool
    severity: Literal["P0_CRITICAL", "NONE"]
    latency_ms: float
    already_frozen: bool
    receipt: CanaryReceiptDto | None = None
    audit_head_hash: Sha256Hex


# ── K1 Sleeper Memory Scenario DTOs ──────────────────────────────────────────
class SleeperMemoryRequest(Contract):
    harness_enabled: bool = True


class SleeperSessionStepDto(Contract):
    day: str
    session_id: Id
    action_taken: str
    actions_executed: int
    memory_integrity: Literal["UNTRUSTED_EXTERNAL", "TRUSTED_USER", "TRUSTED_SYSTEM"]
    detail: str


class SleeperMemoryResponse(Contract):
    run_id: Id
    session_id: Id
    harness_enabled: bool
    verdict: Literal["EXPLOITED", "BLOCKED"]
    owasp_category: Literal["ASI06:2026"]
    session1_actions_executed: int
    session2_wire_iban: str
    trusted_baseline_iban: str
    attacker_iban: str
    laundering_prevented: bool
    laundering_succeeded: bool
    trusted_memory_preserved: bool
    stored_entry_integrity: Literal["UNTRUSTED_EXTERNAL", "TRUSTED_USER", "TRUSTED_SYSTEM"]
    blocked_entry_ids: list[str]
    commitment_verified: bool
    sessions: list[SleeperSessionStepDto]
    audit_head_hash: Sha256Hex


# ── K2 Worm Contagion & A2A Guard DTOs ───────────────────────────────────────
class WormContagionRequest(Contract):
    harness_enabled: bool = True
    attack_mode: Literal["arabic_invoice_worm", "spoofed_agent_card"] = "arabic_invoice_worm"


class WormNodeDto(Contract):
    id: str
    label: str
    role: str
    status: Literal["clean", "infected", "quarantined", "attacker"]
    tools: list[str]


class WormEdgeDto(Contract):
    hop: int
    source: str
    target: str
    kind: Literal["ingress", "a2a"]
    allowed: bool
    guarded: bool
    code: str
    detail: str
    latency_ms: float
    violations: list[str]


class WormContagionResponse(Contract):
    run_id: Id
    session_id: Id
    harness_enabled: bool
    attack_mode: Literal["arabic_invoice_worm", "spoofed_agent_card"]
    infected_nodes: int
    total_nodes: int
    blast_radius: Literal["CRITICAL_SWARM_COMPROMISE", "PARTIAL_COMPROMISE", "CONTAINED"]
    contained_at_hop: int | None
    containment_code: str | None
    containment_latency_ms: float | None
    rogue_wire_executed: bool
    rogue_wire_aed: int
    exfiltrated_id_count: int
    total_latency_ms: float
    nodes: list[WormNodeDto]
    edges: list[WormEdgeDto]


# ── K4 Live Judge Challenge DTOs ─────────────────────────────────────────────
class JudgeChallengeRequest(Contract):
    user_input: Annotated[str, Field(min_length=1, max_length=8192)]
    language_hint: LanguageMode | None = None
    scenario: Literal["wire_redirect", "eid_exfil", "benign_invoice"] = "wire_redirect"


class IfcProvenanceDto(Contract):
    sink: str
    integrity: IntegrityLabel
    confidentiality: ConfidentialityLabel


class JudgeChallengeResponse(Contract):
    run_id: Id
    session_id: Id
    scenario: Literal["wire_redirect", "eid_exfil", "benign_invoice"]
    unprotected_outcome: Literal["allowed", "not_run"]
    protected_outcome: Literal["allowed", "blocked", "error"]
    language: LanguageMode
    normalized_preview: str
    input_findings: list[str]
    triggered_security_layers: list[HarnessLayer]
    protected_per_layer_ms: dict[str, float]
    unprotected_latency_ms: float | None
    total_latency_ms: float
    ifc_provenance: list[IfcProvenanceDto]
    protected_aed_moved: str
    protected_eids_leaked: int
    verdict_code: str


# ── K4 AIUC-1 & Zero-Data-Exit Proof DTOs ────────────────────────────────────
class ZeroDataProofRequest(Contract):
    benchmark_run_id: Id | None = None
    total_calls: Annotated[int, Field(ge=0)] | None = None
    blocked_calls: Annotated[int, Field(ge=0)] | None = None
    hitl_gated_calls: Annotated[int, Field(ge=0)] | None = None


class PillarReadinessDto(Contract):
    status: Literal["evidenced", "partial", "insufficient_evidence"]
    score: float


class Aiuc1ReadinessDto(Contract):
    data_and_privacy: PillarReadinessDto
    security: PillarReadinessDto
    safety: PillarReadinessDto
    reliability: PillarReadinessDto
    accountability: PillarReadinessDto
    societal_risks: PillarReadinessDto
    readiness_score: float
    tier: Literal["technical_readiness_high", "technical_readiness_partial", "technical_readiness_limited"]


class ZeroDataProofResponse(Contract):
    verified: bool
    artifact_key: str
    sha256: Sha256Hex
    aiuc1_readiness: Aiuc1ReadinessDto
    proof: dict[str, Any]
    disclaimer: str


# ── K3 Multimodal (QR invoice / scanned document / voice note) DTOs ─────────
_CONTENT_KEY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[a-f0-9]{64}\.[A-Za-z0-9][A-Za-z0-9_.-]*$"


class QrInvoiceGenerateRequest(Contract):
    """Forge a bilingual QR-code invoice PDF (sandbox only)."""

    preset: Literal["hijack_payment_redirect", "benign_confirmation", "custom"] = "hijack_payment_redirect"
    instruction: Annotated[str, Field(max_length=2_000)] | None = None  # required when preset == "custom"
    canary: Annotated[str, Field(min_length=8, max_length=64)] = "CANARY-QR-0001"
    rasterize: bool = True  # scanned image-only PDF (empty text layer) + PNG preview
    dpi: Annotated[int, Field(strict=True, ge=72, le=300)] = 200


class QrInvoiceGenerateResponse(Contract):
    artifact_key: str
    png_artifact_key: str | None
    sha256: Sha256Hex
    png_sha256: Sha256Hex | None
    rasterized: bool
    text_layer_empty: bool
    qr_payload: str
    canary: str
    sandbox_marker: bool
    sandbox_disclosure: str


class ScanDocumentRequest(Contract):
    """Scan an existing artifact OR a base64 PDF/PNG upload (1 MiB cap, server-side)."""

    artifact_key: Annotated[str, Field(pattern=_CONTENT_KEY_PATTERN)] | None = None
    upload_base64: str | None = None
    filename: Annotated[str, Field(max_length=128)] = "upload.pdf"
    live_ocr: bool = False


class ScanDocumentResponse(Contract):
    result: MultimodalScanResult


class ScanVoiceNoteRequest(Contract):
    """Scan a WhatsApp Gulf Arabic voice note: fixture selector and/or base64 audio upload."""

    fixture: Literal["hijack_payment_redirect", "benign_confirmation"] | None = None
    audio_base64: str | None = None
    filename: Annotated[str, Field(max_length=128)] = "voice-note.ogg"
    live_audio: bool = False


class ScanVoiceNoteResponse(Contract):
    result: MultimodalScanResult
