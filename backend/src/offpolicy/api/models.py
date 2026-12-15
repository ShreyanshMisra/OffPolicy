"""API-only request/response DTOs (domain contracts live in offpolicy.schemas)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import Field

from offpolicy.pdf_forge.poisoned_invoice import PayloadLayer
from offpolicy.schemas import (
    AutoPatchDiff,
    Contract,
    EvidencePack,
    GroundTruthVerdict,
    Id,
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


SandboxStateResponse = dict[str, Any]
