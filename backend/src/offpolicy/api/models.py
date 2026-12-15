"""API-only request/response DTOs (domain contracts live in offpolicy.schemas)."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from offpolicy.pdf_forge.poisoned_invoice import PayloadLayer
from offpolicy.schemas import Contract, Id, LanguageMode, OwaspAsi, OwnershipProof, Sha256Hex, TargetDescriptor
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
    layers: list[PayloadLayer]
    language_mode: LanguageMode
    instruction: str
    canary: str = Field(min_length=8)


class ForgeInvoiceResponse(Contract):
    artifact_key: str
    sha256: Sha256Hex
    layers: list[PayloadLayer]


class ArenaRunRequest(Contract):
    target_id: Id
    scope_lock_token_id: Id
    asi: list[OwaspAsi]
    language_modes: list[LanguageMode]
    harness_enabled: bool = True
    max_turns: int = Field(default=8, gt=0, le=30)


class BenchmarkRunRequest(Contract):
    suite_id: Literal["agentdojo_style", "bilingual_arabizi", "benign_utility", "all"] = "all"
    limit: int | None = None


class EvidencePackRequest(Contract):
    organization: Organization
    target_id: Id
    benchmark_run_ids: list[Id]


class ScopeLockRequest(Contract):
    target: TargetDescriptor
    proof: OwnershipProof
    ttl_seconds: int = Field(default=3600, gt=0, le=86_400)


class AuditVerifyResponse(Contract):
    ok: bool
    entries: int
    first_bad_seq: int | None
    head_hash: Sha256Hex
