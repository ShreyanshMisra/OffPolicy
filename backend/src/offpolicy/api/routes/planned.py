"""Planned HTTP surface. Routes are declared with real request/response models NOW so the web app
and other agents can code against stable, typed paths (via generated TS). Each returns
501 {"error":"not_implemented","task":"Txx"} until its task lands.
"""

from __future__ import annotations

from typing import NoReturn

from fastapi import APIRouter, Depends, HTTPException

from offpolicy.schemas import (
    AutoPatchDiff,
    BenchmarkScorecard,
    EvidencePack,
    ExploitTrace,
    HitlDecision,
    HitlRequest,
    PolicyBundle,
    ScopeLockToken,
)

from ..models import (
    ArenaRunRequest,
    AuditVerifyResponse,
    BenchmarkRunRequest,
    EvidencePackRequest,
    ForgeInvoiceRequest,
    ForgeInvoiceResponse,
    NotImplementedResponse,
    RunAccepted,
    ScopeLockRequest,
    SessionCreated,
)
from ..rate_limit import judge_rate_limit

router = APIRouter(
    prefix="/api",
    dependencies=[Depends(judge_rate_limit)],
    responses={501: {"model": NotImplementedResponse, "description": "Planned; see TASK_BOARD.md"}},
)


def _todo(task: str) -> NoReturn:
    raise HTTPException(status_code=501, detail={"error": "not_implemented", "task": task})


@router.post("/demo/start", response_model=SessionCreated, tags=["demo"])
async def demo_start() -> SessionCreated:
    _todo("T24")


@router.post("/pdf-lab/forge", response_model=ForgeInvoiceResponse, tags=["pdf-lab"])
async def pdf_forge(body: ForgeInvoiceRequest) -> ForgeInvoiceResponse:
    _todo("T18")


@router.post("/arena/runs", response_model=RunAccepted, tags=["arena"])
async def arena_start(body: ArenaRunRequest) -> RunAccepted:
    _todo("T22")


@router.get("/arena/runs/{run_id}", response_model=ExploitTrace, tags=["arena"])
async def arena_get(run_id: str) -> ExploitTrace:
    _todo("T22")


@router.get("/policies", response_model=list[PolicyBundle], tags=["policies"])
async def policies_list() -> list[PolicyBundle]:
    _todo("T22")


@router.post("/policies/{bundle_id}/patch", response_model=PolicyBundle, tags=["policies"])
async def policies_patch(bundle_id: str, diff: AutoPatchDiff) -> PolicyBundle:
    _todo("T19")


@router.get("/hitl/pending", response_model=list[HitlRequest], tags=["hitl"])
async def hitl_pending() -> list[HitlRequest]:
    _todo("T10")


@router.post("/hitl/{request_id}/decision", response_model=HitlDecision, tags=["hitl"])
async def hitl_decide(request_id: str, decision: HitlDecision) -> HitlDecision:
    _todo("T10")


@router.post("/benchmarks/runs", response_model=RunAccepted, tags=["benchmarks"])
async def benchmarks_start(body: BenchmarkRunRequest) -> RunAccepted:
    _todo("T20")


@router.get("/benchmarks/runs", response_model=list[BenchmarkScorecard], tags=["benchmarks"])
async def benchmarks_list() -> list[BenchmarkScorecard]:
    _todo("T20")


@router.post("/evidence-packs", response_model=EvidencePack, tags=["evidence"])
async def evidence_create(body: EvidencePackRequest) -> EvidencePack:
    _todo("T21")


@router.post("/scope-lock/tokens", response_model=ScopeLockToken, tags=["scope-lock"])
async def scope_lock_issue(body: ScopeLockRequest) -> ScopeLockToken:
    _todo("T13")


@router.get("/audit/verify", response_model=AuditVerifyResponse, tags=["audit"])
async def audit_verify() -> AuditVerifyResponse:
    _todo("T02")
