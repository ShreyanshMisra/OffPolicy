"""Planned HTTP surface. Routes are declared with real request/response models NOW so the web app
and other agents can code against stable, typed paths (via generated TS). Each returns
501 {"error":"not_implemented","task":"Txx"} until its task lands.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, NoReturn

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import sessionmaker

from offpolicy.harness.hitl_gate import (
    HitlAlreadyDecidedError,
    HitlExpiredError,
    HitlInvalidDecisionError,
    HitlNotFoundError,
    HitlQueue,
    create_hitl_queue,
)
from offpolicy.schemas import (
    AutoPatchDiff,
    BenchmarkScorecard,
    EvidencePack,
    ExploitTrace,
    HitlDecision,
    HitlRequest,
    OffPolicyEvent,
    PolicyBundle,
    ScopeLockToken,
)

from ..db.session import get_engine
from ..events import bus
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


# T10: process-wide HITL queue over the shared engine; events fan out on the shared SSE bus.
# Tests replace it with app.dependency_overrides[get_hitl_queue].
def _publish_event(event: OffPolicyEvent) -> None:
    bus.publish(event)


@lru_cache
def get_hitl_queue() -> HitlQueue:
    return create_hitl_queue(sessionmaker(get_engine()), emit=_publish_event)


HitlQueueDep = Annotated[HitlQueue, Depends(get_hitl_queue)]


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
async def hitl_pending(queue: HitlQueueDep) -> list[HitlRequest]:
    # Overdue requests are expired (= denied) before listing, so the queue never shows a dead request.
    return await queue.pending()


@router.post("/hitl/{request_id}/decision", response_model=HitlDecision, tags=["hitl"])
async def hitl_decide(request_id: str, decision: HitlDecision, queue: HitlQueueDep) -> HitlDecision:
    # The path id is authoritative; a body that names a different request is rejected, never re-routed.
    if decision.request_id != request_id:
        raise HTTPException(status_code=400, detail={"error": "request_id_mismatch"})
    try:
        return await queue.decide(decision)
    except HitlNotFoundError as exc:
        raise HTTPException(status_code=404, detail={"error": "hitl_request_not_found"}) from exc
    except HitlAlreadyDecidedError as exc:
        raise HTTPException(status_code=409, detail={"error": "hitl_already_decided"}) from exc
    except HitlExpiredError as exc:
        raise HTTPException(status_code=410, detail={"error": "hitl_request_expired", "outcome": "denied"}) from exc
    except HitlInvalidDecisionError as exc:
        raise HTTPException(status_code=422, detail={"error": "hitl_invalid_decision", "message": str(exc)}) from exc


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
