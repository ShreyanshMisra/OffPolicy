from __future__ import annotations

from collections import defaultdict
from collections.abc import AsyncIterator

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import StreamingResponse

from offpolicy import __version__
from offpolicy.schemas import SCHEMAS_VERSION

from ..events import bus, format_sse
from ..models import HealthResponse
from ..rate_limit import SESSION_ID_RE, client_key

MAX_SSE_STREAMS_PER_IP = 10
_open_streams: defaultdict[str, int] = defaultdict(int)

router = APIRouter()


@router.get("/healthz", response_model=HealthResponse, tags=["system"])
async def healthz() -> HealthResponse:
    return HealthResponse(ok=True, version=__version__, schemas_version=SCHEMAS_VERSION)


@router.get(
    "/api/sessions/{session_id}/events",
    tags=["events"],
    response_class=StreamingResponse,
    responses={
        200: {
            "description": "Server-Sent Events; each `data:` line is an OffPolicyEvent (camelCase JSON).",
            "content": {"text/event-stream": {"schema": {"$ref": "#/components/schemas/OffPolicyEvent"}}},
        }
    },
)
async def session_events(
    session_id: str, request: Request, last_event_id: int = Header(default=-1, alias="last-event-id")
) -> StreamingResponse:
    if SESSION_ID_RE.fullmatch(session_id) is None:
        raise HTTPException(400, detail={"error": "invalid_session_id"})
    ip = client_key(request)
    if _open_streams[ip] >= MAX_SSE_STREAMS_PER_IP:  # this route sits outside the rate-limited router
        raise HTTPException(429, detail={"error": "too_many_streams", "limit": MAX_SSE_STREAMS_PER_IP})

    async def stream() -> AsyncIterator[str]:
        _open_streams[ip] += 1
        try:
            yield ": connected\n\n"
            async for ev in bus.subscribe(session_id, after_seq=last_event_id):
                if await request.is_disconnected():
                    break
                yield format_sse(ev)
        finally:
            _open_streams[ip] -= 1
            if _open_streams[ip] <= 0:
                _open_streams.pop(ip, None)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"cache-control": "no-cache, no-transform", "x-accel-buffering": "no"},
    )
