"""Judge-demo guardrails: per-IP sliding-window rate limit + per-session and per-IP LLM token budgets.

Threat model (the session header is CLIENT-SUPPLIED, so it is never trusted as an identity):

* The request rate limit is keyed by the network peer (``request.client.host``) only. ``X-OffPolicy-Session`` and
  ``X-Forwarded-For`` are ignored for it, so rotating or omitting either gains nothing. Behind a reverse proxy, run
  uvicorn with ``--proxy-headers --forwarded-allow-ips=<proxy>`` so the peer address is the real client.
* The token budget is enforced per session AND per client IP (``IP_BUDGET_MULTIPLIER`` x the session budget), and a
  single IP may only open ``MAX_SESSIONS_PER_IP`` distinct sessions per hour, so minting fresh session ids cannot
  multiply spend without bound.
* A session id is bound to the first IP that uses it; another IP presenting it gets 403, so a victim's session budget
  cannot be burned by someone who learned its id.
* The header must match ``SESSION_ID_RE`` (same alphabet and length as ``schemas.Id``); anything else is a 400.
* All tracking tables are size-bounded (LRU eviction), so random ids cannot grow memory without limit.

Counters are in-memory per process; move them to SQLite before running more than one instance.
"""

from __future__ import annotations

import math
import re
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field

from fastapi import HTTPException, Request

from .settings import get_settings

WINDOW_S = 60.0
SESSION_WINDOW_S = 3600.0
SESSION_HEADER = "x-offpolicy-session"
SESSION_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
MAX_TRACKED = 10_000
MAX_SESSIONS_PER_IP = 32
IP_BUDGET_MULTIPLIER = 4


@dataclass(slots=True)
class _Client:
    hits: deque[float] = field(default_factory=deque)
    sessions: dict[str, float] = field(default_factory=dict)  # session id -> first seen (monotonic)
    tokens: int = 0


# NOTE: tests (and ops) reset state with ``_windows.clear()`` / ``_tokens_used.clear()``; all per-client state lives
# inside ``_windows`` entries on purpose so one ``clear()`` resets rate, sessions and IP token totals together.
_windows: OrderedDict[str, _Client] = OrderedDict()
_tokens_used: OrderedDict[str, int] = OrderedDict()
_session_owner: OrderedDict[str, str] = OrderedDict()


def reset() -> None:
    _windows.clear()
    _tokens_used.clear()
    _session_owner.clear()


def _touch[V](table: OrderedDict[str, V], key: str) -> None:
    table.move_to_end(key)
    while len(table) > MAX_TRACKED:
        table.popitem(last=False)


def _reject(detail: dict[str, object], retry_after: int, status: int = 429) -> HTTPException:
    return HTTPException(status, detail=detail, headers={"retry-after": str(retry_after)} if status == 429 else None)


def client_key(request: Request) -> str:
    """The network peer. Never derived from a client-supplied header."""
    return request.client.host if request.client else "unknown"


def validated_session_id(value: str | None) -> str | None:
    """Return the header value if well-formed, None if absent; raise 400 if present but malformed."""
    if value is None:
        return None
    if SESSION_ID_RE.fullmatch(value) is None:
        raise HTTPException(400, detail={"error": "invalid_session_id"})
    return value


def _client(ip: str) -> _Client:
    entry = _windows.get(ip)
    if entry is None:
        entry = _windows[ip] = _Client()
    _touch(_windows, ip)
    return entry


def _ip_budget() -> int:
    return get_settings().judge_demo_token_budget * IP_BUDGET_MULTIPLIER


async def judge_rate_limit(request: Request) -> None:
    """Per-IP sliding window, session-header validation/binding, and token-budget gates. 429/400/403 JSON on breach."""
    settings = get_settings()
    ip = client_key(request)
    now = time.monotonic()
    client = _client(ip)
    while client.hits and now - client.hits[0] >= WINDOW_S:
        client.hits.popleft()
    limit = settings.judge_demo_rate_limit_per_min
    if len(client.hits) >= limit:
        retry = max(1, math.ceil(WINDOW_S - (now - client.hits[0])))
        raise _reject({"error": "rate_limited", "limit": limit, "windowSeconds": int(WINDOW_S)}, retry)
    client.hits.append(now)

    session_id = validated_session_id(request.headers.get(SESSION_HEADER))
    if session_id is not None:
        _bind_session(ip, client, session_id, now)
        if token_budget_exceeded(session_id):
            raise _reject({"error": "token_budget_exceeded", "budget": settings.judge_demo_token_budget}, 60)


def _bind_session(ip: str, client: _Client, session_id: str, now: float) -> None:
    owner = _session_owner.get(session_id)
    if owner is not None and owner != ip:
        raise _reject({"error": "session_belongs_to_another_client"}, 0, status=403)
    if session_id in client.sessions:
        return
    for sid, first in list(client.sessions.items()):  # forget sessions older than the window
        if now - first >= SESSION_WINDOW_S:
            del client.sessions[sid]
    if len(client.sessions) >= MAX_SESSIONS_PER_IP:
        raise _reject({"error": "too_many_sessions", "limit": MAX_SESSIONS_PER_IP}, 60)
    client.sessions[session_id] = now
    _session_owner[session_id] = ip
    _touch(_session_owner, session_id)


def _ip_for(session_id: str) -> str | None:
    return _session_owner.get(session_id)


def token_budget_exceeded(session_id: str, *, ip: str | None = None) -> bool:
    if _tokens_used.get(session_id, 0) >= get_settings().judge_demo_token_budget:
        return True
    owner = ip or _ip_for(session_id)
    return owner is not None and owner in _windows and _windows[owner].tokens >= _ip_budget()


def remaining_tokens(session_id: str) -> int:
    return max(0, get_settings().judge_demo_token_budget - _tokens_used.get(session_id, 0))


def debit_tokens(session_id: str, tokens: int, *, ip: str | None = None) -> tuple[int, bool]:
    """Charge ``tokens`` to a session and to its client IP. Returns (session tokens remaining, exceeded)."""
    budget = get_settings().judge_demo_token_budget
    charge = max(0, tokens)
    used = _tokens_used.get(session_id, 0) + charge
    _tokens_used[session_id] = used
    _touch(_tokens_used, session_id)
    owner = ip or _ip_for(session_id)
    ip_over = False
    if owner is not None:
        _client(owner).tokens += charge
        ip_over = _windows[owner].tokens > _ip_budget()
    return max(0, budget - used), used > budget or ip_over


def enforce_token_budget(session_id: str, tokens: int = 0, *, ip: str | None = None) -> None:
    """Raise a clean 429 JSON if charging ``tokens`` would exceed the session or the client-IP budget."""
    budget = get_settings().judge_demo_token_budget
    owner = ip or _ip_for(session_id)
    ip_used = _windows[owner].tokens if owner is not None and owner in _windows else 0
    if (
        token_budget_exceeded(session_id, ip=owner)
        or _tokens_used.get(session_id, 0) + tokens > budget
        or ip_used + tokens > _ip_budget()
    ):
        raise _reject({"error": "token_budget_exceeded", "budget": budget}, 60)
