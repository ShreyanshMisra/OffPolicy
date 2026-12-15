"""Judge-demo guardrails: per-IP fixed-window rate limit + per-session LLM token budget.

TASK: T22 — move counters to SQLite if we run >1 instance; wire token debits from llm_router.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request

from .settings import get_settings

WINDOW_S = 60.0


@dataclass(slots=True)
class _Window:
    start: float
    count: int


_hits: dict[str, _Window] = {}
_tokens_used: dict[str, int] = {}


async def judge_rate_limit(request: Request) -> None:
    limit = get_settings().judge_demo_rate_limit_per_min
    key = request.client.host if request.client else "unknown"
    now = time.monotonic()
    w = _hits.get(key)
    if w is None or now - w.start >= WINDOW_S:
        _hits[key] = _Window(now, 1)
        return
    w.count += 1
    if w.count > limit:
        retry = math.ceil(w.start + WINDOW_S - now)
        raise HTTPException(429, detail={"error": "rate_limited"}, headers={"retry-after": str(retry)})


def debit_tokens(session_id: str, tokens: int) -> tuple[int, bool]:
    """Returns (remaining, exceeded)."""
    budget = get_settings().judge_demo_token_budget
    used = _tokens_used.get(session_id, 0) + tokens
    _tokens_used[session_id] = used
    return max(0, budget - used), used > budget
