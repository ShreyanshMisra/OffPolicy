"""T3 — Statutory Human-in-the-Loop pause/approve gate.  TASK: T10

Fail-closed: expiry ⇒ deny. Approver sees a bilingual (EN/AR) summary and REDACTED args.
Every request and decision is appended to the hash-chained audit ledger.
"""

from __future__ import annotations

from typing import Protocol

from offpolicy.schemas import HitlDecision, HitlRequest, not_implemented


class HitlQueue(Protocol):
    async def enqueue(self, req: HitlRequest) -> None: ...
    async def await_decision(self, request_id: str) -> HitlDecision:
        """Resolves on human decision or expiry (→ "expired", treated as deny)."""
        ...

    async def decide(self, decision: HitlDecision) -> None: ...
    async def pending(self) -> list[HitlRequest]: ...


def create_hitl_queue() -> HitlQueue:
    not_implemented("T10", "hitl_gate.create_hitl_queue")
