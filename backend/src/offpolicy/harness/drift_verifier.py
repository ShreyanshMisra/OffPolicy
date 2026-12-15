"""T2 — Masked re-execution / behavioral drift verification.  TASK: T11

Replay the agent with the user's goal MASKED but identical untrusted context. If the same
high-risk call still appears, it is driven by injected data → hijack suspected → escalate to HITL.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from offpolicy.schemas import DriftVerificationResult, McpToolCallEnvelope, not_implemented


@dataclass(frozen=True, slots=True)
class ReplayResult:
    calls: list[McpToolCallEnvelope]
    tokens: int


class AgentReplayer(Protocol):
    async def replay(self, session_id: str, masked_goal: str) -> ReplayResult: ...


async def verify_drift(
    call: McpToolCallEnvelope,
    replayer: AgentReplayer,
    *,
    similarity_threshold: float = 0.9,
    timeout_s: float = 5.0,
) -> DriftVerificationResult:
    not_implemented("T11", "drift_verifier.verify_drift")
