"""Low-cost, provider-agnostic LLM router.  TASK: T12

Providers: gemini | openrouter | openai (plain ``httpx``; ``litellm`` optional via extra `llm`) and
``none`` — replays recorded fixtures so CI and judges run with zero keys (Invariant I11).
Enforces per-session token budgets (JUDGE_DEMO_TOKEN_BUDGET) and retries with jitter.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from offpolicy.schemas import not_implemented

LlmProvider = Literal["gemini", "openrouter", "openai", "none"]
LlmRole = Literal["attacker", "target", "quarantined_extractor", "privileged_planner", "judge_advisory"]


@dataclass(frozen=True, slots=True)
class ChatMessage:
    role: Literal["system", "user", "assistant", "tool"]
    content: str


@dataclass(frozen=True, slots=True)
class CompletionRequest:
    role: LlmRole
    messages: list[ChatMessage]
    session_id: str
    json_schema: dict[str, Any] | None = None
    max_tokens: int | None = None
    temperature: float | None = None


@dataclass(frozen=True, slots=True)
class CompletionResponse:
    text: str
    provider: LlmProvider
    model: str
    input_tokens: int
    output_tokens: int
    latency_ms: float
    from_fixture: bool


class LlmRouter(Protocol):
    async def complete(self, req: CompletionRequest) -> CompletionResponse: ...
    def remaining_budget(self, session_id: str) -> int: ...


def create_llm_router(env: Mapping[str, str | None]) -> LlmRouter:
    not_implemented("T12", "llm_router.create_llm_router")
