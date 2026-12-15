from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from offpolicy.redteam.llm_router import (
    ChatMessage,
    CompletionRequest,
    LlmBudgetExceededError,
    LlmFixtureMissingError,
    LlmProviderError,
    create_llm_router,
    request_hash,
)

_REQUEST = CompletionRequest(
    role="judge_advisory",
    messages=[ChatMessage(role="user", content="Check the synthetic example.")],
    session_id="session",
    max_tokens=32,
)
_RESPONSE = {
    "model": "synthetic-model",
    "choices": [{"message": {"content": "Synthetic output"}, "finish_reason": "stop"}],
    "usage": {"prompt_tokens": 10, "completion_tokens": 4},
}


@pytest.mark.parametrize(
    ("provider", "hostname", "limit_field"),
    [
        ("openai", "api.openai.com", "max_completion_tokens"),
        ("openrouter", "openrouter.ai", "max_completion_tokens"),
        ("gemini", "generativelanguage.googleapis.com", "max_tokens"),
    ],
)
async def test_provider_routes_and_replays_without_keys(
    provider: str, hostname: str, limit_field: str, tmp_path: Path
) -> None:
    calls = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.url.host == hostname
        assert request.headers["authorization"] == "Bearer fixture-key"
        assert json.loads(request.content)[limit_field] == 32
        return httpx.Response(429 if calls == 1 else 200, json=_RESPONSE)

    transport = httpx.MockTransport(handle)
    live = create_llm_router(
        {
            "LLM_PROVIDER": provider,
            f"{provider.upper()}_API_KEY": "fixture-key",
            "LLM_FIXTURE_DIR": str(tmp_path),
            "LLM_RECORD_FIXTURES": "true",
        },
        transport=transport,
    )
    recorded = await live.complete(_REQUEST)
    assert recorded.provider == provider
    assert not recorded.from_fixture

    offline = create_llm_router(
        {
            "LLM_PROVIDER": provider,
            f"{provider.upper()}_API_KEY": " ",
            "LLM_FIXTURE_DIR": str(tmp_path),
            "JUDGE_DEMO_TOKEN_BUDGET": "28",
        },
        transport=transport,
    )
    replayed = await offline.complete(_REQUEST)
    assert replayed.text == recorded.text
    assert replayed.provider == "none"
    assert replayed.from_fixture
    assert replayed == await offline.complete(_REQUEST)
    assert offline.remaining_budget(_REQUEST.session_id) == 0
    with pytest.raises(LlmBudgetExceededError):
        await offline.complete(_REQUEST)
    assert replayed == await offline.complete(replace(_REQUEST, session_id="second"))
    assert calls == 2
    assert (tmp_path / f"{request_hash(_REQUEST)}.json").is_file()


async def test_zero_key_missing_fixture_fails_without_network(tmp_path: Path) -> None:
    def unexpected_send(_: httpx.Request) -> httpx.Response:
        pytest.fail("Offline mode tried to send a network request")

    router = create_llm_router(
        {"LLM_PROVIDER": "none", "OPENAI_API_KEY": "fixture-key", "LLM_FIXTURE_DIR": str(tmp_path)},
        transport=httpx.MockTransport(unexpected_send),
    )
    with pytest.raises(LlmFixtureMissingError):
        await router.complete(_REQUEST)
    with pytest.raises(PermissionError):
        await router.complete(replace(_REQUEST, role="attacker"))


async def test_live_reservations_prevent_concurrent_overspend() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()

    async def handle(_: httpx.Request) -> httpx.Response:
        entered.set()
        await release.wait()
        return httpx.Response(200, json=_RESPONSE)

    router = create_llm_router(
        {"OPENAI_API_KEY": "fixture-key", "JUDGE_DEMO_TOKEN_BUDGET": "300"},
        transport=httpx.MockTransport(handle),
    )
    in_flight = asyncio.create_task(router.complete(_REQUEST))
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        with pytest.raises(LlmBudgetExceededError):
            await router.complete(_REQUEST)
    finally:
        release.set()
        await in_flight
    assert router.remaining_budget(_REQUEST.session_id) == 286


async def test_billable_transport_error_does_not_retry_or_refund() -> None:
    calls = 0

    def timeout(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("synthetic timeout")

    router = create_llm_router(
        {"OPENAI_API_KEY": "fixture-key", "JUDGE_DEMO_TOKEN_BUDGET": "300"},
        transport=httpx.MockTransport(timeout),
    )
    with pytest.raises(LlmProviderError):
        await router.complete(_REQUEST)
    with pytest.raises(LlmBudgetExceededError):
        await router.complete(_REQUEST)
    assert calls == 1
