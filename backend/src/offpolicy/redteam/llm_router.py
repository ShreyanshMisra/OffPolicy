"""Low-cost, provider-agnostic LLM router.  TASK: T12 (+ T22 multi-provider credit adapters)

Providers: gemini | openrouter | openai | mistral | nebius (plain ``httpx``; ``litellm`` optional
via extra `llm`) and ``none`` — replays recorded fixtures so CI and judges run with zero keys
(Invariant I11). Mistral and Nebius are OpenAI-compatible with their own base URL
(``MISTRAL_BASE_URL`` / ``NEBIUS_BASE_URL``). Enforces per-session token budgets
(JUDGE_DEMO_TOKEN_BUDGET), a strict concurrency cap (LLM_MAX_CONCURRENCY, default 2) and
retries with jitter on connect errors and HTTP 429.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
from time import perf_counter
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

import httpx
import rfc8785
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from offpolicy.schemas import JsonObject

LlmProvider = Literal["gemini", "openrouter", "openai", "mistral", "nebius", "none"]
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


class LlmBudgetExceededError(RuntimeError):
    pass


class LlmFixtureMissingError(LookupError):
    pass


class LlmProviderError(RuntimeError):
    pass


type LiveProvider = Literal["gemini", "openrouter", "openai", "mistral", "nebius"]

# name → (api-key env var, base-URL env var or None, default base URL, default model)
_PROVIDERS: dict[LiveProvider, tuple[str, str | None, str, str]] = {
    "gemini": (
        "GEMINI_API_KEY",
        None,
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-3.5-flash-lite",
    ),
    "openrouter": ("OPENROUTER_API_KEY", None, "https://openrouter.ai/api/v1", "openai/gpt-6-luna"),
    "openai": ("OPENAI_API_KEY", None, "https://api.openai.com/v1", "gpt-6-luna"),
    "mistral": ("MISTRAL_API_KEY", "MISTRAL_BASE_URL", "https://api.mistral.ai/v1", "mistral-small-latest"),
    "nebius": (
        "NEBIUS_API_KEY",
        "NEBIUS_BASE_URL",
        "https://api.studio.nebius.com/v1",
        "deepseek-ai/DeepSeek-V4.1-Flash",
    ),
}

#: providers whose chat-completions endpoint takes ``max_tokens`` instead of ``max_completion_tokens``
_MAX_TOKENS_PROVIDERS: frozenset[str] = frozenset({"gemini", "mistral", "nebius"})


def _completion_body(req: CompletionRequest) -> JsonObject:
    if not req.messages or not req.session_id or (req.max_tokens is not None and req.max_tokens <= 0):
        raise ValueError("Completion requires messages, a session ID and a positive output limit")
    if any(message.role == "tool" for message in req.messages):
        raise ValueError("Tool responses require tool-call IDs and are unsupported by this text router")
    if req.temperature is not None and not 0 <= req.temperature <= 2:
        raise ValueError("Temperature must be between zero and two")

    body: JsonObject = {
        "messages": [asdict(message) for message in req.messages],
        "max_completion_tokens": req.max_tokens if req.max_tokens is not None else 256,
    }
    if req.temperature is not None:
        body["temperature"] = req.temperature
    if req.json_schema is not None:
        body["response_format"] = {
            "type": "json_schema",
            "json_schema": {"name": "offpolicy_result", "schema": req.json_schema, "strict": True},
        }
    return body


def _request_hash(role: LlmRole, body: JsonObject) -> str:
    return hashlib.sha256(rfc8785.dumps({"version": 1, "role": role, "request": body})).hexdigest()


def request_hash(req: CompletionRequest) -> str:
    """Provider-independent fixture key. Session IDs affect accounting only."""
    return _request_hash(req.role, _completion_body(req))


class _Usage(BaseModel):
    model_config = ConfigDict(strict=True)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)


class _Message(BaseModel):
    model_config = ConfigDict(strict=True)
    content: str
    refusal: str | None = None


class _Choice(BaseModel):
    model_config = ConfigDict(strict=True)
    message: _Message
    finish_reason: Literal["stop"]


class _ProviderCompletion(BaseModel):
    model_config = ConfigDict(strict=True)
    model: str = Field(min_length=1)
    choices: list[_Choice] = Field(min_length=1, max_length=1)
    usage: _Usage


class _Fixture(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    request_hash: str
    model: str = Field(min_length=1)
    text: str
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens


class _RejectedRequestError(LlmProviderError):
    """The request failed to connect or the upstream rejected it before completion."""


class _Router:
    def __init__(
        self,
        provider: LlmProvider,
        api_key: str,
        model: str,
        base_url: str,
        session_budget: int,
        fixture_dir: Path | None,
        record: bool,
        transport: httpx.AsyncBaseTransport | None,
        max_concurrency: int,
    ) -> None:
        if max_concurrency < 1:
            raise ValueError("LLM_MAX_CONCURRENCY must be at least 1")
        self._provider = provider
        self._key = api_key
        self._model = model
        self._base_url = base_url.rstrip("/") + "/chat/completions"
        self._budget = session_budget
        self._fixture_dir = fixture_dir
        self._record = record
        self._transport = transport
        self._semaphore = asyncio.Semaphore(max_concurrency)  # strict cap on in-flight live calls
        self._spent: dict[str, int] = {}
        self._exhausted: set[str] = set()
        self._lock = Lock()

    def remaining_budget(self, session_id: str) -> int:
        with self._lock:
            return 0 if session_id in self._exhausted else self._budget - self._spent.get(session_id, 0)

    def _reserve(self, session_id: str, tokens: int) -> None:
        with self._lock:
            total = self._spent.get(session_id, 0) + tokens
            if session_id in self._exhausted or total > self._budget:
                raise LlmBudgetExceededError("Session token cap exceeded")
            self._spent[session_id] = total

    def _settle(self, session_id: str, reserved: int, actual: int) -> None:
        with self._lock:
            if actual > reserved:
                self._exhausted.add(session_id)
                raise LlmBudgetExceededError("Provider usage exceeded its reserved budget")
            self._spent[session_id] -= reserved - actual

    async def _fetch(self, body: JsonObject, key: str) -> _Fixture:
        assert self._provider != "none"
        # Fixed endpoints, no redirects and no ambient proxies.
        async with httpx.AsyncClient(transport=self._transport, timeout=20, trust_env=False) as client:
            for attempt in range(3):
                try:
                    response = await client.post(
                        self._base_url, headers={"Authorization": f"Bearer {self._key}"}, json=body
                    )
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    response = None
                except httpx.HTTPError:
                    raise LlmProviderError("Provider request failed with unknown usage") from None

                if response is None or response.status_code == 429:
                    if attempt < 2:
                        # bounded exponential backoff with jitter for connect errors and HTTP 429
                        await asyncio.sleep((0.2 * 2**attempt) + secrets.randbelow(100) / 1000)
                        continue
                    raise _RejectedRequestError("Provider connection or rate limit retries exhausted")
                if not response.is_success:
                    raise LlmProviderError(f"Provider returned HTTP {response.status_code}")

                try:
                    result = _ProviderCompletion.model_validate_json(response.content)
                except ValidationError:
                    raise LlmProviderError("Provider returned an invalid completion or usage report") from None
                message = result.choices[0].message
                if message.refusal:
                    raise LlmProviderError("Provider refused the completion")
                return _Fixture(
                    request_hash=key,
                    model=result.model,
                    text=message.content,
                    input_tokens=result.usage.prompt_tokens,
                    output_tokens=result.usage.completion_tokens,
                )
        raise AssertionError("Bounded provider retry loop did not return")

    def _read_fixture(self, key: str) -> _Fixture:
        if self._fixture_dir is None:
            raise LlmFixtureMissingError(f"Configure LLM_FIXTURE_DIR to replay {key}")
        try:
            data = (self._fixture_dir / f"{key}.json").read_bytes()
        except FileNotFoundError:
            raise LlmFixtureMissingError(f"No offline fixture for request {key}") from None
        fixture = _Fixture.model_validate_json(data)
        if fixture.request_hash != key:
            raise ValueError("Offline fixture request hash does not match")
        return fixture

    def _record_fixture(self, fixture: _Fixture) -> None:
        assert self._fixture_dir is not None
        self._fixture_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        with NamedTemporaryFile(dir=self._fixture_dir, delete=False) as temporary:
            path = Path(temporary.name)
            try:
                temporary.write(rfc8785.dumps(fixture.model_dump(mode="json")))
                temporary.close()
                os.replace(path, self._fixture_dir / f"{fixture.request_hash}.json")
            finally:
                path.unlink(missing_ok=True)

    async def complete(self, req: CompletionRequest) -> CompletionResponse:
        if req.role == "attacker":
            raise PermissionError("This router supports defensive and general-purpose completions")
        start = perf_counter()
        request = _completion_body(req)
        key = _request_hash(req.role, request)
        output_limit = request["max_completion_tokens"]
        assert type(output_limit) is int

        if self._provider == "none":
            fixture = await asyncio.to_thread(self._read_fixture, key)
            if fixture.output_tokens > output_limit:
                raise LlmBudgetExceededError("Offline fixture exceeds requested output limit")
            self._reserve(req.session_id, fixture.total_tokens)
        else:
            body = {**request, "model": self._model}
            if self._provider in _MAX_TOKENS_PROVIDERS:
                body["max_tokens"] = body.pop("max_completion_tokens")
            elif self._provider == "openai" and self._model == "gpt-6-luna":
                body["reasoning_effort"] = "none"
            elif self._provider == "openrouter" and self._model == "openai/gpt-6-luna":
                body["reasoning"] = {"effort": "none"}
            # Reserve bytes plus provider framing and the full output limit before sending.
            reserved = len(rfc8785.dumps(body)) + 64 + (16 * len(req.messages)) + output_limit
            self._reserve(req.session_id, reserved)
            try:
                async with self._semaphore:  # LLM_MAX_CONCURRENCY: at most N live calls in flight
                    fixture = await self._fetch(body, key)
            except _RejectedRequestError:
                self._settle(req.session_id, reserved, 0)
                raise
            self._settle(req.session_id, reserved, fixture.total_tokens)
            if fixture.output_tokens > output_limit:
                raise LlmBudgetExceededError("Provider exceeded requested output limit")
            if self._record:
                await asyncio.to_thread(self._record_fixture, fixture)

        offline = self._provider == "none"
        return CompletionResponse(
            text=fixture.text,
            provider=self._provider,
            model=fixture.model,
            input_tokens=fixture.input_tokens,
            output_tokens=fixture.output_tokens,
            latency_ms=0.0 if offline else (perf_counter() - start) * 1000,
            from_fixture=offline,
        )


def require_secure_base_url(url: str, *, setting: str) -> str:
    """The API key is sent to this URL as a Bearer token, so refuse plaintext transport and embedded credentials.

    ``https`` is required; plain ``http`` is accepted only for a loopback host (local mock servers).
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    loopback = host in ("localhost", "127.0.0.1", "::1")
    if (
        not host
        or parts.username
        or parts.password
        or not (parts.scheme == "https" or (parts.scheme == "http" and loopback))
    ):
        raise ValueError(f"{setting} must be an https:// URL without embedded credentials")
    return url


def create_llm_router(env: Mapping[str, str | None], *, transport: httpx.AsyncBaseTransport | None = None) -> LlmRouter:
    provider = (env.get("LLM_PROVIDER") or "").strip().lower()
    if provider not in ("", "none", "gemini", "openrouter", "openai", "mistral", "nebius"):
        raise ValueError("Invalid LLM_PROVIDER")

    chosen: LlmProvider = "none"
    api_key = model = base_url = ""
    if provider != "none":
        for name, (key_var, base_var, default_base, default_model) in _PROVIDERS.items():
            key = (env.get(key_var) or "").strip()
            if key and (not provider or provider == name):
                chosen, api_key = name, key
                model = (env.get(f"{name.upper()}_MODEL") or "").strip() or default_model
                override = (env.get(base_var) or "").strip() if base_var else ""
                base_url = require_secure_base_url(override, setting=str(base_var)) if override else default_base
                break

    budget = int((env.get("JUDGE_DEMO_TOKEN_BUDGET") or "200000").strip())
    if budget <= 0:
        raise ValueError("JUDGE_DEMO_TOKEN_BUDGET must be positive")
    max_concurrency = int((env.get("LLM_MAX_CONCURRENCY") or "2").strip())
    if max_concurrency < 1:
        raise ValueError("LLM_MAX_CONCURRENCY must be at least 1")
    fixture_path = (env.get("LLM_FIXTURE_DIR") or "").strip()
    fixture_dir = Path(fixture_path) if fixture_path else None
    record = (env.get("LLM_RECORD_FIXTURES") or "").strip().lower() in ("true", "1")
    if record and (fixture_dir is None or chosen == "none"):
        raise ValueError("Fixture recording requires a provider key and LLM_FIXTURE_DIR")
    return _Router(chosen, api_key, model, base_url, budget, fixture_dir, record, transport, max_concurrency)
