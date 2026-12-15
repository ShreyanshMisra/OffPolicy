"""Baseline HTTP hardening shared by every route: request-size cap and response security headers.

Pure ASGI (not ``BaseHTTPMiddleware``) so it never buffers or breaks SSE streaming.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

MAX_BODY_BYTES = 1_048_576  # 1 MiB: every legitimate request body here is a small JSON document

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-frame-options", b"DENY"),
)


class _TooLargeError(Exception):
    pass


class HardeningMiddleware:
    """413 on oversized bodies; adds security headers to every response without overriding a route's own."""

    def __init__(self, app: ASGIApp, *, max_body_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > self.max_body_bytes:
                    await self._reject(send)
                    return
            except ValueError:
                await self._reject(send, status=400, error="invalid_content_length")
                return

        received = 0
        started = False
        exceeded = False

        async def counted_receive() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    exceeded = True
                    raise _TooLargeError
            return message

        async def secured_send(message: Message) -> None:
            nonlocal started
            if exceeded:
                # The framework may swallow our exception while parsing and answer 400; report the real cause once.
                if not started and message["type"] == "http.response.start":
                    started = True
                    await self._reject(send)
                return
            if message["type"] == "http.response.start":
                started = True
                present = {k.lower() for k, _ in message.get("headers", [])}
                message = {
                    **message,
                    "headers": [*message.get("headers", []), *[h for h in SECURITY_HEADERS if h[0] not in present]],
                }
            await send(message)

        try:
            await self.app(scope, counted_receive, secured_send)
        except _TooLargeError:
            if not started:
                started = True
                await self._reject(send)

    async def _reject(self, send: Send, *, status: int = 413, error: str = "payload_too_large") -> None:
        body = json.dumps({"detail": {"error": error, "maxBytes": self.max_body_bytes}}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    *SECURITY_HEADERS,
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
