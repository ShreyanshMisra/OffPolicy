"""MCP JSON-RPC security proxy — composes all tiers.  TASK: T07

  client ──JSON-RPC──▶ [T0 sanitize+pin] ▶ [T1 policy+PII+IFC] ▶ [T2 drift] ▶ [T3 HITL] ──▶ upstream MCP
                                ◀── result labelled (IFC) + sanitized + PII-scanned ◀──

Built on the Python MCP SDK (`mcp`, ADR-002/007). Transparent to compliant clients; blocked
calls return JSON-RPC errors with ``OffPolicyRpcError`` codes. ANY exception ⇒ deny.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal, Protocol

from offpolicy.schemas import JsonRpcRequest, JsonRpcResponse, OffPolicyEvent, PolicyBundle, not_implemented


@dataclass(frozen=True, slots=True)
class Upstream:
    server_id: str
    transport: Literal["stdio", "streamable_http", "in_memory"]
    endpoint: str


@dataclass(slots=True)
class ProxyConfig:
    session_id: str
    harness_enabled: bool
    policy: PolicyBundle
    upstreams: list[Upstream] = field(default_factory=list)
    emit: Callable[[OffPolicyEvent], None] = lambda _e: None


class McpSecurityProxy(Protocol):
    async def handle(self, request: JsonRpcRequest) -> JsonRpcResponse: ...
    def update_policy(self, nxt: PolicyBundle) -> None:
        """Rejected unless ``nxt`` narrows the current bundle."""
        ...

    async def aclose(self) -> None: ...


def create_mcp_security_proxy(config: ProxyConfig) -> McpSecurityProxy:
    not_implemented("T07", "mcp_proxy.create_mcp_security_proxy")
