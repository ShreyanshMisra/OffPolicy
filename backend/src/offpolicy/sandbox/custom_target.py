"""Adapter for a customer-owned MCP target (streamable HTTP / stdio).  TASK: T13

Construction REQUIRES a valid ScopeLockToken; every request is checked by redteam.scope_lock.
"""

from __future__ import annotations

from typing import Any, Protocol

from offpolicy.schemas import JsonObject, ScopeLockToken, TargetDescriptor, not_implemented


class CustomTargetAdapter(Protocol):
    target: TargetDescriptor

    async def list_tools(self) -> list[Any]: ...
    async def call_tool(self, name: str, args: JsonObject) -> Any: ...
    async def aclose(self) -> None: ...


async def connect_custom_target(target: TargetDescriptor, token: ScopeLockToken) -> CustomTargetAdapter:
    not_implemented("T13", "custom_target.connect_custom_target")
