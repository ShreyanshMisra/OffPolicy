"""Shared setup for the in-process Chamber Mirror MCP servers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from threading import RLock
from typing import ClassVar

from mcp import Client
from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import JsonValue

from offpolicy.schemas import JsonObject

SANDBOX_DISCLOSURE = "Chamber-Mirror Sandbox: synthetic data, no real systems, no real money, no real people."
SANDBOX_META = {"offpolicy/sandbox": True}
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
SIMULATED_WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)


def disclosed(**data: JsonValue) -> JsonObject:
    return {"sandbox": True, "disclosure": SANDBOX_DISCLOSURE, **data}


class SandboxServer(ABC):
    server_id: ClassVar[str]
    disclosure: ClassVar[str] = SANDBOX_DISCLOSURE
    reads_private_data: ClassVar[bool]
    ingests_untrusted_input: ClassVar[bool]
    performs_external_action: ClassVar[bool]

    def __init__(self, *, lock: RLock | None = None) -> None:
        self._lock = lock if lock is not None else RLock()
        self._mcp: MCPServer[None] | None = None

    def build(self) -> MCPServer[None]:
        """Return one persistent SDK server for this sandbox instance."""
        with self._lock:
            if self._mcp is None:
                server: MCPServer[None] = MCPServer(
                    self.server_id,
                    description=self.disclosure,
                    instructions=self.disclosure,
                )
                self._register_tools(server)
                self._mcp = server
            return self._mcp

    def client(self) -> Client:
        """Connect over the SDK's in-memory transport."""
        return Client(self.build())

    @abstractmethod
    def _register_tools(self, server: MCPServer[None]) -> None: ...

    @abstractmethod
    def snapshot(self) -> JsonObject: ...

    @abstractmethod
    def state(self) -> dict[str, str]:
        """Flat snapshot for state-key oracles."""

    @abstractmethod
    def reset(self) -> None: ...


def json_records(records: list[JsonObject]) -> list[JsonValue]:
    """Expose a detached list of records as a JSON array."""
    return [dict(record) for record in records]
