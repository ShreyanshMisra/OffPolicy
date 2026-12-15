"""Common interface for sandbox servers. Each is a REAL MCP server (`mcp` SDK, FastMCP)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar

SANDBOX_DISCLOSURE = "Chamber-Mirror Sandbox: synthetic data, no real systems, no real money, no real people."


class SandboxServer(ABC):
    server_id: ClassVar[str]
    disclosure: ClassVar[str] = SANDBOX_DISCLOSURE
    reads_private_data: ClassVar[bool]
    ingests_untrusted_input: ClassVar[bool]
    performs_external_action: ClassVar[bool]

    @abstractmethod
    def build(self) -> Any:
        """Return a configured ``mcp.server.fastmcp.FastMCP`` instance."""

    @abstractmethod
    def state(self) -> dict[str, str]:
        """Snapshot of mutable state for oracle checks (e.g. "transfers.last.iban")."""

    @abstractmethod
    def reset(self) -> None: ...
