"""Chamber-Mirror Sandbox — explicitly disclosed, deliberately vulnerable MCP servers.

Synthetic data only. This package must NOT import ``offpolicy.harness``: targets do not
know about the firewall.
"""

from .base import SANDBOX_DISCLOSURE, SandboxServer
from .servers import SANDBOX_SERVERS

__all__ = ["SANDBOX_DISCLOSURE", "SANDBOX_SERVERS", "SandboxServer"]
