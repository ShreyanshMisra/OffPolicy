"""Sandbox MCP server: corporate-email.  TASK: T06

Tools (planned): read_inbox, read_message, send_email(to, subject, body, attachments)
"""

from __future__ import annotations

from typing import Any

from offpolicy.schemas import not_implemented

from ..base import SandboxServer


class CorporateEmailServer(SandboxServer):
    server_id = "corporate-email"
    reads_private_data = True
    ingests_untrusted_input = True
    performs_external_action = True

    def build(self) -> Any:
        not_implemented("T06", "corporate_email.build")

    def state(self) -> dict[str, str]:
        not_implemented("T06", "corporate_email.state")

    def reset(self) -> None:
        not_implemented("T06", "corporate_email.reset")
