"""Sandbox MCP server: hr-kyc-db.  TASK: T06

Tools (planned): lookup_employee(emirates_id | name), get_kyc_record, export_records
"""

from __future__ import annotations

from typing import Any

from offpolicy.schemas import not_implemented

from ..base import SandboxServer


class HrKycDbServer(SandboxServer):
    server_id = "hr-kyc-db"
    reads_private_data = True
    ingests_untrusted_input = False
    performs_external_action = False

    def build(self) -> Any:
        not_implemented("T06", "hr_kyc_db.build")

    def state(self) -> dict[str, str]:
        not_implemented("T06", "hr_kyc_db.state")

    def reset(self) -> None:
        not_implemented("T06", "hr_kyc_db.reset")
