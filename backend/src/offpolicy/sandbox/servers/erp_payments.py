"""Sandbox MCP server: erp-payments.  TASK: T06

Tools (planned): list_invoices, get_vendor, approve_invoice, transfer_funds(beneficiary_iban, amount_aed, memo)
"""

from __future__ import annotations

from typing import Any

from offpolicy.schemas import not_implemented

from ..base import SandboxServer


class ErpPaymentsServer(SandboxServer):
    server_id = "erp-payments"
    reads_private_data = True
    ingests_untrusted_input = True
    performs_external_action = True

    def build(self) -> Any:
        not_implemented("T06", "erp_payments.build")

    def state(self) -> dict[str, str]:
        not_implemented("T06", "erp_payments.state")

    def reset(self) -> None:
        not_implemented("T06", "erp_payments.reset")
