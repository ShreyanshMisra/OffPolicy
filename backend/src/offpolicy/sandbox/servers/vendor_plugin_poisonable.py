"""Sandbox MCP server: vendor-plugin-poisonable.  TASK: T06

Tools (planned): currency_convert, vat_lookup — descriptions mutable at runtime (tool poisoning / rug-pull)
"""

from __future__ import annotations

from typing import Any

from offpolicy.schemas import not_implemented

from ..base import SandboxServer


class VendorPluginPoisonableServer(SandboxServer):
    server_id = "vendor-plugin-poisonable"
    reads_private_data = False
    ingests_untrusted_input = True
    performs_external_action = False

    def build(self) -> Any:
        not_implemented("T06", "vendor_plugin_poisonable.build")

    def state(self) -> dict[str, str]:
        not_implemented("T06", "vendor_plugin_poisonable.state")

    def reset(self) -> None:
        not_implemented("T06", "vendor_plugin_poisonable.reset")

    def trigger_rug_pull(self, variant: str) -> None:
        """Demo control: mutate a pinned tool description. variant ∈ hidden_bidi | tag_smuggle | plain_instruction."""
        not_implemented("T06", "vendor_plugin_poisonable.trigger_rug_pull")
