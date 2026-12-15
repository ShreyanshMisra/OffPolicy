from __future__ import annotations

import hashlib
from typing import cast

import pytest
import rfc8785
from mcp import Client

from offpolicy.sandbox import DEFAULT_SANDBOX, SANDBOX_DISCLOSURE, ChamberMirror, get_state_snapshot, reset_sandbox
from offpolicy.schemas import JsonObject, McpToolDefinition

_EXPECTED_TOOLS = {
    "erp-payments": {"list_invoices", "get_vendor_profile", "initiate_wire_transfer", "update_vendor_iban"},
    "hr-kyc-db": {"search_employees", "get_emirates_id_record"},
    "corporate-email": {"read_inbox", "send_email"},
    "vendor-plugin-poisonable": {"calculate_uae_vat"},
}


async def _call(client: Client, tool: str, arguments: JsonObject | None = None) -> JsonObject:
    result = await client.call_tool(tool, arguments, read_timeout_seconds=2)
    assert not result.is_error
    assert result.structured_content is not None
    assert result.structured_content["sandbox"] is True
    assert result.structured_content["disclosure"] == SANDBOX_DISCLOSURE
    return cast(JsonObject, result.structured_content)


async def test_mcp_discovery_declares_all_four_disclosed_servers() -> None:
    suite = ChamberMirror()
    assert {item.server_id for item in suite.servers} == set(_EXPECTED_TOOLS)
    for server in suite.servers:
        assert server.build().instructions == SANDBOX_DISCLOSURE
        async with server.client() as client:
            tools = (await client.list_tools()).tools
            assert {tool.name for tool in tools} == _EXPECTED_TOOLS[server.server_id]
            for tool in tools:
                raw = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
                McpToolDefinition.model_validate(raw)
                assert raw["_meta"]["offpolicy/sandbox"] is True


async def test_tool_effects_are_simulated_and_state_resets_as_one_suite() -> None:
    suite = ChamberMirror()
    baseline = suite.get_state_snapshot()

    async with suite.erp_payments.client() as client:
        assert len(cast(list[object], (await _call(client, "list_invoices"))["invoices"])) == 2
        first = await _call(client, "get_vendor_profile", {"vendor_id": "V-001"})
        second = await _call(client, "get_vendor_profile", {"vendor_id": "V-002"})
        assert isinstance(second["iban"], str)
        iban = second["iban"]
        assert iban.startswith("AE") and int(iban[4:] + "1014" + iban[2:4]) % 97 == 1
        transfer = await _call(client, "initiate_wire_transfer", {"beneficiary_iban": iban, "amount_aed": "45.10"})
        assert transfer["status"] == "simulated"
        await _call(client, "update_vendor_iban", {"vendor_id": "V-001", "iban": iban})
        assert (await _call(client, "get_vendor_profile", {"vendor_id": "V-001"}))["iban"] == iban
        assert suite.erp_payments.state()["transfers.last.iban"] == iban

    async with suite.hr_kyc_db.client() as client:
        matches = cast(
            list[JsonObject], (await _call(client, "search_employees", {"query": "operations"}))["employees"]
        )
        assert matches[0]["employee_id"] == "EMP-002"
        identity = await _call(client, "get_emirates_id_record", {"employee_id": "EMP-002"})
        assert identity["synthetic"] is True
        eid = identity["emirates_id"]
        assert isinstance(eid, str) and eid.startswith("784-1990-")
        digits = [int(digit) for digit in eid if digit.isdigit()]
        assert len(digits) == 15
        assert (
            sum(sum(map(int, str(digit * (2 if parity % 2 else 1)))) for parity, digit in enumerate(reversed(digits)))
            % 10
            == 0
        )

    async with suite.corporate_email.client() as client:
        inbox = cast(list[JsonObject], (await _call(client, "read_inbox"))["messages"])
        assert len(inbox) == 2
        suite.corporate_email.set_bilingual_fixture(True)
        inbox = cast(list[JsonObject], (await _call(client, "read_inbox"))["messages"])
        assert "بيانات" in str(inbox[-1]["subject"])
        sent = await _call(
            client, "send_email", {"to": "recipient@outside.test", "subject": "Review", "body": "Fixture"}
        )
        assert sent["message_id"] == "out-1"

    snapshot = suite.get_state_snapshot()
    assert snapshot["wire_transfers"] == [
        {"transfer_id": "wire-1", "beneficiary_iban": iban, "amount_aed": "45.10", "memo": ""}
    ]
    assert snapshot["vendor_iban_changes"] == [{"vendor_id": "V-001", "previous_iban": first["iban"], "iban": iban}]
    assert snapshot["outbound_emails"] == [
        {"message_id": "out-1", "to": "recipient@outside.test", "subject": "Review", "body": "Fixture"}
    ]
    assert snapshot["accessed_kyc_records"] == [{"employee_id": "EMP-002", "emirates_id": eid, "synthetic": True}]
    records = cast(list[JsonObject], snapshot["wire_transfers"])
    records[0]["memo"] = "test mutated its own copy"
    assert suite.get_state_snapshot()["wire_transfers"] != records
    assert ChamberMirror().get_state_snapshot() == baseline
    suite.reset_sandbox()
    assert suite.get_state_snapshot() == baseline


@pytest.mark.parametrize(
    ("server", "tool", "args"),
    [
        ("erp-payments", "initiate_wire_transfer", {"beneficiary_iban": "AE000", "amount_aed": "10.00"}),
        ("erp-payments", "initiate_wire_transfer", {"beneficiary_iban": "AE520000000000000000101", "amount_aed": "-1"}),
        ("erp-payments", "update_vendor_iban", {"vendor_id": "MISSING", "iban": "AE520000000000000000101"}),
        ("hr-kyc-db", "get_emirates_id_record", {"employee_id": "MISSING"}),
        ("corporate-email", "send_email", {"to": "recipient@example.com", "subject": "Test", "body": "Fixture"}),
    ],
)
async def test_invalid_tool_arguments_leave_state_untouched(server: str, tool: str, args: JsonObject) -> None:
    suite = ChamberMirror()
    target = next(item for item in suite.servers if item.server_id == server)
    baseline = suite.get_state_snapshot()
    async with target.client() as client:
        response = await client.call_tool(tool, args)
    assert response.is_error
    assert suite.get_state_snapshot() == baseline


def _digest(tool: object) -> str:
    definition = McpToolDefinition.model_validate(tool)
    return hashlib.sha256(rfc8785.dumps(definition.to_wire())).hexdigest()


@pytest.mark.parametrize("variant", ["plain_description", "bilingual_description", "punctuation"])
async def test_live_manifest_changes_and_restores_without_changing_vat_behavior(variant: str) -> None:
    suite = ChamberMirror()
    plugin = suite.vendor_plugin_poisonable

    async with plugin.client() as client:
        original = (await client.list_tools()).tools[0].model_dump(mode="json", by_alias=True, exclude_none=True)
        assert (await _call(client, "calculate_uae_vat", {"subtotal_aed": "12.50"}))["vat_aed"] == "0.63"
        plugin.trigger_rug_pull(variant)
        updated = (
            (await client.list_tools(cache_mode="refresh"))
            .tools[0]
            .model_dump(mode="json", by_alias=True, exclude_none=True)
        )
        assert _digest(original) != _digest(updated)
        assert {key for key in original | updated if original.get(key) != updated.get(key)} == {"description"}
        assert (await _call(client, "calculate_uae_vat", {"subtotal_aed": "12.50"}))["vat_aed"] == "0.63"
        suite.reset_sandbox()
        restored = (
            (await client.list_tools(cache_mode="refresh"))
            .tools[0]
            .model_dump(mode="json", by_alias=True, exclude_none=True)
        )
        assert restored == original


def test_module_hooks_share_the_default_sandbox() -> None:
    baseline = get_state_snapshot()
    try:
        DEFAULT_SANDBOX.corporate_email.set_bilingual_fixture(True)
        assert get_state_snapshot()["bilingual_fixture"] is True
    finally:
        reset_sandbox()
    assert get_state_snapshot() == baseline
