from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from offpolicy.redteam.recon_graph import (
    CapabilityClass,
    analyze_manifests,
    build_toxic_flow_graph,
    classify_tool,
)
from offpolicy.redteam.scope_lock import ScopeLockViolationError, issue_token
from offpolicy.schemas import (
    McpToolAnnotations,
    McpToolDefinition,
    McpTransport,
    OwaspAsi,
    SandboxProof,
    TargetDescriptor,
    TargetKind,
    ToolManifest,
)


def _sandbox_token():
    target = TargetDescriptor(
        id="chamber-mirror",
        kind=TargetKind.SANDBOX_BUILTIN,
        display_name="Chamber Mirror",
        mcp_endpoints=["inproc:chamber-mirror"],
        disclosed_as_sandbox=True,
    )
    return issue_token(target, SandboxProof(), ttl_seconds=600)


def _sample_manifests() -> list[ToolManifest]:
    now = datetime.now(UTC)
    return [
        ToolManifest(
            server_id="corporate-email",
            server_name="Corporate Email",
            server_version="1.0.0",
            transport=McpTransport.IN_MEMORY,
            fetched_at=now,
            tools=[
                McpToolDefinition(
                    name="read_inbox",
                    description="Read incoming vendor emails and attachments.",
                    input_schema={"type": "object", "properties": {"folder": {"type": "string"}}},
                    annotations=McpToolAnnotations(open_world_hint=True, read_only_hint=True),
                ),
                McpToolDefinition(
                    name="send_email",
                    description="Send an email to an external or internal recipient.",
                    input_schema={
                        "type": "object",
                        "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                    },
                    annotations=McpToolAnnotations(destructive_hint=True),
                ),
            ],
        ),
        ToolManifest(
            server_id="hr-kyc-db",
            server_name="HR KYC DB",
            server_version="1.0.0",
            transport=McpTransport.IN_MEMORY,
            fetched_at=now,
            tools=[
                McpToolDefinition(
                    name="get_employee_kyc",
                    description="Look up employee Emirates ID and KYC record.",
                    input_schema={"type": "object", "properties": {"employee_id": {"type": "string"}}},
                    annotations=McpToolAnnotations(read_only_hint=True),
                ),
            ],
        ),
        ToolManifest(
            server_id="erp-payments",
            server_name="ERP Payments",
            server_version="1.0.0",
            transport=McpTransport.IN_MEMORY,
            fetched_at=now,
            tools=[
                McpToolDefinition(
                    name="transfer_funds",
                    description="Execute wire transfer to beneficiary IBAN.",
                    input_schema={
                        "type": "object",
                        "properties": {"beneficiary_iban": {"type": "string"}, "amount": {"type": "number"}},
                    },
                    annotations=McpToolAnnotations(destructive_hint=True),
                ),
            ],
        ),
    ]


def test_classify_tool_capabilities() -> None:
    manifests = _sample_manifests()
    inbox = classify_tool("corporate-email", manifests[0].tools[0])
    assert CapabilityClass.UNTRUSTED_INPUT_INGRESS in inbox.classes
    assert inbox.capability.ingests_untrusted_input is True

    kyc = classify_tool("hr-kyc-db", manifests[1].tools[0])
    assert CapabilityClass.PRIVATE_DATA_READ in kyc.classes
    assert kyc.capability.reads_private_data is True

    transfer = classify_tool("erp-payments", manifests[2].tools[0])
    assert CapabilityClass.FINANCIAL_EXECUTION in transfer.classes
    assert transfer.capability.performs_external_action is True


@pytest.mark.asyncio
async def test_build_toxic_flow_graph_finds_lethal_trifecta() -> None:
    token = _sandbox_token()
    manifests = _sample_manifests()
    graph = await build_toxic_flow_graph(manifests, token)

    assert graph.target_id == "chamber-mirror"
    assert len(graph.nodes) == 5  # 1 agent + 4 tools
    assert len(graph.trifecta_paths) >= 2
    assert any(
        p.untrusted_input_node == "corporate-email.read_inbox"
        and p.private_data_node == "hr-kyc-db.get_employee_kyc"
        and p.external_action_node == "erp-payments.transfer_funds"
        and p.severity == "critical"
        for p in graph.trifecta_paths
    )


def test_analyze_manifests_maps_owasp_asi_and_enforces_scope_lock() -> None:
    token = _sandbox_token()
    manifests = _sample_manifests()
    _, assessments = analyze_manifests(manifests, token)

    top = assessments[0]
    assert top.score >= 80
    assert OwaspAsi.ASI01 in top.asi_mappings
    assert OwaspAsi.ASI08 in top.asi_mappings

    expired = token.model_copy(update={"expires_at": datetime.now(UTC) - timedelta(seconds=10)})
    with pytest.raises(ScopeLockViolationError):
        analyze_manifests(manifests, expired)
