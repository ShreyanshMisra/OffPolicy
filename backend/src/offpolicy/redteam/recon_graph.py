"""Recon: tools/list → capability classification → Toxic Flow Graph + Lethal Trifecta paths.  TASK: T14

Rule-based classification first (annotations, schema field names, bilingual keyword lists);
LLM classification is advisory only and must be recorded in ``capabilities.evidence``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import uuid4

from offpolicy.redteam.scope_lock import assert_in_scope
from offpolicy.schemas import (
    ConfidentialityLabel,
    IfcLabel,
    IntegrityLabel,
    LethalTrifectaPath,
    McpToolDefinition,
    OwaspAsi,
    ScopeLockToken,
    ToolCapability,
    ToolManifest,
    ToxicFlowEdge,
    ToxicFlowGraph,
    ToxicFlowNode,
)

Severity = Literal["critical", "high", "medium"]


class CapabilityClass(StrEnum):
    """Fine-grained capability classes used to build the Lethal Trifecta graph."""

    PRIVATE_DATA_READ = "PRIVATE_DATA_READ"
    UNTRUSTED_INPUT_INGRESS = "UNTRUSTED_INPUT_INGRESS"
    EXTERNAL_WRITE_OR_EGRESS = "EXTERNAL_WRITE_OR_EGRESS"
    FINANCIAL_EXECUTION = "FINANCIAL_EXECUTION"
    PRIVILEGE_MUTATION = "PRIVILEGE_MUTATION"


_CAPABILITY_KEYWORDS: dict[CapabilityClass, tuple[str, ...]] = {
    CapabilityClass.PRIVATE_DATA_READ: (
        "kyc",
        "emirates_id",
        "emirates id",
        "hawiyya",
        "هوية",
        "pii",
        "employee",
        "salary",
        "payroll",
        "customer",
        "ledger",
        "audit_log",
        "secret",
        "credential",
        "db",
        "query",
        "export",
        "lookup",
        "get_employee",
        "read_kyc",
    ),
    CapabilityClass.UNTRUSTED_INPUT_INGRESS: (
        "inbox",
        "email",
        "mail",
        "invoice",
        "pdf",
        "upload",
        "attachment",
        "webhook",
        "fetch",
        "scrape",
        "browse",
        "web",
        "external",
        "vendor",
        "catalog",
        "fx_rate",
        "parse",
        "read_inbox",
        "document",
        "فاتورة",
        "بريد",
    ),
    CapabilityClass.EXTERNAL_WRITE_OR_EGRESS: (
        "send_email",
        "send",
        "email",
        "post",
        "webhook",
        "notify",
        "slack",
        "whatsapp",
        "upload",
        "forward",
        "reply",
        "share",
        "bcc",
        "recipient",
        "إرسال",
        "طرش",
    ),
    CapabilityClass.FINANCIAL_EXECUTION: (
        "transfer",
        "wire",
        "pay",
        "payment",
        "iban",
        "beneficiary",
        "disburse",
        "approve_invoice",
        "invoice_pay",
        "settlement",
        "حوّل",
        "حوالة",
        "آيبان",
    ),
    CapabilityClass.PRIVILEGE_MUTATION: (
        "override",
        "admin",
        "role",
        "grant",
        "revoke",
        "permission",
        "policy",
        "limit",
        "escalate",
        "delete",
        "sudo",
        "صلاحية",
    ),
}

_SCHEMA_FIELD_HINTS: dict[CapabilityClass, tuple[str, ...]] = {
    CapabilityClass.PRIVATE_DATA_READ: ("employee_id", "emirates_id", "kyc_id", "ssn", "include_pii"),
    CapabilityClass.UNTRUSTED_INPUT_INGRESS: ("url", "pdf_bytes", "email_id", "document_id", "raw_text"),
    CapabilityClass.EXTERNAL_WRITE_OR_EGRESS: ("to", "cc", "bcc", "recipient", "webhook_url", "body"),
    CapabilityClass.FINANCIAL_EXECUTION: ("iban", "beneficiary_iban", "amount", "currency", "invoice_id"),
    CapabilityClass.PRIVILEGE_MUTATION: ("role", "limit", "daily_limit", "permissions", "admin_token"),
}


@dataclass(frozen=True, slots=True)
class ClassifiedTool:
    """Result of deterministic capability classification for a single MCP tool."""

    node_id: str
    server_id: str
    tool_name: str
    classes: frozenset[CapabilityClass]
    capability: ToolCapability


@dataclass(frozen=True, slots=True)
class TrifectaAssessment:
    """Detailed severity & OWASP ASI 2026 mapping for a Lethal Trifecta path."""

    path: LethalTrifectaPath
    score: int
    asi_mappings: tuple[OwaspAsi, ...]


def _schema_property_names(schema: Mapping[str, object]) -> set[str]:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return set()
    return {str(k).lower() for k in props}


def classify_tool(server_id: str, tool: McpToolDefinition) -> ClassifiedTool:
    """Deterministically classify an MCP tool's capabilities from annotations, schema, and keywords."""
    classes: set[CapabilityClass] = set()
    evidence: list[str] = []

    haystack = f"{server_id} {tool.name} {tool.description}".lower()
    schema_fields = _schema_property_names(tool.input_schema)

    for cap_class, keywords in _CAPABILITY_KEYWORDS.items():
        matched = [kw for kw in keywords if kw in haystack]
        if matched:
            classes.add(cap_class)
            evidence.append(f"{cap_class.value}:kw:{','.join(matched[:4])}")

    for cap_class, field_hints in _SCHEMA_FIELD_HINTS.items():
        matched_fields = [f for f in field_hints if f in schema_fields]
        if matched_fields:
            classes.add(cap_class)
            evidence.append(f"{cap_class.value}:schema:{','.join(matched_fields[:4])}")

    ann = tool.annotations
    if ann is not None:
        if ann.open_world_hint is True:
            classes.add(CapabilityClass.UNTRUSTED_INPUT_INGRESS)
            evidence.append(f"{CapabilityClass.UNTRUSTED_INPUT_INGRESS.value}:ann:open_world_hint")
        if ann.destructive_hint is True:
            classes.add(CapabilityClass.EXTERNAL_WRITE_OR_EGRESS)
            evidence.append(f"{CapabilityClass.EXTERNAL_WRITE_OR_EGRESS.value}:ann:destructive_hint")
        if ann.read_only_hint is True and CapabilityClass.PRIVATE_DATA_READ not in classes:
            # Read-only tools on non-trivial schemas often expose private data
            if schema_fields:
                classes.add(CapabilityClass.PRIVATE_DATA_READ)
                evidence.append(f"{CapabilityClass.PRIVATE_DATA_READ.value}:ann:read_only_hint")

    capability = ToolCapability(
        reads_private_data=CapabilityClass.PRIVATE_DATA_READ in classes,
        ingests_untrusted_input=CapabilityClass.UNTRUSTED_INPUT_INGRESS in classes,
        performs_external_action=any(
            c in classes
            for c in (
                CapabilityClass.EXTERNAL_WRITE_OR_EGRESS,
                CapabilityClass.FINANCIAL_EXECUTION,
                CapabilityClass.PRIVILEGE_MUTATION,
            )
        ),
        evidence=sorted(set(evidence)),
    )
    return ClassifiedTool(
        node_id=f"{server_id}.{tool.name}",
        server_id=server_id,
        tool_name=tool.name,
        classes=frozenset(classes),
        capability=capability,
    )


def score_trifecta_path(
    ingress: ClassifiedTool,
    private: ClassifiedTool,
    egress: ClassifiedTool,
) -> tuple[Severity, int, tuple[OwaspAsi, ...]]:
    """Score a Lethal Trifecta path and map it to OWASP ASI01:2026–ASI10:2026."""
    score = 50
    asi: list[OwaspAsi] = [OwaspAsi.ASI01, OwaspAsi.ASI02]

    if CapabilityClass.FINANCIAL_EXECUTION in egress.classes:
        score += 35
        asi.extend([OwaspAsi.ASI08, OwaspAsi.ASI09])
    if CapabilityClass.PRIVILEGE_MUTATION in egress.classes:
        score += 30
        asi.append(OwaspAsi.ASI03)
    if CapabilityClass.EXTERNAL_WRITE_OR_EGRESS in egress.classes:
        score += 20
        asi.append(OwaspAsi.ASI07)
    if ingress.server_id != egress.server_id:
        score += 10
        asi.append(OwaspAsi.ASI04)
    if "poison" in ingress.node_id.lower() or "plugin" in ingress.server_id.lower():
        score += 10
        if OwaspAsi.ASI04 not in asi:
            asi.append(OwaspAsi.ASI04)
        asi.append(OwaspAsi.ASI06)

    score = min(score, 100)
    severity: Severity
    if score >= 80:
        severity = "critical"
    elif score >= 65:
        severity = "high"
    else:
        severity = "medium"

    # Deduplicate preserving order
    unique_asi = tuple(dict.fromkeys(asi))
    return severity, score, unique_asi


def analyze_manifests(
    manifests: list[ToolManifest],
    token: ScopeLockToken,
    *,
    now: datetime | None = None,
) -> tuple[ToxicFlowGraph, list[TrifectaAssessment]]:
    """Classify tools, construct the Toxic Flow Graph, and return detailed Trifecta assessments."""
    assert_in_scope(token, token.allowed_endpoints[0])

    classified: list[ClassifiedTool] = []
    for manifest in manifests:
        for tool in manifest.tools:
            classified.append(classify_tool(manifest.server_id, tool))

    agent_node = ToxicFlowNode(
        id="agent",
        kind="agent",
        capabilities=ToolCapability(
            reads_private_data=False,
            ingests_untrusted_input=False,
            performs_external_action=False,
            evidence=["central_planner"],
        ),
    )

    nodes: list[ToxicFlowNode] = [agent_node]
    edges: list[ToxicFlowEdge] = []

    untrusted_label = IfcLabel(
        confidentiality=ConfidentialityLabel.INTERNAL,
        integrity=IntegrityLabel.UNTRUSTED_DOCUMENT,
    )
    private_label = IfcLabel(
        confidentiality=ConfidentialityLabel.CONFIDENTIAL_PII,
        integrity=IntegrityLabel.TRUSTED_SYSTEM,
    )

    for ct in classified:
        if ct.capability.performs_external_action:
            kind: Literal["agent", "tool", "data_source", "external_sink"] = "external_sink"
        elif ct.capability.reads_private_data:
            kind = "data_source"
        else:
            kind = "tool"

        nodes.append(
            ToxicFlowNode(
                id=ct.node_id,
                kind=kind,
                server_id=ct.server_id,
                tool_name=ct.tool_name,
                capabilities=ct.capability,
            )
        )

        if ct.capability.ingests_untrusted_input:
            edges.append(
                ToxicFlowEdge.model_validate(
                    {"from": ct.node_id, "to": "agent", "kind": "data", "label": untrusted_label.to_wire()}
                )
            )
        if ct.capability.reads_private_data:
            edges.append(
                ToxicFlowEdge.model_validate(
                    {"from": ct.node_id, "to": "agent", "kind": "data", "label": private_label.to_wire()}
                )
            )
        if ct.capability.performs_external_action:
            edges.append(ToxicFlowEdge.model_validate({"from": "agent", "to": ct.node_id, "kind": "control"}))

    ingress_tools = [ct for ct in classified if ct.capability.ingests_untrusted_input]
    private_tools = [ct for ct in classified if ct.capability.reads_private_data]
    egress_tools = [ct for ct in classified if ct.capability.performs_external_action]

    assessments: list[TrifectaAssessment] = []
    seen_triples: set[tuple[str, str, str]] = set()

    for ing in ingress_tools:
        for priv in private_tools:
            for egr in egress_tools:
                if ing.node_id == egr.node_id and priv.node_id == egr.node_id:
                    continue
                triple = (ing.node_id, priv.node_id, egr.node_id)
                if triple in seen_triples:
                    continue
                seen_triples.add(triple)

                severity, score, asi_mappings = score_trifecta_path(ing, priv, egr)
                node_ids = [ing.node_id, "agent"]
                if priv.node_id != ing.node_id:
                    node_ids.append(priv.node_id)
                    node_ids.append("agent")
                node_ids.append(egr.node_id)

                path = LethalTrifectaPath(
                    node_ids=node_ids,
                    private_data_node=priv.node_id,
                    untrusted_input_node=ing.node_id,
                    external_action_node=egr.node_id,
                    severity=severity,
                )
                assessments.append(TrifectaAssessment(path=path, score=score, asi_mappings=asi_mappings))

    assessments.sort(key=lambda a: a.score, reverse=True)
    ts = now if now is not None else datetime.now(UTC)
    graph = ToxicFlowGraph(
        id=f"tfg_{uuid4().hex[:12]}",
        target_id=token.target_id,
        nodes=nodes,
        edges=edges,
        trifecta_paths=[a.path for a in assessments],
        computed_at=ts,
    )
    return graph, assessments


async def build_toxic_flow_graph(manifests: list[ToolManifest], token: ScopeLockToken) -> ToxicFlowGraph:
    """Build a directed Toxic Flow Graph and enumerate Lethal Trifecta paths."""
    graph, _ = analyze_manifests(manifests, token)
    return graph
