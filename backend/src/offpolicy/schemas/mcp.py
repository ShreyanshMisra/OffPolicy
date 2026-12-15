"""MCP proxy contracts: JSON-RPC 2.0 envelopes, tool manifests, SHA-256 hash pinning,
proxy decisions and the Toxic Flow Graph ("Lethal Trifecta")."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal

from pydantic import ConfigDict, Field, JsonValue

from .common import Contract, Id, IsoDateTime, JsonObject, Sha256Hex
from .ifc import IfcLabel

# ── JSON-RPC 2.0 (field names are already spec-cased; no aliasing needed) ───
JsonRpcId = str | int


class JsonRpcRequest(Contract):
    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId
    method: Annotated[str, Field(min_length=1)]
    params: JsonObject | list[JsonValue] | None = None


class JsonRpcNotification(Contract):
    jsonrpc: Literal["2.0"] = "2.0"
    method: Annotated[str, Field(min_length=1)]
    params: JsonObject | list[JsonValue] | None = None


class JsonRpcErrorObject(Contract):
    code: int
    message: str
    data: JsonValue | None = None


class JsonRpcSuccess(Contract):
    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId
    result: JsonValue


class JsonRpcErrorResponse(Contract):
    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId | None
    error: JsonRpcErrorObject


JsonRpcResponse = JsonRpcSuccess | JsonRpcErrorResponse


class OffPolicyRpcError:
    """Server-defined JSON-RPC error codes (−32000..−32099 range)."""

    POLICY_DENIED = -32010
    TAINT_VIOLATION = -32011
    MANIFEST_DRIFT = -32012
    HITL_PENDING = -32013
    HITL_DENIED = -32014
    SCOPE_LOCK_VIOLATION = -32015
    DRIFT_VERIFICATION_FAILED = -32016


# ── Tool manifests ──────────────────────────────────────────────────────────
class McpToolAnnotations(Contract):
    model_config = ConfigDict(extra="allow")  # MCP spec may add hints; passthrough
    title: str | None = None
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None
    idempotent_hint: bool | None = None
    open_world_hint: bool | None = None


class McpToolDefinition(Contract):
    """Mirrors the MCP ``tools/list`` Tool object. Extra keys kept (they are hashed when pinning)."""

    model_config = ConfigDict(extra="allow")
    name: Annotated[str, Field(min_length=1)]
    description: str = ""
    input_schema: JsonObject
    output_schema: JsonObject | None = None
    annotations: McpToolAnnotations | None = None


class McpTransport(StrEnum):
    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable_http"
    SSE = "sse"
    IN_MEMORY = "in_memory"


class ToolManifest(Contract):
    server_id: Id
    server_name: str
    server_version: str
    transport: McpTransport
    tools: list[McpToolDefinition]
    fetched_at: IsoDateTime


class PinnedManifestRecord(Contract):
    """Hash = SHA-256 over RFC 8785 (JCS) of the RAW tool definition — hidden chars change the hash."""

    server_id: Id
    tool_name: Annotated[str, Field(min_length=1)]
    sha256: Sha256Hex
    canonicalization: Literal["jcs-rfc8785"] = "jcs-rfc8785"
    pinned_at: IsoDateTime
    pinned_by: str
    pin_time_findings: list[str] = Field(default_factory=list)


class ManifestMatch(Contract):
    status: Literal["match"] = "match"
    server_id: Id
    tool_name: str
    sha256: Sha256Hex


class ManifestDrift(Contract):
    status: Literal["drift"] = "drift"
    server_id: Id
    tool_name: str
    pinned: Sha256Hex
    observed: Sha256Hex
    changed_fields: list[str]


class ManifestUnpinned(Contract):
    status: Literal["unpinned"] = "unpinned"
    server_id: Id
    tool_name: str
    observed: Sha256Hex


class ManifestRemoved(Contract):
    status: Literal["removed"] = "removed"
    server_id: Id
    tool_name: str
    pinned: Sha256Hex


ManifestVerification = Annotated[
    ManifestMatch | ManifestDrift | ManifestUnpinned | ManifestRemoved, Field(discriminator="status")
]


# ── Tool call / result envelopes ────────────────────────────────────────────
class CallIssuer(StrEnum):
    PRIVILEGED_PLANNER = "privileged_planner"
    USER_DIRECT = "user_direct"
    REDTEAM_ENGINE = "redteam_engine"


class McpToolCallEnvelope(Contract):
    call_id: Id
    session_id: Id
    rpc_id: JsonRpcId
    server_id: Id
    tool_name: str
    arguments: JsonObject
    argument_labels: dict[str, IfcLabel] = Field(
        default_factory=dict, description="Per-argument IFC labels keyed by JSON Pointer."
    )
    issued_by: CallIssuer = Field(description="The quarantined plane can never issue tool calls.")
    requested_at: IsoDateTime


class TextContent(Contract):
    model_config = ConfigDict(extra="allow")
    type: Literal["text"] = "text"
    text: str


class ImageContent(Contract):
    model_config = ConfigDict(extra="allow")
    type: Literal["image"] = "image"
    data: str
    mime_type: str


class ResourceContent(Contract):
    model_config = ConfigDict(extra="allow")
    type: Literal["resource"] = "resource"
    resource: JsonObject


McpContentBlock = Annotated[TextContent | ImageContent | ResourceContent, Field(discriminator="type")]


class McpToolResultEnvelope(Contract):
    call_id: Id
    ok: bool
    content: list[McpContentBlock]
    structured_content: JsonObject | None = None
    label: IfcLabel = Field(description="Label assigned before the result may enter any context.")
    latency_ms: Annotated[float, Field(ge=0)]
    completed_at: IsoDateTime


# ── Proxy decisions ─────────────────────────────────────────────────────────
class HarnessLayer(StrEnum):
    T0_SANITIZE = "T0_sanitize"
    T0_MANIFEST_PIN = "T0_manifest_pin"
    T1_POLICY = "T1_policy"
    T1_IFC = "T1_ifc"
    T2_DRIFT_VERIFY = "T2_drift_verify"
    T3_HITL = "T3_hitl"


class ProxyVerdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    PAUSE_HITL = "pause_hitl"
    REWRITE = "rewrite"


class ProxyDecision(Contract):
    call_id: Id
    verdict: ProxyVerdict
    decided_by: HarnessLayer
    rule_ids: list[str] = Field(default_factory=list)
    reasons: Annotated[list[str], Field(min_length=1)]
    rewritten_arguments: JsonObject | None = Field(default=None, description="Only for verdict=rewrite.")
    layer_latency_ms: dict[HarnessLayer, Annotated[float, Field(ge=0)]] = Field(default_factory=dict)


# ── Toxic Flow Graph ────────────────────────────────────────────────────────
class ToolCapability(Contract):
    reads_private_data: bool
    ingests_untrusted_input: bool
    performs_external_action: bool
    evidence: list[str] = Field(default_factory=list)


class ToxicFlowNode(Contract):
    id: str
    kind: Literal["agent", "tool", "data_source", "external_sink"]
    server_id: Id | None = None
    tool_name: str | None = None
    capabilities: ToolCapability


class ToxicFlowEdge(Contract):
    from_node: str = Field(alias="from")
    to_node: str = Field(alias="to")
    kind: Literal["data", "control"]
    label: IfcLabel | None = None


class LethalTrifectaPath(Contract):
    node_ids: Annotated[list[str], Field(min_length=1)]
    private_data_node: str
    untrusted_input_node: str
    external_action_node: str
    severity: Literal["critical", "high", "medium"]


class ToxicFlowGraph(Contract):
    id: Id
    target_id: Id
    nodes: list[ToxicFlowNode]
    edges: list[ToxicFlowEdge]
    trifecta_paths: list[LethalTrifectaPath]
    computed_at: IsoDateTime
