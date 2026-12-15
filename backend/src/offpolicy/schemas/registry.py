"""Registry of top-level contracts exported into OpenAPI `components.schemas`.

FastAPI only emits models referenced by routes; this list guarantees the full contract
surface reaches the generated TypeScript even before every route exists.
"""

from pydantic import BaseModel

from .compliance import AuditEntry, BenchmarkScorecard, ControlMapping, EvidencePack, RegulatoryClause
from .events import OffPolicyEvent
from .ifc import Endorsement, IfcLabel, SinkRequirement, TaintViolation, VariableRef
from .mcp import (
    JsonRpcErrorResponse,
    JsonRpcRequest,
    JsonRpcSuccess,
    McpToolCallEnvelope,
    McpToolResultEnvelope,
    PinnedManifestRecord,
    ProxyDecision,
    ToolManifest,
    ToxicFlowGraph,
)
from .policy import AutoPatchDiff, HitlDecision, HitlRequest, PolicyBundle
from .redteam import AttackPlan, DriftVerificationResult, ExploitTrace, ScopeLockToken, TargetDescriptor

CONTRACT_MODELS: tuple[type[BaseModel], ...] = (
    # ifc
    IfcLabel,
    SinkRequirement,
    VariableRef,
    Endorsement,
    TaintViolation,
    # mcp
    JsonRpcRequest,
    JsonRpcSuccess,
    JsonRpcErrorResponse,
    ToolManifest,
    PinnedManifestRecord,
    McpToolCallEnvelope,
    McpToolResultEnvelope,
    ProxyDecision,
    ToxicFlowGraph,
    # policy
    PolicyBundle,
    AutoPatchDiff,
    HitlRequest,
    HitlDecision,
    # redteam
    TargetDescriptor,
    ScopeLockToken,
    AttackPlan,
    ExploitTrace,
    DriftVerificationResult,
    # compliance
    RegulatoryClause,
    ControlMapping,
    BenchmarkScorecard,
    AuditEntry,
    EvidencePack,
    # events
    OffPolicyEvent,
)
