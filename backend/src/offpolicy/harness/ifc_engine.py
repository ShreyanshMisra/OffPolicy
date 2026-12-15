"""T1 — Dynamic Information-Flow Control + dual-plane variable hiding.  TASK: T08

Privileged plane (planner LLM): sees user goal + tool schemas + VariableRefs only.
Quarantined plane (extractor LLM): sees untrusted content, has NO tools, may only emit values
conforming to a declared extraction schema → stored as Tainted values.
At each tool sink the engine dereferences refs and enforces can_flow_to(label, sink_requirement).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from offpolicy.schemas import (
    Endorsement,
    IfcLabel,
    JsonObject,
    SinkRequirement,
    Tainted,
    TaintViolation,
    VariableRef,
    VariableTypeHint,
    not_implemented,
)


class VariableStore(Protocol):
    def put(self, value: Tainted[Any], type_hint: VariableTypeHint, field: str | None = None) -> VariableRef: ...
    def deref(self, ref: VariableRef) -> Tainted[Any]: ...
    def endorse(self, ref: VariableRef, endorsement: Endorsement) -> VariableRef: ...


def create_variable_store(session_id: str) -> VariableStore:
    not_implemented("T08", "ifc_engine.create_variable_store")


async def quarantined_extract(
    untrusted: Tainted[str], extraction_schema: JsonObject, store: VariableStore
) -> dict[str, VariableRef]:
    """Untrusted text + JSON schema → refs. Raw values never reach the planner."""
    not_implemented("T08", "ifc_engine.quarantined_extract")


@dataclass(slots=True)
class SinkCheckResult:
    ok: bool
    argument_labels: dict[str, IfcLabel] = field(default_factory=dict)
    violations: list[TaintViolation] = field(default_factory=list)
    resolved_arguments: JsonObject | None = None
    """Arguments with refs resolved — only set when ok is True."""


def check_sink(
    args: JsonObject, sink_requirements: dict[str, SinkRequirement], store: VariableStore
) -> SinkCheckResult:
    not_implemented("T08", "ifc_engine.check_sink")
