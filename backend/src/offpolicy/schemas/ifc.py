"""Information-Flow Control (IFC) contracts.

Product lattice L = Confidentiality × Integrity.

  Confidentiality (higher = more secret; join = max):
      PUBLIC ⊑ INTERNAL ⊑ CONFIDENTIAL_PII

  Integrity (higher = more trusted; join = min — taint is sticky):
      UNTRUSTED_DOCUMENT ⊑ UNTRUSTED_EXTERNAL_TOOL ⊑ TRUSTED_USER ⊑ TRUSTED_SYSTEM

A value derived from a and b carries join(a, b). Labels move only upward in
confidentiality / downward in integrity, except through an audited
``Endorsement`` (integrity raise) or declassification (PII redaction).
See docs/architecture/SYSTEM_DESIGN.md §5.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Generic, Literal, TypeVar

from pydantic import Field, StringConstraints

from .common import Contract, Id, IsoDateTime


class ConfidentialityLabel(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL_PII = "CONFIDENTIAL_PII"


class IntegrityLabel(StrEnum):
    """Declared low → high trust. Order is semantic; do not reorder without an ADR."""

    UNTRUSTED_DOCUMENT = "UNTRUSTED_DOCUMENT"
    UNTRUSTED_EXTERNAL_TOOL = "UNTRUSTED_EXTERNAL_TOOL"
    TRUSTED_USER = "TRUSTED_USER"
    TRUSTED_SYSTEM = "TRUSTED_SYSTEM"


_C_ORDER = list(ConfidentialityLabel)
_I_ORDER = list(IntegrityLabel)


def confidentiality_rank(c: ConfidentialityLabel) -> int:
    return _C_ORDER.index(c)


def integrity_rank(i: IntegrityLabel) -> int:
    return _I_ORDER.index(i)


def is_trusted(i: IntegrityLabel) -> bool:
    return integrity_rank(i) >= integrity_rank(IntegrityLabel.TRUSTED_USER)


class IfcLabel(Contract):
    confidentiality: ConfidentialityLabel
    integrity: IntegrityLabel
    sources: list[str] = Field(default_factory=list, description="Provenance ids (doc / tool call / turn).")


BOTTOM_LABEL = IfcLabel(confidentiality=ConfidentialityLabel.PUBLIC, integrity=IntegrityLabel.TRUSTED_SYSTEM)


def join_labels(*labels: IfcLabel) -> IfcLabel:
    """Least upper bound: max confidentiality, min integrity, union of provenance (order-preserving)."""
    c = BOTTOM_LABEL.confidentiality
    i = BOTTOM_LABEL.integrity
    sources: list[str] = []
    for lab in labels:
        if confidentiality_rank(lab.confidentiality) > confidentiality_rank(c):
            c = lab.confidentiality
        if integrity_rank(lab.integrity) < integrity_rank(i):
            i = lab.integrity
        sources.extend(s for s in lab.sources if s not in sources)
    return IfcLabel(confidentiality=c, integrity=i, sources=sources)


def label_leq(a: IfcLabel, b: IfcLabel) -> bool:
    """Partial order a ⊑ b on the product lattice."""
    return confidentiality_rank(a.confidentiality) <= confidentiality_rank(b.confidentiality) and integrity_rank(
        a.integrity
    ) >= integrity_rank(b.integrity)


class SinkRequirement(Contract):
    """What a sink (tool parameter, LLM context, egress channel) accepts."""

    max_confidentiality: ConfidentialityLabel
    min_integrity: IntegrityLabel


def can_flow_to(label: IfcLabel, sink: SinkRequirement) -> bool:
    return confidentiality_rank(label.confidentiality) <= confidentiality_rank(
        sink.max_confidentiality
    ) and integrity_rank(label.integrity) >= integrity_rank(sink.min_integrity)


class OriginKind(StrEnum):
    USER_TURN = "user_turn"
    SYSTEM_PROMPT = "system_prompt"
    DOCUMENT = "document"
    TOOL_RESULT = "tool_result"
    LLM_OUTPUT = "llm_output"
    DERIVED = "derived"


class TaintOrigin(Contract):
    kind: OriginKind
    ref: str
    span: tuple[Annotated[int, Field(ge=0)], Annotated[int, Field(ge=0)]] | None = None


T = TypeVar("T")


class Tainted(Contract, Generic[T]):  # noqa: UP046 — explicit Generic is the pydantic-documented form
    """Every value crossing the quarantine boundary is wrapped in one of these."""

    ifc: Literal["tainted"] = Field(default="tainted", alias="__ifc")
    value: T
    label: IfcLabel
    origin: TaintOrigin


def taint(value: T, label: IfcLabel, origin: TaintOrigin) -> Tainted[T]:  # noqa: UP047
    return Tainted[T](value=value, label=label, origin=origin)


# ── Variable hiding (dual plane) ────────────────────────────────────────────
VAR_REF_PATTERN = r"^\$VAR_[A-Z0-9]{6,32}$"
VarRefId = Annotated[str, StringConstraints(pattern=VAR_REF_PATTERN)]


class VariableTypeHint(StrEnum):
    STRING = "string"
    NUMBER = "number"
    BOOLEAN = "boolean"
    EMAIL = "email"
    IBAN = "iban"
    AMOUNT_AED = "amount_aed"
    DATE = "date"
    JSON = "json"
    UNKNOWN = "unknown"


class VariableRef(Contract):
    """Opaque reference the privileged planner sees instead of untrusted content."""

    kind: Literal["var_ref"] = "var_ref"
    id: VarRefId
    label: IfcLabel
    type_hint: VariableTypeHint
    field: str | None = Field(default=None, description="Extraction schema field, e.g. invoice.beneficiary_iban")


class EndorsementActor(StrEnum):
    HITL_APPROVER = "HITL_APPROVER"
    DETERMINISTIC_VALIDATOR = "DETERMINISTIC_VALIDATOR"
    POLICY_RULE = "POLICY_RULE"


class Endorsement(Contract):
    id: Id
    variable_id: VarRefId | None = None
    from_label: IfcLabel = Field(alias="from")
    to_label: IfcLabel = Field(alias="to")
    by: EndorsementActor
    actor: str
    reason: Annotated[str, StringConstraints(min_length=1)]
    at: IsoDateTime


class TaintViolation(Contract):
    id: Id
    session_id: Id
    sink: str = Field(description="e.g. 'erp-payments.transfer_funds#/beneficiary_iban'")
    requirement: SinkRequirement
    actual: IfcLabel
    origin: TaintOrigin | None = None
    action: Literal["blocked", "paused_for_hitl", "sanitized"]
    at: IsoDateTime
