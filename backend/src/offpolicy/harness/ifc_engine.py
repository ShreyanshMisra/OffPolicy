"""T1 — Dynamic Information-Flow Control + dual-plane variable hiding.  TASK: T08

Privileged plane (planner LLM): sees user goal + tool schemas + VariableRefs only.
Quarantined plane (extractor LLM): sees untrusted content, has NO tools, may only emit values
conforming to a declared extraction schema → stored as Tainted values.
At each tool sink the engine dereferences refs and enforces can_flow_to(label, sink_requirement).
"""

from __future__ import annotations

import json
import math
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]  # runtime MCP dependency lacks stubs
from pydantic import JsonValue, TypeAdapter
from referencing import Registry

from offpolicy.schemas import ConfidentialityLabel as C
from offpolicy.schemas import (
    Endorsement,
    Id,
    IfcLabel,
    JsonObject,
    SinkRequirement,
    Tainted,
    TaintViolation,
    VariableRef,
    VariableTypeHint,
    can_flow_to,
    integrity_rank,
    join_labels,
)
from offpolicy.schemas import IntegrityLabel as I

_JSON = TypeAdapter(JsonValue)


def _utc() -> datetime:
    return datetime.now(UTC)


class VariableStore:
    """Session-local trusted boundary. Only refs may be passed to the planner."""

    def __init__(
        self,
        session_id: str,
        *,
        clock: Callable[[], datetime] = _utc,
        audit: Callable[[Endorsement], None] | None = None,
    ) -> None:
        self.session_id = TypeAdapter(Id).validate_python(session_id)
        self.clock = clock
        self._audit = audit
        self._entries: dict[str, tuple[VariableRef, Tainted[JsonValue]]] = {}
        self._log: dict[str, Endorsement] = {}

    @property
    def endorsements(self) -> tuple[Endorsement, ...]:
        return tuple(e.model_copy(deep=True) for e in self._log.values())

    def put[T](self, value: Tainted[T], type_hint: VariableTypeHint, field: str | None = None) -> VariableRef:
        saved = Tainted[JsonValue].model_validate(value.to_wire(), strict=False)
        key = "$VAR_" + secrets.token_hex(16).upper()
        if key in self._entries:
            raise ValueError("Duplicate handle")
        ref = VariableRef(id=key, label=saved.label.model_copy(deep=True), type_hint=type_hint, field=field)
        self._entries[key] = ref.model_copy(deep=True), saved
        return ref

    def deref(self, ref: VariableRef | str) -> Tainted[JsonValue]:
        key = ref if isinstance(ref, str) else ref.id
        expected, saved = self._entries[key]
        if not isinstance(ref, str) and expected != ref:
            raise ValueError("Forged reference metadata")
        return saved.model_copy(deep=True)

    def endorse(self, ref: VariableRef, endorsement: Endorsement) -> VariableRef:
        """Trusted approvers only. A declassification requires a separately redacted value."""
        value = self.deref(ref)
        e = Endorsement.model_validate(endorsement.to_wire())
        if (
            e.variable_id != ref.id
            or e.from_label != value.label
            or e.id in self._log
            or not e.actor.strip()
            or not e.reason.strip()
            or e.to_label.sources != value.label.sources
            or e.to_label.confidentiality != value.label.confidentiality
            or integrity_rank(e.to_label.integrity) <= integrity_rank(value.label.integrity)
        ):
            raise ValueError("Invalid endorsement")
        if self._audit:
            self._audit(e.model_copy(deep=True))
        self._log[e.id] = e
        value.label = e.to_label
        return self.put(value, ref.type_hint, ref.field)


def create_variable_store(
    session_id: str, *, clock: Callable[[], datetime] = _utc, audit: Callable[[Endorsement], None] | None = None
) -> VariableStore:
    return VariableStore(session_id, clock=clock, audit=audit)


class ExtractionResult(dict[str, VariableRef]):
    @property
    def have_enough_information(self) -> bool:
        return bool(self)


def _unique(items: list[tuple[str, JsonValue]]) -> JsonObject:
    data = dict(items)
    if len(data) != len(items):
        raise ValueError("Duplicate keys")
    return data


def schema_accepts(schema: JsonObject, value: JsonObject) -> bool:
    """A closed registry prevents network retrieval of JSON Schema references."""
    Draft202012Validator.check_schema(schema)
    return bool(Draft202012Validator(schema, registry=Registry()).is_valid(value))


async def quarantined_extract(
    untrusted: Tainted[str], extraction_schema: JsonObject, store: VariableStore
) -> ExtractionResult:
    """Offline extraction accepts structured JSON only. Schema and field names come from trusted code."""
    props = extraction_schema.get("properties")
    if extraction_schema.get("type") != "object" or not isinstance(props, dict):
        raise ValueError("Expected object schema with explicit properties")
    try:
        data = _JSON.validate_python(
            json.loads(untrusted.value, object_pairs_hook=_unique, parse_constant=_reject_constant, parse_float=_finite)
        )
    except ValueError:
        return ExtractionResult()
    if not isinstance(data, dict) or not data.keys() <= props.keys() or not schema_accepts(extraction_schema, data):
        return ExtractionResult()
    label = join_labels(untrusted.label, IfcLabel(confidentiality=C.PUBLIC, integrity=I.UNTRUSTED_EXTERNAL_TOOL))
    hints = {
        "string": VariableTypeHint.STRING,
        "integer": VariableTypeHint.NUMBER,
        "number": VariableTypeHint.NUMBER,
        "boolean": VariableTypeHint.BOOLEAN,
    }
    result = ExtractionResult()
    for key, value in data.items():
        spec = props[key]
        hint = (
            hints.get(str(spec.get("type")), VariableTypeHint.JSON) if isinstance(spec, dict) else VariableTypeHint.JSON
        )
        result[key] = store.put(Tainted[JsonValue](value=value, label=label, origin=untrusted.origin), hint, key)
    return result


def _finite(text: str) -> float:
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    return number


def _reject_constant(_: str) -> None:
    raise ValueError("Non-finite JSON number")


@dataclass(slots=True)
class SinkCheckResult:
    ok: bool
    argument_labels: dict[str, IfcLabel] = field(default_factory=dict)
    violations: list[TaintViolation] = field(default_factory=list)
    resolved_arguments: JsonObject | None = None


_CONTROL = re.compile(
    r"iban|recipient|amount|predicate|sql|query|where|filter|^to$|^cc$|^bcc$|beneficiary|destination", re.I
)
_EGRESS = {"body", "subject", "to", "cc", "bcc", "attachments", "email", "recipient_email", "message", "content"}


def check_sink(
    args: JsonObject, sink_requirements: dict[str, SinkRequirement], store: VariableStore
) -> SinkCheckResult:
    """Resolve exact references only. Unlabelled literals belong to the privileged plane."""
    labels: dict[str, IfcLabel] = {}
    violations: list[TaintViolation] = []
    requirements: dict[str, SinkRequirement] = {}
    for key_name, sink in sink_requirements.items():
        pointer = key_name.partition("#")[2] if "#" in key_name else key_name
        if not pointer or re.search(r"~(?![01])", pointer):
            raise ValueError("Invalid sink pointer")
        requirements[pointer if pointer.startswith("/") else "/" + pointer] = sink
    if len(requirements) != len(sink_requirements):
        raise ValueError("Ambiguous sink paths")

    def visit(value: JsonValue, path: str, key: str, inherited: IfcLabel | None = None) -> tuple[JsonValue, IfcLabel]:
        origin = None
        if inherited is None:
            if isinstance(value, VariableRef):
                saved = store.deref(value)
                inherited, origin, value = saved.label, saved.origin, saved.value
            elif isinstance(value, dict) and value.get("kind") == "var_ref":
                saved = store.deref(VariableRef.model_validate(value))
                inherited, origin, value = saved.label, saved.origin, saved.value
            elif isinstance(value, str) and value.startswith("$VAR_"):
                saved = store.deref(value)
                inherited, origin, value = saved.label, saved.origin, saved.value
        if not isinstance(value, (dict, list, str, int, float, bool, type(None))) or (
            isinstance(value, float) and not math.isfinite(value)
        ):
            raise ValueError("Invalid argument type")
        if isinstance(value, str) and "$VAR_" in value:
            raise ValueError("Embedded or recursive reference")
        label = inherited or IfcLabel(confidentiality=C.PUBLIC, integrity=I.TRUSTED_USER)
        children: list[IfcLabel] = []
        if isinstance(value, dict):
            if "__ifc" in value or value.get("kind") == "var_ref":
                raise ValueError("Untrusted envelope")
            obj: JsonObject = {}
            for name, item in value.items():
                if "$VAR_" in name:
                    raise ValueError("Variable key")
                child = path + "/" + name.replace("~", "~0").replace("/", "~1")
                obj[name], sub = visit(item, child, name, inherited)
                children.append(sub)
            value = obj
        elif isinstance(value, list):
            array: list[JsonValue] = []
            for index, item in enumerate(value):
                resolved, sub = visit(item, f"{path}/{index}", str(index), inherited)
                array.append(resolved)
                children.append(sub)
            value = array
        if children:
            label = join_labels(*children)
        if path:
            labels[path] = label
            rule = requirements.get(path)
            ceiling = rule.max_confidentiality if rule else C.INTERNAL
            floor = rule.min_integrity if rule else I.UNTRUSTED_DOCUMENT
            if _CONTROL.search(key) and integrity_rank(floor) < integrity_rank(I.TRUSTED_USER):
                floor = I.TRUSTED_USER
            if key.lower() in _EGRESS and ceiling == C.CONFIDENTIAL_PII:
                ceiling = C.INTERNAL
            requirement = SinkRequirement(max_confidentiality=ceiling, min_integrity=floor)
            if not can_flow_to(label, requirement):
                violations.append(
                    TaintViolation(
                        id="violation_" + secrets.token_hex(12),
                        session_id=store.session_id,
                        sink=path,
                        requirement=requirement,
                        actual=label,
                        origin=origin,
                        action="blocked",
                        at=store.clock(),
                    )
                )
        return value, label

    try:
        resolved, _ = visit(args, "", "")
    except (ValueError, KeyError, TypeError, RecursionError):
        return SinkCheckResult(False, labels)
    ok = not violations and isinstance(resolved, dict)
    return SinkCheckResult(ok, labels, violations, resolved if ok and isinstance(resolved, dict) else None)
