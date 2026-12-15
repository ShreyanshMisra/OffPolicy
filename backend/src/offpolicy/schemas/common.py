"""Primitive types shared by every contract module.

OWNER: schemas (canonical contract layer). Breaking changes require an ADR — see AGENTS.md §3.

Wire format is camelCase JSON (via ``alias_generator``); Python code uses snake_case.
``extra="forbid"`` on every contract → JSON Schema ``additionalProperties: false``.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, NoReturn

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, StringConstraints
from pydantic.alias_generators import to_camel


class Contract(BaseModel):
    """Base class for every canonical contract model."""

    model_config = ConfigDict(
        extra="forbid",
        alias_generator=to_camel,
        populate_by_name=True,
        serialize_by_alias=True,
        validate_default=True,
        # Output schemas mark defaulted fields as required (they are always serialized), so
        # discriminators like `type`/`kind` are non-optional in the generated TypeScript.
        json_schema_serialization_defaults_required=True,
    )

    def to_wire(self) -> dict[str, Any]:
        """camelCase JSON-compatible dict (what goes over HTTP/SSE and into hashes). Nulls are kept so the
        wire shape always matches the published schema."""
        return self.model_dump(mode="json", by_alias=True)


Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
"""Lowercase hex SHA-256 digest (64 chars)."""

IsoDateTime = AwareDatetime
"""Timezone-aware ISO-8601 timestamp."""

Id = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")]
"""Opaque identifier. Prefix conventions: run_, sess_, pol_, trace_, ev_ …"""

TaskId = Annotated[str, StringConstraints(pattern=r"^T\d{2}$")]

JsonObject = dict[str, JsonValue]

Rate = Annotated[float, Field(ge=0.0, le=1.0)]
"""Value in the closed interval [0, 1]."""

JSON_POINTER_RE = re.compile(r"^(/[^/]*)+$")
JsonPointer = Annotated[str, StringConstraints(pattern=r"^(/[^/]*)+$")]

GENESIS_HASH = "0" * 64


class StubNotImplementedError(NotImplementedError):
    """Raised by architectural stubs. Grep ``not_implemented("Txx"`` to find a task's surface.

    The MCP proxy MUST treat this (and any exception) as DENY — never fail open.
    """

    def __init__(self, task_id: str, what: str | None = None) -> None:
        self.task_id = task_id
        suffix = f": {what}" if what else ""
        super().__init__(f"[{task_id}] not implemented{suffix} — see docs/governance/TASK_BOARD.md")


def not_implemented(task_id: str, what: str | None = None) -> NoReturn:
    raise StubNotImplementedError(task_id, what)
