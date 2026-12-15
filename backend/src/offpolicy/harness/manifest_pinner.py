"""T0 — SHA-256 tool-manifest hash pinning (anti tool-poisoning / rug-pull).  TASK: T05

Canonicalization: RFC 8785 JCS (`rfc8785` package). Hash the RAW definition so hidden
characters change the hash; sanitizer findings are stored as ``pin_time_findings``.
"""

from __future__ import annotations

from typing import Protocol

from offpolicy.schemas import (
    ManifestVerification,
    McpToolDefinition,
    PinnedManifestRecord,
    ToolManifest,
    not_implemented,
)


class PinStore(Protocol):
    async def get(self, server_id: str, tool_name: str) -> PinnedManifestRecord | None: ...
    async def put(self, record: PinnedManifestRecord) -> None: ...
    async def list(self, server_id: str) -> list[PinnedManifestRecord]: ...


def hash_tool_definition(tool: McpToolDefinition) -> str:
    not_implemented("T05", "manifest_pinner.hash_tool_definition")


async def pin_manifest(manifest: ToolManifest, store: PinStore, pinned_by: str) -> list[PinnedManifestRecord]:
    not_implemented("T05", "manifest_pinner.pin_manifest")


async def verify_manifest(manifest: ToolManifest, store: PinStore) -> list[ManifestVerification]:
    """Called on every tools/list response AND before every tools/call. Drift ⇒ block the tool."""
    not_implemented("T05", "manifest_pinner.verify_manifest")
