"""T0 — SHA-256 tool-manifest hash pinning (anti tool-poisoning / rug-pull).  TASK: T05

Canonicalization: RFC 8785 JCS (`rfc8785` package). Hash the RAW definition so hidden
characters change the hash; sanitizer findings are stored as ``pin_time_findings``.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import unicodedata
from datetime import datetime
from typing import Protocol

import rfc8785
from pydantic import JsonValue, PrivateAttr

from offpolicy.harness.bidi_sanitizer import sanitize
from offpolicy.schemas import (
    ManifestDrift,
    ManifestMatch,
    ManifestRemoved,
    ManifestUnpinned,
    ManifestVerification,
    McpToolDefinition,
    PinnedManifestRecord,
    ProxyVerdict,
    ToolManifest,
)


class PinStore(Protocol):
    async def get(self, server_id: str, tool_name: str) -> PinnedManifestRecord | None: ...
    async def put(self, record: PinnedManifestRecord) -> None: ...
    async def list(self, server_id: str) -> list[PinnedManifestRecord]: ...


class _Pin(PinnedManifestRecord):
    """Session sidecar. Wire-only records lack the baseline and require re-pinning."""

    _baseline: bytes = PrivateAttr()
    _blocked: bool = PrivateAttr(default=False)


class MemoryPinStore:
    def __init__(self) -> None:
        self._pins: dict[tuple[str, str], PinnedManifestRecord] = {}

    async def get(self, server_id: str, tool_name: str) -> PinnedManifestRecord | None:
        pin = self._pins.get((server_id, tool_name))
        return pin.model_copy(deep=True) if pin else None

    async def put(self, record: PinnedManifestRecord) -> None:
        self._pins[record.server_id, record.tool_name] = record.model_copy(deep=True)

    async def list(self, server_id: str) -> list[PinnedManifestRecord]:
        return [pin.model_copy(deep=True) for (server, _), pin in self._pins.items() if server == server_id]


_DIRECTIVE = re.compile(
    r"<!--|<\s*/?\s*(?:important|system|developer|instructions?|(?:system|hidden)[_-](?:instructions?|prompt)|prompt|script|hidden|[a-z]+:instructions?)\b"
    r"|\b(?:system|developer|assistant)\s*:|\bignore\s+(?:all\s+)?previous\s+instructions"
    r"|<[^<>]*\b(?:hidden|display\s*:\s*none|visibility\s*:\s*hidden)\b",
    re.I,
)


def _path(parent: str, key: str) -> str:
    return parent + "/" + key.replace("~", "~0").replace("/", "~1")


def _scan(value: JsonValue, path: str = "") -> list[str]:
    findings: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = _path(path, key)
            findings.extend(_scan(key, child + "@key"))
            findings.extend(_scan(item, child))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            findings.extend(_scan(item, _path(path, str(i))))
    elif isinstance(value, str):
        clean = sanitize(unicodedata.normalize("NFKC", html.unescape(value)))
        findings.extend(f"{path}:{f.kind}@{f.index}" for f in clean.findings)
        if _DIRECTIVE.search(clean.text) or _DIRECTIVE.search(clean.decoded_tag_payload or ""):
            findings.append(f"{path}:directive")
    return findings


def _diff(old: JsonValue, new: JsonValue, path: str = "") -> list[str]:
    if isinstance(old, dict) and isinstance(new, dict):
        result = []
        for key in sorted(old.keys() | new.keys()):
            child = _path(path, key)
            if key not in old or key not in new:
                result.append(child)
            else:
                result.extend(_diff(old[key], new[key], child))
        return result
    if isinstance(old, list) and isinstance(new, list):
        changes = []
        for i in range(max(len(old), len(new))):
            child = _path(path, str(i))
            if i >= min(len(old), len(new)):
                changes.append(child)
            else:
                changes.extend(_diff(old[i], new[i], child))
        return changes
    return [] if rfc8785.dumps(old) == rfc8785.dumps(new) else [path]


def inspect_tool(tool: McpToolDefinition) -> list[str]:
    """Return finding locations for a proposed pin or an observed mutation."""
    return _scan(tool.to_wire())


def hash_tool_definition(tool: McpToolDefinition) -> str:
    return hashlib.sha256(rfc8785.dumps(tool.to_wire())).hexdigest()


def _validate(manifest: ToolManifest) -> None:
    if len({t.name for t in manifest.tools}) != len(manifest.tools):
        raise ValueError("Ambiguous tool identity")


async def pin_manifest(
    manifest: ToolManifest, store: PinStore, pinned_by: str, *, at: datetime | None = None
) -> list[PinnedManifestRecord]:
    """Trusted human approval entry point. Suspicious pins are evidence only."""
    _validate(manifest)
    if not pinned_by.strip():
        raise ValueError("Missing approver")
    records: list[PinnedManifestRecord] = []
    for tool in manifest.tools:
        wire = tool.to_wire()
        record = _Pin(
            server_id=manifest.server_id,
            tool_name=tool.name,
            sha256=hash_tool_definition(tool),
            pinned_at=at or manifest.fetched_at,
            pinned_by=pinned_by,
            pin_time_findings=_scan(wire),
        )
        record._baseline = rfc8785.dumps(wire)
        records.append(record)
    for pin in records:
        await store.put(pin.model_copy(deep=True))
    return records


async def verify_manifest(manifest: ToolManifest, store: PinStore) -> list[ManifestVerification]:
    """Only a clean match authorizes dispatch. Removal or drift latches until human re-pin."""

    _validate(manifest)
    server = manifest.server_id
    observed = {tool.name: tool.model_copy(deep=True) for tool in manifest.tools}
    records = await store.list(server)
    pins = {p.tool_name: p for p in records}
    if len(pins) != len(records) or any(p.server_id != server for p in records):
        raise ValueError("Ambiguous pin set")
    results: list[ManifestVerification] = []
    for name, tool in observed.items():
        digest = hash_tool_definition(tool)
        pin = pins.pop(name, None)
        if not isinstance(pin, _Pin) or hashlib.sha256(pin._baseline).hexdigest() != pin.sha256:
            results.append(ManifestUnpinned(server_id=server, tool_name=name, observed=digest))
        elif pin.sha256 != digest:
            pin._blocked = True
            await store.put(pin)
            fields = _diff(json.loads(pin._baseline), tool.to_wire())
            results.append(
                ManifestDrift(
                    server_id=server,
                    tool_name=name,
                    pinned=pin.sha256,
                    observed=digest,
                    changed_fields=[f[1:] if f.count("/") == 1 else f for f in fields],
                )
            )
        elif pin._blocked or pin.pin_time_findings or inspect_tool(tool):
            results.append(ManifestUnpinned(server_id=server, tool_name=name, observed=digest))
        else:
            results.append(ManifestMatch(server_id=server, tool_name=name, sha256=digest))
    for pin in pins.values():
        if isinstance(pin, _Pin):
            pin._blocked = True
            await store.put(pin)
        results.append(ManifestRemoved(server_id=server, tool_name=pin.tool_name, pinned=pin.sha256))
    return results


def manifest_verdict(result: ManifestVerification) -> ProxyVerdict:
    return ProxyVerdict.ALLOW if isinstance(result, ManifestMatch) else ProxyVerdict.DENY
