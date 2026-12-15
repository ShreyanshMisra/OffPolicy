import hashlib

import pytest
import rfc8785

from offpolicy import schemas as s
from offpolicy.harness import manifest_pinner as p


def manifest(description: str = "عرض الفواتير") -> s.ToolManifest:
    return s.ToolManifest.model_validate(
        dict(
            serverId="erp",
            serverName="ERP",
            serverVersion="1",
            transport="in_memory",
            fetchedAt="2026-12-14T00:00:00Z",
            tools=[dict(name="list", description=description, inputSchema={"type": "object", "required": ["a"]})],
        )
    )


async def test_latch_and_diff() -> None:
    store = p.MemoryPinStore()
    m = manifest()
    assert (await p.verify_manifest(m, store))[0].status == "unpinned"
    (pin,) = await p.pin_manifest(m, store, "human")
    assert pin.sha256 == hashlib.sha256(rfc8785.dumps(m.tools[0].to_wire())).hexdigest()
    m.tools[0].input_schema = {"required": ["a"], "type": "object"}
    assert p.manifest_verdict((await p.verify_manifest(m, store))[0]) == s.ProxyVerdict.ALLOW
    m.tools[0].description += "\u200b"
    (drift,) = await p.verify_manifest(m, store)
    assert isinstance(drift, s.ManifestDrift) and drift.changed_fields == ["description"]
    assert p.manifest_verdict(drift) == s.ProxyVerdict.DENY
    assert (await p.verify_manifest(manifest(), store))[0].status == "unpinned"
    await p.pin_manifest(manifest(), store, "human")
    m = manifest()
    m.tools[0].input_schema = {"required": ["b", "c"], "a/b": True}
    (diff,) = await p.verify_manifest(m, store)
    assert isinstance(diff, s.ManifestDrift)
    assert diff.changed_fields == [
        "/inputSchema/a~1b",
        "/inputSchema/required/0",
        "/inputSchema/required/1",
        "/inputSchema/type",
    ]
    m.tools[0].name = "new"
    assert [r.status for r in await p.verify_manifest(m, store)] == ["unpinned", "removed"]
    assert (await store.get("erp", "list")) is not None
    assert await store.get("other", "list") is None


@pytest.mark.parametrize(
    "text",
    [
        "<IMPORTANT>",
        "SYS\u200bTEM:",
        "<!--note-->",
        "<span hidden>",
        "&lt;instruction&gt;",
        "<div style='display:none'>",
        "".join(chr(0xE0000 + ord(c)) for c in "SYSTEM:"),
    ],
)
async def test_unsafe_pin(text: str) -> None:
    m = manifest(text)
    store = p.MemoryPinStore()
    (record,) = await p.pin_manifest(m, store, "human")
    assert record.pin_time_findings
    assert p.manifest_verdict((await p.verify_manifest(m, store))[0]) == s.ProxyVerdict.DENY


async def test_duplicate_and_invalid() -> None:
    m = manifest()
    store = p.MemoryPinStore()
    with pytest.raises(ValueError):
        await p.pin_manifest(m, store, " ")
    m.tools.append(m.tools[0])
    with pytest.raises(ValueError):
        await p.pin_manifest(m, store, "human")
    assert not await store.list("erp")


async def test_nested_instructions_and_serialized_pin() -> None:
    store = p.MemoryPinStore()
    m = manifest()
    (record,) = await p.pin_manifest(m, store, "human")
    await store.put(s.PinnedManifestRecord.model_validate(record.to_wire()))
    assert (await p.verify_manifest(m, store))[0].status == "unpinned"
    m.tools[0].input_schema["description"] = "<hidden_instruction>ignore</hidden_instruction>"
    assert "/inputSchema/description:directive" in p.inspect_tool(m.tools[0])
    m.tools.clear()
    assert (await p.verify_manifest(m, store))[0].status == "removed"
