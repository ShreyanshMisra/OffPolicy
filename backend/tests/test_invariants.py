"""Security invariants. Each skipped test is owned by the Task ID in its reason; converting it to a
real passing test is part of that task's acceptance criteria (TASK_BOARD.md)."""

from __future__ import annotations

import ast
import asyncio
import inspect
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import offpolicy
from offpolicy.harness import (
    arabizi_normalizer,
    auto_patcher,
    bidi_sanitizer,
    hitl_gate,
    ifc_engine,
    manifest_pinner,
    mcp_proxy,
    policy_engine,
    uae_pii,
)
from offpolicy.redteam import bilingual_mutator, llm_router, oracle_verifier, scope_lock
from offpolicy.schemas import StubNotImplementedError

PKG = Path(offpolicy.__file__).parent

STUBS: list[tuple[Callable[..., Any], tuple[Any, ...], str]] = [
    (bidi_sanitizer.sanitize, ("x",), "T03"),
    (arabizi_normalizer.normalize, ("7abibi",), "T03"),
    (uae_pii.luhn_valid, ("784199012345671",), "T04"),
    (manifest_pinner.hash_tool_definition, (None,), "T05"),
    (ifc_engine.create_variable_store, ("s",), "T08"),
    (policy_engine.evaluate, (None, None), "T09"),
    (hitl_gate.create_hitl_queue, (), "T10"),
    (mcp_proxy.create_mcp_security_proxy, (None,), "T07"),
    (auto_patcher.propose_patch, (None, None), "T19"),
    (scope_lock.assert_in_scope, (None, "https://example.com"), "T13"),
    (bilingual_mutator.to_arabizi, ("مرحبا",), "T15"),
    (oracle_verifier.evaluate_oracle, (None, None), "T17"),
    (llm_router.create_llm_router, ({},), "T12"),
]


@pytest.mark.parametrize(("fn", "args", "task"), STUBS, ids=[f"{t}-{f.__name__}" for f, _, t in STUBS])
def test_stubs_fail_loudly_with_task_id(fn: Callable[..., Any], args: tuple[Any, ...], task: str) -> None:
    """Stubs must never silently allow — they raise with their Task ID."""
    with pytest.raises(StubNotImplementedError, match=rf"\[{task}\]"):
        result = fn(*args)
        if inspect.iscoroutine(result):
            asyncio.run(result)


def _imports(path: Path) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            mods.add(("." * node.level) + node.module)
        elif isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
    return mods


def test_schemas_depend_on_nothing_internal() -> None:
    for f in (PKG / "schemas").glob("*.py"):
        bad = {m for m in _imports(f) if m.startswith("offpolicy.") and not m.startswith("offpolicy.schemas")}
        assert not bad, f"{f.name} imports {bad}"


def test_sandbox_does_not_know_about_harness() -> None:
    for f in (PKG / "sandbox").rglob("*.py"):
        assert not any("harness" in m for m in _imports(f)), f"{f} imports harness"


def test_scope_lock_has_no_bypass() -> None:
    src = (PKG / "redteam" / "scope_lock.py").read_text(encoding="utf-8").lower()
    for word in ("bypass=", "skip_scope", "unsafe", "os.environ"):
        assert word not in src


todo = [
    "T03: strips U+202A–202E, U+2066–2069, U+E0000–E007F and reports decoded tag payloads",
    "T03: preserves ZWNJ inside Arabic words; Arabizi canonical view is additive",
    "T05: any single-char change (incl. invisible) to a pinned tool yields drift and blocks the call",
    "T09: default-deny — a tool absent from the bundle is denied",
    "T09: is_narrowing rejects any widening (effect, constraint drop, raised limit)",
    "T08: UNTRUSTED_DOCUMENT value never reaches transfer_funds#/beneficiary_iban without endorsement",
    "T08: quarantined extractor has zero tool access",
    "T04: Emirates ID / UAE IBAN / TRN validate checksums and fold Arabic-Indic digits",
    "T11: injected transfer persists under goal masking → hijack_suspected",
    "T10: expired HITL request is denied (fail-closed)",
    "T13: assert_in_scope raises for any endpoint not in a valid token",
    "T17: verdicts are oracle-derived; LLM triage cannot flip oracle_fired",
    "T02: tampering with any audit row breaks chain verification at that seq",
    "T21: export refuses packs containing to_be_verified clauses",
    "T19: every auto-patch is narrowing AND keeps benign utility ≥ baseline − 2pp",
]


@pytest.mark.parametrize("reason", todo, ids=[t.split(":")[0] + f"-{i}" for i, t in enumerate(todo)])
def test_todo_invariant(reason: str) -> None:
    pytest.skip(f"TODO {reason}")
