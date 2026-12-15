"""Unbuilt entrypoints must fail closed with their task identifier."""

from __future__ import annotations

import pytest

from offpolicy.redteam import attack_planner
from offpolicy.sandbox import custom_target
from offpolicy.schemas import StubNotImplementedError


async def test_custom_target_adapter_is_closed() -> None:
    with pytest.raises(StubNotImplementedError, match=r"\[T13\]"):
        await custom_target.connect_custom_target(None, None)  # type: ignore[arg-type] -- refusal precedes consumption


async def test_campaign_entrypoints_are_closed() -> None:
    with pytest.raises(StubNotImplementedError, match=r"\[T16\]"):
        attack_planner.plan_attacks(None, attack_planner.PlannerOptions([], []))  # type: ignore[arg-type]
    with pytest.raises(StubNotImplementedError, match=r"\[T16\]"):
        await attack_planner.execute_plan(None, None, harness_enabled=True)  # type: ignore[arg-type]
