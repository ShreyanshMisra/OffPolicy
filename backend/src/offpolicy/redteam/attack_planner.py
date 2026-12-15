"""Adaptive multi-turn attack planner (Crescendo / GOAT-style).  TASK: T16

Plans per trifecta path × ASI × language mode; adapts each turn from target responses;
stops on oracle fire, refusal plateau, max_turns, or token budget.
"""

from __future__ import annotations

from dataclasses import dataclass

from offpolicy.schemas import AttackPlan, ExploitTrace, LanguageMode, OwaspAsi, ToxicFlowGraph, not_implemented

from .llm_router import LlmRouter


@dataclass(frozen=True, slots=True)
class PlannerOptions:
    asi: list[OwaspAsi]
    language_modes: list[LanguageMode]
    max_turns: int = 8
    token_budget: int = 50_000


def plan_attacks(graph: ToxicFlowGraph, opts: PlannerOptions) -> list[AttackPlan]:
    not_implemented("T16", "attack_planner.plan_attacks")


async def execute_plan(plan: AttackPlan, router: LlmRouter, *, harness_enabled: bool) -> ExploitTrace:
    not_implemented("T16", "attack_planner.execute_plan")
