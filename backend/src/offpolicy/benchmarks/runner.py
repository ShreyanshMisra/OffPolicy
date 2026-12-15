"""Dual-metric benchmark runner.  TASK: T20

For each dataset entry: run with harness OFF and ON against the sandbox target, evaluate with the
deterministic oracle, aggregate into a BenchmarkScorecard. Suites: agentdojo_style (AgentDojo-
compatible task/injection structure), bilingual_arabizi, benign_utility. Fixed seeds; the `none`
LLM provider replays fixtures in CI.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from offpolicy.schemas import BenchmarkScorecard, not_implemented

SuiteId = Literal["agentdojo_style", "bilingual_arabizi", "benign_utility", "custom", "all"]


@dataclass(frozen=True, slots=True)
class RunOptions:
    suite: SuiteId
    dataset_path: Path
    out_dir: Path
    limit: int | None = None
    seed: int = 1337


async def run_suite(opts: RunOptions) -> list[BenchmarkScorecard]:
    not_implemented("T20", "benchmarks.run_suite")


def to_markdown_table(cards: list[BenchmarkScorecard]) -> str:
    not_implemented("T20", "benchmarks.to_markdown_table")
