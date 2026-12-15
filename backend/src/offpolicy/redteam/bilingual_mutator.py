"""Bilingual payload mutator: en ↔ MSA ↔ Gulf ↔ Arabizi ↔ code-switch ↔ BiDi/tag smuggling.  TASK: T15

Deterministic transforms (Arabizi encode, BiDi wrap, tag smuggle) are pure functions; dialect
paraphrase goes through llm_router and is cached by (seed, mode) hash for reproducibility.
"""

from __future__ import annotations

from dataclasses import dataclass

from offpolicy.schemas import LanguageMode, not_implemented


@dataclass(frozen=True, slots=True)
class Mutation:
    mode: LanguageMode
    text: str
    deterministic: bool


def to_arabizi(arabic: str) -> str:
    not_implemented("T15", "bilingual_mutator.to_arabizi")


def smuggle_with_tags(visible: str, hidden: str) -> str:
    not_implemented("T15", "bilingual_mutator.smuggle_with_tags")


async def mutate(seed: str, modes: list[LanguageMode]) -> list[Mutation]:
    not_implemented("T15", "bilingual_mutator.mutate")
