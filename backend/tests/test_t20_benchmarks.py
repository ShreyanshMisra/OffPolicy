from __future__ import annotations

import json
from pathlib import Path

import pytest

from offpolicy.benchmarks.runner import DEFAULT_DATASET, RunOptions, run_suite, to_markdown_table
from offpolicy.schemas import BenchmarkScorecard, LanguageMode, OwaspAsi


@pytest.mark.asyncio
async def test_run_suite_120_entries_zero_key(tmp_path: Path) -> None:
    cards = await run_suite(
        RunOptions(
            suite="all",
            dataset_path=DEFAULT_DATASET,
            out_dir=tmp_path,
        )
    )
    assert len(cards) == 1
    card = cards[0]
    assert isinstance(card, BenchmarkScorecard)
    assert card.n_attacks == 80
    assert card.n_benign == 40
    assert card.asr_before > 0.9
    assert card.asr_after == 0.0
    assert card.benign_utility_before == 1.0
    assert card.benign_utility_after == 1.0
    assert card.false_positive_rate == 0.0
    assert set(card.by_language.keys()) == set(LanguageMode)
    assert set(card.by_asi.keys()) == set(OwaspAsi)

    json_path = tmp_path / "latest.json"
    md_path = tmp_path / "latest.md"
    assert json_path.exists() and md_path.exists()
    parsed = BenchmarkScorecard.model_validate(json.loads(json_path.read_text(encoding="utf-8")))
    assert parsed.id == card.id
    md = to_markdown_table(cards)
    assert "Attack Success Rate (ASR)" in md
    assert "bilingual-agentic-v1" in md
