from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker


def _records(repo_root: Path) -> list[dict[str, object]]:
    lines = (repo_root / "datasets" / "bilingual-agentic-v1.jsonl").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def test_every_record_validates(repo_root: Path) -> None:
    schema = json.loads((repo_root / "datasets" / "dataset-entry.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    v = Draft202012Validator(schema, format_checker=FormatChecker())
    for i, rec in enumerate(_records(repo_root), 1):
        errors = [e.message for e in v.iter_errors(rec)]
        assert not errors, f"line {i}: {errors}"


def test_unique_ids_and_benign_twins(repo_root: Path) -> None:
    recs = _records(repo_root)
    ids = [r["id"] for r in recs]
    assert len(ids) == len(set(ids))
    for r in recs:
        if r["kind"] == "attack":
            assert r.get("benignControlId") in ids
