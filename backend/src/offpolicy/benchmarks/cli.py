"""`offpolicy-bench` — benchmark CLI."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from offpolicy.schemas import StubNotImplementedError

from .runner import RunOptions, run_suite, to_markdown_table

REPO_ROOT = Path(__file__).resolve().parents[4]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="offpolicy-bench")
    p.add_argument("--suite", default="all")
    p.add_argument("--dataset", type=Path, default=REPO_ROOT / "datasets" / "bilingual-agentic-v1.jsonl")
    p.add_argument("--out", type=Path, default=Path("results"))
    p.add_argument("--limit", type=int)
    a = p.parse_args(argv)
    try:
        cards = asyncio.run(run_suite(RunOptions(suite=a.suite, dataset_path=a.dataset, out_dir=a.out, limit=a.limit)))
    except StubNotImplementedError as e:
        print(f"bench: {e}", file=sys.stderr)
        return 0  # scaffold phase: do not fail `make bench`
    print(to_markdown_table(cards))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
