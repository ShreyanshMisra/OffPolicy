from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
H = "a" * 64


@pytest.fixture
def repo_root() -> Path:
    return REPO_ROOT
