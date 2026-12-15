"""Export the OpenAPI document, enriched with every canonical contract in
``offpolicy.schemas.registry`` so the generated TypeScript covers the full contract surface.

    uv run offpolicy-export-openapi ../docs/api/openapi.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pydantic.json_schema import models_json_schema

from offpolicy.schemas.registry import CONTRACT_MODELS

from .main import create_app
from .settings import REPO_ROOT

REF_TEMPLATE = "#/components/schemas/{model}"


def build_openapi() -> dict[str, Any]:
    spec = create_app(with_lifespan=False).openapi()
    components = spec.setdefault("components", {}).setdefault("schemas", {})
    _, contracts = models_json_schema(
        [(m, "serialization") for m in CONTRACT_MODELS], ref_template=REF_TEMPLATE, by_alias=True
    )
    for name, schema in contracts.get("$defs", {}).items():
        components.setdefault(name, schema)
    return spec


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    out = Path(args[0]) if args else REPO_ROOT / "docs" / "api" / "openapi.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build_openapi(), indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
