#!/usr/bin/env bash
# Pydantic (backend/src/offpolicy/schemas) is the single source of truth.
#   1. FastAPI + contract registry → docs/api/openapi.json
#   2. openapi-typescript          → apps/web/src/types/api.generated.ts
#   3. tsc                         → apps/web must still typecheck
# CI runs this with --check: fails if the committed artifacts are stale.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK=0; [[ "${1:-}" == "--check" ]] && CHECK=1

uv --directory "$ROOT/backend" run offpolicy-export-openapi "$ROOT/docs/api/openapi.json"
pnpm --dir "$ROOT/apps/web" exec openapi-typescript "$ROOT/docs/api/openapi.json" -o "$ROOT/apps/web/src/types/api.generated.ts"
pnpm --dir "$ROOT/apps/web" exec tsc --noEmit

if [[ $CHECK -eq 1 ]] && git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1; then
  if ! git -C "$ROOT" diff --quiet -- docs/api/openapi.json apps/web/src/types/api.generated.ts; then
    echo "✗ generated API types are stale — run 'make sync-types' and commit." >&2
    exit 1
  fi
fi
echo "✓ types in sync"
