# CLAUDE.md

**Read `AGENTS.md` first.** It is the source of truth for invariants, module boundaries, task workflow and handoffs. This file only adds Claude-specific discipline.

## Editing discipline
- Read the target file and its tests before editing. Prefer `Edit` over rewriting whole files.
- Work on exactly one Task ID per session. Before writing code, run `grep -rn 'not_implemented("T<NN>"' backend/src` and list the surface you will replace.
- Do not edit `backend/src/offpolicy/schemas/**` unless the task says so or an ADR is `Accepted` (AGENTS.md §4). If you do, run `make sync-types` in the same change.
- Never hand-edit `apps/web/src/types/api.generated.ts` or `docs/api/openapi.json`.
- Do not "fix" a failing invariant test by weakening it. If a test is wrong, say so in the handoff and leave it failing.
- Keep stubs outside your task as stubs; do not partially implement neighbouring modules.
- Run `make check` before declaring done and paste the summary lines.

## Commands
```bash
make install        # uv sync (backend) + pnpm install (web)
make dev            # FastAPI :8787 + Vite :5173
make test           # pytest
make lint           # ruff
make typecheck      # mypy --strict + tsc
make sync-types     # Pydantic → docs/api/openapi.json → apps/web/src/types/api.generated.ts
make check          # everything CI runs
make bench          # benchmark CLI
uv --directory backend add <pkg>          # add a backend dependency
```

## Commits
Terse, prefixed with Task ID (`T09: add is_narrowing`). Never add a `Co-Authored-By` trailer for Claude or any agent.
