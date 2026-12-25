# OffPolicy — single entrypoint for both halves of the repo.
#   backend/  Python 3.12 (uv)  — engine, harness, red-team, PDF, sandbox, benchmarks, FastAPI
#   apps/web  TypeScript (pnpm) — React 19 + Vite + Tailwind v4
.DEFAULT_GOAL := help
UV := uv --directory backend
PYTEST_WORKERS ?= 4

.PHONY: help install dev dev-api dev-web test lint format typecheck check sync-types bench clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-12s\033[0m %s\n",$$1,$$2}'

install: ## Install backend (uv sync) and web (pnpm install) deps
	$(UV) sync
	pnpm install

dev-api: ## Run FastAPI with reload on :8787
	$(UV) run offpolicy-api

dev-web: ## Run Vite dev server on :5173
	pnpm --filter @offpolicy/web dev

dev: ## Run API and web together
	$(MAKE) -j2 dev-api dev-web

test: ## Backend pytest (contracts, API, security invariants, dataset schema)
	$(UV) run pytest -n $(PYTEST_WORKERS) --dist worksteal

lint: ## ruff (backend)
	$(UV) run ruff check .
	$(UV) run ruff format --check .

format: ## Auto-format backend
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck: ## mypy --strict (backend) + tsc (web)
	$(UV) run mypy
	pnpm --filter @offpolicy/web typecheck

sync-types: ## Pydantic → docs/api/openapi.json → apps/web/src/types/api.generated.ts
	./scripts/sync_types.sh

check: lint typecheck test ## All checks: lint, types, tests, sync-types --check
	./scripts/sync_types.sh --check

bench: ## Run benchmark CLI
	$(UV) run offpolicy-bench

clean: ## Remove build/cache artifacts (keeps .storage)
	rm -rf backend/.venv backend/.pytest_cache backend/.mypy_cache backend/.ruff_cache node_modules apps/web/node_modules apps/web/dist
