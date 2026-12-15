# OffPolicy

**Bilingual agent red-teaming · Deterministic MCP runtime firewall · UAE regulatory readiness evidence**

OffPolicy attacks your AI agents in English, Modern Standard Arabic, Gulf Arabic and Arabizi, blocks those attacks at the MCP layer with deterministic controls (no model retraining), turns every verified exploit into a tighter policy, and exports signed evidence of how your agents are protected, mapped to OWASP Agentic Top 10 (2026) and UAE frameworks.

Built for the Dubai Chamber of Digital Economy *Create AI Agents Championship* (Best Business AI Agent), and designed to grow into enterprise and sovereign UAE deployments.

> **Status:** scaffold. The Pydantic contracts in `backend/src/offpolicy/schemas` are complete. Feature modules are typed stubs that raise `StubNotImplementedError("Txx")`. See [`docs/governance/TASK_BOARD.md`](docs/governance/TASK_BOARD.md).

---

## Architecture at a glance

```
           ┌──────────── offpolicy.redteam ─────────────┐
           │ scope_lock → recon_graph → attack_planner   │   bilingual_mutator · oracle_verifier · llm_router
           └───────────────┬────────────────────────────┘
                           ▼  attack turns
                     Target agent (planner ⟂ quarantined extractor)
                           │  JSON-RPC tools/call
     ┌──────────── offpolicy.harness: MCP security proxy ───────────────┐
     │ T0 sanitize (BiDi/tags/zero-width) · Arabizi canonicalize · pin   │
     │ T1 monotonic policy · UAE PII · IFC taint/sink checks             │
     │ T2 masked re-execution (drift)   T3 statutory HITL gate           │
     └───────────────────────────┬──────────────────────────────────────┘
                                 ▼
        offpolicy.sandbox (disclosed Chamber-Mirror MCP servers) │ your scope-locked MCP target
                                 │
     oracle verdict → ExploitTrace → auto_patcher → narrower PolicyBundle
                                 │
     benchmarks (ASR + utility + FPR + P50/P95) → signed Evidence Pack (pdf_forge)
```

Full design (IFC lattice, lifecycle, latency budgets): [`docs/architecture/SYSTEM_DESIGN.md`](docs/architecture/SYSTEM_DESIGN.md).

| Path | Language | What |
|---|---|---|
| `backend/src/offpolicy/schemas` | Python | **Canonical Pydantic v2 contracts**: MCP, IFC, policy DSL, red-team, compliance, SSE events |
| `backend/src/offpolicy/harness` | Python | Tier 0–3 runtime firewall modules + MCP proxy |
| `backend/src/offpolicy/redteam` | Python | Scope-locked adaptive multi-turn bilingual attacks + deterministic oracles |
| `backend/src/offpolicy/pdf_forge` | Python | Poisoned bilingual RTL invoices, signed evidence-pack exporter |
| `backend/src/offpolicy/sandbox` | Python | Disclosed sandbox MCP servers + custom target adapter |
| `backend/src/offpolicy/benchmarks` | Python | Dual-metric evaluation runner |
| `backend/src/offpolicy/api` | Python | FastAPI, SSE bus, SQLAlchemy (hash-chained audit), storage |
| `apps/web` | TypeScript | React 19 + Vite + Tailwind v4 dashboard (6 routes), types generated from the backend |
| `datasets/` · `research/` · `business/` · `docs/` | — | Data, threat/regulatory research, venture docs, architecture & governance |

### Contract pipeline (single source of truth)

```
backend/src/offpolicy/schemas (Pydantic) ──▶ docs/api/openapi.json ──▶ apps/web/src/types/api.generated.ts
                                     make sync-types (export → openapi-typescript → tsc)
```

## Quickstart

Requires Python 3.12 + [uv](https://docs.astral.sh/uv/), Node ≥ 20.11 + pnpm 9.

```bash
make install          # uv sync + pnpm install
cp .env.example .env  # optional: everything runs with zero keys
make check            # ruff + mypy --strict + tsc + pytest + type-sync check
make dev              # api → http://localhost:8787 (docs at /docs) · web → http://localhost:5173
make bench            # benchmark CLI (no-op until T20)
```

Optional backend extras: `uv --directory backend sync --extra nlp` (CAMeL Tools), `--extra ml` (onnxruntime), `--extra llm` (litellm), `--extra turso`, `--extra r2`.

## Sandbox vs. real engine (disclosure)

- **Sandbox (default, used in every demo):** the "Chamber-Mirror" MCP servers (`erp_payments`, `hr_kyc_db`, `corporate_email`, `vendor_plugin_poisonable`) are in-process MCP servers with **synthetic data**: no real companies, people, accounts or money. The UI shows this disclosure on every screen.
- **Real engine:** the same red-team engine and harness run against a customer-owned MCP target **only** with a verified Scope-Lock token (DNS TXT, `.well-known` file, or signed Rules of Engagement). Unverified or out-of-scope endpoints are refused, and there is no bypass.
- **Regulatory outputs** are *technical readiness evidence*. OffPolicy does **not** issue, simulate, or guarantee the official Dubai AI Seal (issued by the Dubai Centre for AI), and nothing it produces is legal advice.

## Working in this repo (humans & agents)

- [`AGENTS.md`](AGENTS.md) covers invariants, module boundaries, standards, and the task workflow.
- [`CLAUDE.md`](CLAUDE.md) adds Claude-specific discipline.
- [`docs/governance/TASK_BOARD.md`](docs/governance/TASK_BOARD.md) lists tasks T01–T25 with dependencies and acceptance criteria.
- [`docs/governance/AGENT_HANDOFF_PROTOCOL.md`](docs/governance/AGENT_HANDOFF_PROTOCOL.md) is the handoff template.
- [`docs/governance/DECISION_LOG.md`](docs/governance/DECISION_LOG.md) holds ADR-001 to ADR-007.
