# Decision Log (ADRs)

Format: each ADR has Status (`Proposed` | `Accepted` | `Superseded by ADR-NNN` | `Rejected`), Context, Decision, Consequences. New ADRs are appended with the next number. Only the founder moves an ADR to `Accepted`.

---

## ADR-001 — TypeScript pnpm/Turborepo monorepo
- **Status:** Superseded by ADR-007 · 2026-12-14 (contract-first principle retained; backend language changed)
- **Context:** Solo founder + several AI coding agents working in parallel for a 20-day sprint. The MCP SDK, web UI and API all have first-class TypeScript support. Drift between agents' assumptions is the main risk.
- **Decision:** Single TypeScript monorepo (pnpm workspaces + Turborepo). Contract-first: `@offpolicy/shared-types` holds every cross-package type as a Zod schema + inferred type. Internal packages export `src/*.ts` directly (no build step needed for dev/typecheck).
- **Consequences:** One language, one typecheck gate (`pnpm typecheck`). Python-only research tooling (if any) lives outside the runtime path. Contract changes are centralized and reviewable.

## ADR-002 — Real MCP SDK, real JSON-RPC proxy
- **Status:** Accepted · 2026-12-14
- **Context:** A demo that fakes MCP with plain function calls would not transfer to customers and would not show tool poisoning / rug-pulls realistically.
- **Decision:** Use `@modelcontextprotocol/sdk` for both the sandbox servers and the proxy (server facade + upstream clients). Sandbox uses in-memory transport; custom targets use streamable HTTP. The proxy speaks spec-compliant JSON-RPC 2.0 and returns policy blocks as JSON-RPC errors (`-32010…-32016`).
- **Consequences:** Any MCP-compatible agent can sit behind OffPolicy. We inherit SDK version churn — pin the minor version and wrap SDK types at the package boundary.
- **Amended by ADR-007:** the SDK is now the official Python SDK (`mcp`, FastMCP for sandbox servers). Decision otherwise unchanged.

## ADR-003 — Git-stored datasets, optional R2 artifacts
- **Status:** Accepted · 2026-12-14
- **Context:** Benchmark reproducibility needs versioned data; generated PDFs and run logs are large and regenerable.
- **Decision:** Datasets are JSONL in `datasets/`, validated by JSON Schema in CI. Binary artifacts are content-addressed (`<kind>/<sha256>.<ext>`) in `./.storage` by default, Cloudflare R2 when `R2_*` is set.
- **Consequences:** Dataset changes are diffable and reviewable. No secrets or large files in git. Evidence packs reference artifacts by hash, so storage backend is irrelevant to verification.

## ADR-004 — Zero-training, layered deterministic harness
- **Status:** Accepted · 2026-12-14
- **Context:** Fine-tuned classifiers / LLM-as-guard are probabilistic, bypassable in low-resource languages (Gulf Arabic, Arabizi), costly to maintain, and hard to explain to regulators.
- **Decision:** Primary controls are deterministic (sanitization, hash pinning, IFC, monotonic policy, PII checksums, HITL). LLMs appear only in (a) the target agent itself, (b) the quarantined extractor (no tools), (c) masked re-execution for drift verification, (d) the attacker, (e) advisory triage. No model training in scope.
- **Consequences:** Explainable decisions with rule IDs; reproducible benchmarks; works with any model. We must prove utility isn't destroyed → dual-metric benchmarking (Invariant I8).

## ADR-005 — UAE regulatory accuracy & Scope-Lock
- **Status:** Accepted · 2026-12-14
- **Context:** The audience (Dubai Chamber judges, UAE enterprises, government) will punish overclaiming. The Dubai AI Seal is issued by the Dubai Centre for AI; we have no authority to issue it. Offensive tooling must be demonstrably safe.
- **Decision:** (1) Outputs are named "Dubai AI Seal Technical Readiness & Continuous Verification Evidence Pack" with a mandatory literal disclaimer (`EVIDENCE_PACK_DISCLAIMER`). (2) Every regulatory clause carries `verificationStatus`; `to_be_verified` clauses never appear in external outputs. (3) Red-team traffic requires a `ScopeLockToken` (ownership proof); sandbox targets are explicitly disclosed in UI; there is no bypass.
- **Consequences:** Slower to add new clauses (needs source verification). Judges see a credible, honest posture. Scope-Lock is a sales asset for regulated buyers.

## ADR-006 — libSQL (SQLite/Turso) with hash-chained audit ledger
- **Status:** Accepted · 2026-12-14
- **Context:** Need zero-setup local persistence for judges and agents, a path to hosted prod, and tamper-evident audit logs for HITL and policy decisions.
- **Decision:** Drizzle ORM over `@libsql/client`. `DATABASE_URL=file:…` locally, `libsql://…` (Turso) in prod. `audit_logs` is append-only with `prevHash`/`hash` chaining over JCS-canonical entries; head hash is embedded in each evidence pack.
- **Consequences:** No Postgres to install. Tamper-evidence (not tamper-proofing) — prod can additionally anchor head hashes externally (post-MVP). Single-writer constraints acceptable at our scale.
- **Amended by ADR-007:** ORM is SQLAlchemy 2.0 (Alembic migrations) instead of Drizzle; SQLite by default, libSQL/Turso via the optional `sqlalchemy-libsql` dialect (`--extra turso`). Ledger semantics unchanged.

## ADR-007 — Python 3.12 backend (uv), TypeScript frontend, Pydantic as single source of truth
- **Status:** Accepted · 2026-12-14 · Supersedes ADR-001; amends ADR-002 and ADR-006
- **Context:** The core engine needs native access to ecosystems that are Python-first: the official MCP Python SDK (`mcp`), Arabic RTL PDF shaping and inspection (`reportlab` + `arabic-reshaper` + `python-bidi`, `pymupdf`), Arabic NLP (`camel-tools`, NYU Abu Dhabi CAMeL Lab), local inference (`onnxruntime`), and AgentDojo-compatible benchmarking. Maintaining these via Node bindings or subprocesses would cost more than the port, especially early (T01 only).
- **Decision:**
  1. Everything except the UI moves to a single Python 3.12 package `offpolicy` under `backend/src/offpolicy/` (`schemas`, `harness`, `redteam`, `pdf_forge`, `sandbox`, `benchmarks`, `api`), managed with **uv** (`backend/pyproject.toml`, `uv.lock`). One package with enforced import boundaries instead of many micro-packages: lower coordination cost, and the boundaries that matter are tested (`tests/test_invariants.py`).
  2. **Pydantic v2** models in `offpolicy.schemas` are the canonical contracts (`extra="forbid"`, camelCase wire aliases, fail-open values unrepresentable as literals).
  3. **FastAPI** is the API; **SQLAlchemy 2.0** the ORM.
  4. `apps/web` stays TypeScript (React 19 + Vite + Tailwind v4). It never hand-writes backend shapes: `scripts/sync_types.sh` exports OpenAPI (FastAPI routes **plus** every model in `schemas/registry.py`) to `docs/api/openapi.json`, runs `openapi-typescript` → `apps/web/src/types/api.generated.ts`, then `tsc`. Both generated files are committed; `make check` fails if they are stale.
  5. Heavy or platform-sensitive deps are optional extras (`nlp`, `ml`, `llm`, `turso`, `r2`); the default install and the zero-key demo path never require them (Invariant I11).
  6. Quality gates: `ruff`, `mypy --strict` (pydantic plugin), `pytest`; `tsc` for web. Single entrypoint: root `Makefile`.
- **Consequences:**
  - (+) Direct use of the best Arabic/PDF/MCP tooling; one runtime for engine, proxy, red-team and API; simpler deploy (one container).
  - (+) Contract drift between backend and UI becomes a build failure rather than a runtime bug.
  - (−) Frontend loses runtime validation of events (Zod) — mitigated by server-side validation of every event before publish and by dropping unknown event types client-side.
  - (−) OpenAPI splits models used both as request and response into `X-Input` / `X-Output` when defaults differ (serialization schemas mark defaulted fields required so discriminators narrow in TS). Use the aliases in `apps/web/src/types/api.ts`.
  - (−) `camel-tools` needs a separate data download (`camel_data -i …`) — kept optional and off the critical path.
  - Task IDs, acceptance criteria and invariants are unchanged; owned paths on the Task Board now point into `backend/`.
