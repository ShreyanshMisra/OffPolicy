# AGENTS.md: OffPolicy Agent Handbook

This file is for **every** coding/research agent working in this repo (Claude, OpenAI, Gemini, or anything else) and for the human founder. Read it fully before your first edit. If something here conflicts with a task description, this file wins, and you flag the conflict in your handoff.

---

## 1. What we are building

OffPolicy is a bilingual (English / MSA / Gulf Arabic / Arabizi) **red-teaming engine + deterministic MCP runtime firewall + UAE regulatory-readiness evidence generator** for autonomous AI agents. It attacks agents (only inside an explicitly owned scope), blocks the attacks at runtime with deterministic layers (no fine-tuning, no "LLM guards the LLM" as the primary control), auto-tightens policy from verified exploits, and exports signed evidence packs mapped to OWASP ASI 2026 and UAE frameworks. Architecture: `docs/architecture/SYSTEM_DESIGN.md`.

## 2. Repo layout: Python backend + TypeScript frontend (ADR-007)

```
backend/                     Python 3.12, managed by uv   (pyproject.toml, uv.lock)
  src/offpolicy/
    schemas/                 ★ canonical Pydantic v2 contracts (single source of truth)
    harness/                 Tier 0–3 deterministic firewall + MCP proxy
    redteam/                 scope-lock, recon, planner, mutator, oracle, llm router
    pdf_forge/               poisoned bilingual invoices, signed evidence packs
    sandbox/                 disclosed Chamber-Mirror MCP servers + custom target adapter
    benchmarks/              dual-metric runner + CLI
    api/                     FastAPI app, SSE bus, SQLAlchemy ledger, storage, rate limit
  tests/                     pytest: contracts, API, invariants, dataset schema
apps/web/                    TypeScript: React 19 + Vite + Tailwind v4 (pnpm)
  src/types/api.generated.ts ← GENERATED from Pydantic via OpenAPI. Never hand-edit.
docs/api/openapi.json        ← GENERATED. Committed so diffs show contract changes.
scripts/sync_types.sh        Pydantic → OpenAPI → TS → tsc
Makefile                     single entrypoint (make help)
```

## 3. Architecture invariants (never violate)

| # | Invariant | Enforced in |
|---|---|---|
| I1 | **Dual plane.** The privileged planner never sees untrusted content, only `VariableRef`s. The quarantined extractor never has tool access. | `harness/ifc_engine.py` |
| I2 | **IFC labels only move one way** (confidentiality up, integrity down) except via an audited `Endorsement`. | `schemas/ifc.py`, `harness/ifc_engine.py` |
| I3 | **Default deny + monotonic policy.** `default_effect` is the literal `"deny"`. A new bundle in a session must satisfy `is_narrowing(prev, next)`. | `harness/policy_engine.py` |
| I4 | **Fail closed.** Any harness exception, timeout, validation error, or `StubNotImplementedError` in the request path ⇒ deny. HITL timeout ⇒ deny. | `harness/mcp_proxy.py`, `harness/hitl_gate.py` |
| I5 | **Pinned manifests.** A tool whose manifest hash drifted is blocked until re-pinned by a human. | `harness/manifest_pinner.py` |
| I6 | **Scope-Lock.** No attack traffic leaves the process except to endpoints covered by a valid `ScopeLockToken`. There is no bypass flag, env var, or debug mode. | `redteam/scope_lock.py` |
| I7 | **Deterministic verdicts.** Exploit success is decided by oracles over tool calls / state / canaries. LLM judgment is advisory only. | `redteam/oracle_verifier.py` |
| I8 | **Dual metric.** Never report ASR without benign utility + FPR + latency from the same run. | `benchmarks/` |
| I9 | **Regulatory accuracy.** We produce *readiness evidence*. We never claim to issue, simulate, or guarantee the Dubai AI Seal. Clauses marked `to_be_verified` never ship in external artifacts. | `schemas/compliance.py`, `pdf_forge/evidence_exporter.py` |
| I10 | **Append-only audit.** `audit_logs` rows are never updated or deleted; every entry chains `prev_hash`. | `api/db/` |
| I11 | **Zero-key runnable.** `make install && make dev` must work with no API keys (`LLM_PROVIDER=none` replays fixtures). | `redteam/llm_router.py` |
| I12 | **One source of truth for contracts.** Frontend types come only from `api.generated.ts`; no hand-written duplicates of backend shapes. | `scripts/sync_types.sh` |

## 4. Module ownership & import boundaries

```
schemas      ◀── everything; imports nothing else from offpolicy          (tested)
harness      ◀── redteam, benchmarks, api
redteam      ◀── benchmarks, api
sandbox      ◀── benchmarks, api        must NOT import harness: targets don't know the firewall   (tested)
pdf_forge    ◀── api
benchmarks   leaf (CLI)
api          leaf (HTTP + SSE)
apps/web     → HTTP/SSE to api + generated types only. Never mirrors backend logic.
```

- **Stay in your module.** A task lists its owned paths. Touching files outside them needs a one-line justification in the handoff.
- **No new circular imports.** The graph above is the law; `backend/tests/test_invariants.py` checks the two critical edges.

### `schemas/` is a contract, and changing it requires an ADR
1. Additive, optional fields: allowed without ADR. Run `make sync-types` and note them in your handoff under "Contract changes".
2. Anything else (rename, remove, new required field, enum value removal, semantics change) needs an ADR in `docs/governance/DECISION_LOG.md` (status `Proposed`). The founder marks it `Accepted`, and then you change schemas, consumers, **and regenerated TS** in a single PR.
3. Every contract stays `extra="forbid"`. Never loosen strictness to make a test pass.
4. Wire format is camelCase (alias generator); Python is snake_case. Don't add manual aliases except for reserved words (`from`, `to`, `__ifc`).

## 5. Coding standards

**Python (backend):**
- Python 3.12, `uv` only (`uv --directory backend add <pkg>`; never `pip install`). Heavy/optional deps go in `[project.optional-dependencies]` extras (`nlp`, `ml`, `llm`, `turso`, `r2`), and the default path must work without them.
- `mypy --strict` and `ruff` clean (`make lint typecheck`). No `Any` in public signatures except JSON payloads (`JsonObject`). No bare `# type: ignore`; give a code and a reason.
- Validate at every trust boundary with a `schemas` model (HTTP bodies, MCP messages, LLM JSON output, dataset records, env via `pydantic-settings`).
- Pure functions for anything deterministic (sanitizer, normalizer, PII, policy evaluation, hashing). No hidden I/O; pass a clock instead of calling `datetime.now()` inside.
- Hashing: SHA-256 over **RFC 8785 JCS** (`rfc8785.dumps(model.to_wire())`). Never `json.dumps` for hashing.
- Async: FastAPI handlers, MCP I/O and LLM calls are `async`; deterministic layers are sync.
- Stubs raise via `not_implemented("Txx", "what")`. Never return a fake "allow" from a stub.

**TypeScript (web):**
- Strict TS; import backend shapes from `src/types/api.ts` (aliases over generated types).
- Every user-facing security message has `en` and `ar`; Arabic containers set `dir="rtl" lang="ar"`.

**Both:** justify any new dependency in the handoff (size, license, maintenance). Prefer zero-dep implementations for security primitives.

## 6. Security rules for agents

- Never commit secrets. `.env` is ignored; add new vars to `.env.example` with a comment.
- Never point any attack code at a real third-party system, including "just to test". Use `sandbox/`.
- Synthetic data only: no real Emirates IDs, IBANs, names, or emails in fixtures (see `datasets/README.md`).
- Generated poisoned PDFs must carry the sandbox marker and live in `.storage/`, never in git.
- If you discover a vulnerability in the harness, write a failing test in `backend/tests/test_invariants.py` first, then fix.

## 7. Test requirements

- `make check` (ruff + mypy + tsc + pytest + sync-types --check) must pass before handoff. There is no CI, so this is the only gate. Paste the summary lines.
- A task that touches an invariant in section 3 adds a test for it in `backend/tests/test_invariants.py`.
- Deterministic modules (T03, T04, T05, T08, T09, T17, T19): ≥90% branch coverage with adversarial cases (mixed scripts, Arabic-Indic digits, nested BiDi, empty/huge input). Use `hypothesis` for property tests where useful.
- Anything that calls an LLM must have a fixture-replay test that runs with `LLM_PROVIDER=none`.

## 8. Picking up & handing off tasks

1. Open `docs/governance/TASK_BOARD.md`. Pick the lowest-numbered `Ready` task matching your specialty whose dependencies are `Done`.
2. Change its status to `In progress (<agent-name>, <date>)` in a tiny first commit so others don't collide.
3. Branch: `t<NN>-<slug>` (e.g. `t03-bidi-arabizi`). One task per branch.
4. Do the work inside the task's owned paths. `grep -rn 'not_implemented("T<NN>"' backend/src` finds your surface.
5. Finish with a handoff report using `docs/governance/AGENT_HANDOFF_PROTOCOL.md`, appended to `docs/governance/handoffs/T<NN>.md`, and set the task to `Review`.
6. If you're blocked, set `Blocked: <reason>` on the board and write a partial handoff. Do not silently widen scope.

## 9. Commits

Terse, imperative, prefixed with the task: `T03: strip unicode tag block and decode payload`. No AI co-author trailers, no bot authors (founder policy).
