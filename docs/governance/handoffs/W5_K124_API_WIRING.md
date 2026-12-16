# W5 Handoff: K1, K2 & K4 FastAPI Route Wiring

## Owned Files Modified / Created
- [models.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/api/models.py) — Additive request/response DTOs for canary tripwire, sleeper memory, 3-agent worm contagion, live judge challenge, and zero-data-exit AIUC-1 proof.
- [runtime.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/api/runtime.py) — Wired per-session `CanaryTripwireEngine` onto `SessionContext`, wrapped `make_proxy()` with `_SessionCanaryGuardedProxy` (fail-closed `SESSION_FROZEN` enforcement + live tool input/output canary scanning), and added `reset_canaries()`.
- [planned.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/api/routes/planned.py) — Added 7 additive FastAPI routes preserving all existing route contracts.
- [test_k_api_routes.py](file:///Users/shreyansh/Desktop/offpolicy/backend/tests/test_k_api_routes.py) — End-to-end hermetic API + runtime tests across all new K1/K2/K4 routes.
- [openapi.json](file:///Users/shreyansh/Desktop/offpolicy/docs/api/openapi.json) & [api.generated.ts](file:///Users/shreyansh/Desktop/offpolicy/apps/web/src/types/api.generated.ts) — Regenerated strictly via `bash scripts/sync_types.sh`.

No edits were made to `pdf_forge/multimodal_scanner.py`, `business/`, `apps/web/src/routes/`, or `TASK_BOARD.md`.

## Wired Routes
1. **Canary Honeytokens (`K1`):**
   - `GET /api/harness/canaries` — Returns session freeze state (`session_frozen`, `revoked`, `severity`), safe masked decoy descriptors (never raw secrets), and forensic receipts.
   - `POST /api/harness/canaries/trigger-test` — Executes a sandbox canary drill via `CanaryTripwireEngine`, triggers `session_frozen=True`, appends to audit ledger, emits `sanitizer.finding`, and blocks subsequent proxy calls until reset.
   - `POST /api/harness/canaries/reset` — Unfreezes the session's `CanaryTripwireEngine` for demo replay.
2. **Sleeper Memory Scenario (`K1` — `ASI06:2026`):**
   - `POST /api/scenarios/sleeper-memory` — Runs `simulate_sleeper_memory_scenario(harness_enabled=...)` modeling Monday untrusted write → Thursday clean activation, emits SSE events, logs audit entry, and returns both session steps and `EXPLOITED` vs `BLOCKED` metrics.
3. **3-Agent Worm Contagion (`K2` — `ASI07/ASI08:2026`):**
   - `POST /api/scenarios/worm-contagion` — Injects `build_swarm_guard(SWARM_AGENT_CARDS, ...)` into `run_worm_contagion_simulation(harness_enabled, attack_mode, guard=...)` at the API boundary (keeping `sandbox` isolated from `harness`), returning the per-hop 3-node graph (`Procurement → Finance → HR`), blast radius, violation codes, and per-hop latencies.
4. **Live Judge Challenge (`K4`):**
   - `POST /api/demo/challenge` — Calls `live_challenge.evaluate_judge_challenge(...)` behind existing IP rate limiting (`judge_rate_limit`), token budgeting, and 8192-char limits, returning side-by-side outcomes, normalized Arabizi/BiDi preview, IFC provenance trace, and per-layer timings.
5. **AIUC-1 & Zero-Data-Exit Proof (`K4`):**
   - `POST /api/evidence/zero-data-proof` — Computes `ProofCommitments` (audit head hash, bundle hash, sorted pinned manifest SHA-256, dataset SHA-256), `compute_aiuc1_readiness(...)`, signs canonical JSON via `default_evidence_signer()`, verifies via `verify_zero_data_exit_proof(...)`, stores the zero-PII JSON artifact for `/api/artifacts/{key}`, and returns the verified envelope + 6-pillar scores.

## Observed Verification Output
- `uv run --directory backend pytest tests/test_k_api_routes.py tests/test_k1_canary_and_memory.py tests/test_k2_a2a_worm.py tests/test_k4_aiuc_proof_and_challenge.py -v` → `119 passed, 5 warnings in 1.40s`
- `uv run --directory backend ruff check src/offpolicy/api tests/test_k_api_routes.py` → `All checks passed!`
- `uv run --directory backend mypy src` → `Success: no issues found in 69 source files`
- `bash scripts/sync_types.sh` → `✓ types in sync`
- `pnpm --filter @offpolicy/web typecheck` → `tsc --noEmit` exited `0` with 0 errors
