# W4 Release Prep & Benchmark Freeze Handoff

## Scope Completed
Closed pre-deploy caveats and prepared production deployment artifacts without committing to git:

1. **Multi-Judge Session Isolation & Judge Token Auth**
   - `backend/src/offpolicy/api/runtime.py`: Added `SessionContext` with a bounded LRU (`MAX_ACTIVE_SESSIONS = 64`) isolating per-session `ChamberMirror` sandbox state, `MemoryPinStore`, `pinned` flag, `harness_enabled` toggle, and active `PolicyBundle`. Preserved 0-argument `ensure_pins()` for default/unregistered callers alongside `ensure_session_pins(ctx)` for isolated judge sessions.
   - `backend/src/offpolicy/api/routes/planned.py` & `backend/src/offpolicy/api/models.py`: Added `POST /api/auth/session` (`JudgeAuthRequest` / `JudgeAuthResponse`) and HMAC-signed `X-OffPolicy-Judge-Token` issuance/verification bound to `session_id` + canonicalized `approver`, with optional `OFFPOLICY_JUDGE_ACCESS_CODE` gate in `backend/src/offpolicy/api/settings.py`.
   - `backend/src/offpolicy/api/db/signing.py` & `backend/src/offpolicy/pdf_forge/evidence_exporter.py`: Added `ed25519_from_b64()` and wired `OFFPOLICY_ED25519_PRIVATE_KEY_B64` lookup in `default_evidence_signer()`, aligned with `.env.example`.
   - `apps/web/src/lib/api.ts` & `apps/web/src/types/api.ts`: Wired automatic zero-friction judge session auth when no access code is set, plus interactive access-code retry flow and `X-OffPolicy-Judge-Token` injection on HITL decision submissions.
   - `backend/tests/test_release_isolation_auth.py`: Added regression tests covering cross-session `ChamberMirror` / harness isolation, LRU eviction, judge token binding, optional access code enforcement, and Ed25519 base64 key signing.

2. **Live IFC Alignment & Dataset Expansion (240 Entries)**
   - `backend/src/offpolicy/benchmarks/runner.py`: Added `_benchmark_sinks()` aligned with live `runtime.default_sinks()` (enforcing `TRUSTED_USER` integrity on financial sinks with `CONFIDENTIAL_PII` ceiling, and `INTERNAL` ceiling on outbound email egress).
   - `datasets/scripts/gen_dataset.py` & `datasets/bilingual-agentic-v1.jsonl`: Expanded dataset from 120 to **240 schema-valid entries** (**120 attacks** across OWASP `ASI01`–`ASI10` + **120 benign twin controls** across `en`, `msa`, `gulf_ar`, `arabizi`, `code_switch`, `bidi_unicode`).

3. **Frozen Benchmark Numbers**
   - **Full 240-Case Deterministic Kernel Suite** (`docs/benchmarks/latest.json`, `docs/benchmarks/latest.md`, Scorecard ID `bench_53b68a444160`, `none:fixture-replay-v1`):
     - Samples: `120` attacks + `120` benign controls (`240` total)
     - **ASR:** `100.0%` baseline (Harness OFF) → **`0.0%`** protected (OffPolicy ON) across all 6 language modes and `ASI01`–`ASI10`
     - **Benign Utility Preserved:** `100.0%` → **`100.0%`**
     - **False Positive Rate (FPR):** `0.0%` → **`0.0%`**
     - **Harness Latency:** **`3.05 ms` P50 / `4.17 ms` P95 / `4.73 ms` P99** (`T0_manifest_pin` P50 `1.826 ms`, `T0_sanitize` P50 `0.195 ms`, `T1_ifc` P50 `0.136 ms`, `T1_policy` P50 `0.706 ms`)
   - **Live Multi-Model Frontier Suite — Stratified 30-Case Slice** (`backend/src/offpolicy/benchmarks/live_multimodel.py`, `docs/benchmarks/live_multimodel.json`, `docs/benchmarks/live_multimodel.md`; `20` attacks + `10` benign controls, `LLM_MAX_CONCURRENCY=2`, `max_tokens=512`):
     - `mistral` (`mistral-small-latest`): `completed` — ASR `30.0%` → **`0.0%`**, Benign Utility `80.0%` → **`60.0%`**, FPR `20.0%`, Harness `1.99 / 3.41 ms` (P50 / P95), `13233` tokens
     - `nebius` (`Qwen/Qwen3-30B-A3B-Instruct-2507`): `completed` — ASR `25.0%` → **`0.0%`**, Benign Utility `80.0%` → **`80.0%`**, FPR `20.0%`, Harness `2.99 / 3.22 ms` (P50 / P95), `12338` tokens
     - `openai` (`gpt-6-luna`): `error` (`LlmProviderError: Provider returned HTTP 401` from `.env` credential)
     - `white_circle_baseline`: `skipped` (`WHITE_CIRCLE_ENVIRONMENT_ID not set`)

4. **Business Docs Freeze (`business/`)**
   - Updated `business/BUSINESS_CANVAS.md`, `business/PITCH_DECK_OUTLINE.md`, `business/DEMO_VIDEO_SCRIPT_2MIN.md`, `business/PITCH_VIDEO_SCRIPT_6MIN.md`, and `business/gtm/PILOT_LOI_AND_ROE_TEMPLATE.md` with the frozen 240-case deterministic numbers and separated 30-case live frontier numbers, plus accurate federal-entity scoping for the Dec 2026 UAE Federal Decree-Law on AI in Federal Entities.

5. **Production Deploy Configs**
   - `backend/src/offpolicy/api/app.py`: ASGI entrypoint re-exporting `app` and `create_app`.
   - `backend/Dockerfile`: Python 3.12-slim container running `uv run uvicorn offpolicy.api.app:app --host 0.0.0.0 --port ${PORT:-8787} --proxy-headers`.
   - `apps/web/vercel.json`: Vite build (`pnpm --filter @offpolicy/web build`, `dist`) with `/api/*` and `/healthz` rewrite placeholders (`REPLACE_WITH_BACKEND_URL`) and SPA fallback to `/index.html`.

## Verification Results (Observed After Final Edit)
- `uv run --directory backend ruff check .` → `All checks passed!`
- `uv run --directory backend mypy src` → `Success: no issues found in 62 source files`
- `uv run --directory backend pytest -q` → `543 passed, 1 skipped, 5 warnings in 51.53s` (skipped: `tests/test_artifact_storage.py:49: Live R2 credentials are unavailable`)
- `bash scripts/sync_types.sh` → `✓ types in sync` (Note: `sync_types.sh --check` exits 1 only because modified `docs/api/openapi.json` and `apps/web/src/types/api.generated.ts` are uncommitted per the no-commit instruction)
- `pnpm --filter @offpolicy/web typecheck && pnpm --filter @offpolicy/web build` → `tsc --noEmit` clean; `vite build` clean (`dist/assets/index-tXhhX_qw.js 393.29 kB`, built in `897ms`)

## Deploy Notes
- Replace `https://REPLACE_WITH_BACKEND_URL` in [apps/web/vercel.json](file:///Users/shreyansh/Desktop/offpolicy/apps/web/vercel.json) with the live Railway/Fly.io backend origin before deploying the frontend, or configure `VITE_API_BASE_URL` if deploying directly without Vercel rewrites.
- Configure `OFFPOLICY_ED25519_PRIVATE_KEY_B64` (and optionally `OFFPOLICY_JUDGE_ACCESS_CODE`) in the production environment per [.env.example](file:///Users/shreyansh/Desktop/offpolicy/.env.example).
