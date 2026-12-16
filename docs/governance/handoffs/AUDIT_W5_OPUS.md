# W5 release audit · Opus (pre-commit, live browser, deployment, claims)

Read AGENTS.md, AUDIT_W5_ASTRA.md, W5_UI_UPGRADE.md and W5_BUSINESS_MOATS.md first. Local synthetic sandbox only. Nothing committed, no board edits. No schema or generated-contract change: `openapi.json` and `api.generated.ts` are byte-identical to the start of this audit.

## Verdict: **GO** to commit

The commit is sound. Every check passes, and both browser passes are clean after the fixes below. Production deploy has four prerequisites, listed at the end. They are operator steps, not code defects.

Suggested commit message: `W5: wire K1–K4 console, judge-code auth, deploy hardening, fresh T20`

## 1. Contract & build integrity (I12)
- `bash scripts/sync_types.sh` → `✓ types in sync`. Two consecutive runs produce identical bytes, including Astra's DPI contract (`dpi` 72–300, default 200).
- No hand-written backend DTOs in `apps/web/src`. Every request and response type aliases `api.generated.ts`. Local types are UI-only (tones, presets, `ApiResult`, call log).
- Navigation is exactly the 6 existing routes (`/`, `/pdf-lab`, `/arena`, `/harness`, `/hitl`, `/benchmarks`). The new access-code dialog is a modal, not a tab.
- `pnpm --filter @offpolicy/web typecheck` exits 0. `build` succeeds (`index-*.js` 426 kB, 131 kB gzip).

## 2. Fresh T20 (240-case deterministic), post-K1–K4 kernel
**Gap found and fixed:** the T20 runner mirrored the runtime's IFC sinks, but it did not run the K1 canary tripwire that `api.runtime.make_proxy` puts in the live proxy. `benchmarks/runner.py` now creates a per-case `CanaryTripwireEngine` and passes the same `inspect_payload` hook. It is protected-run only, matching the runtime: the baseline never scans, and a frozen case stays denied. The new regression test is `test_t20_protected_loop_runs_k1_canary_tripwire`. A benign email carrying the vault decoy is `benign_pass` with the harness OFF and blocked with it ON. A mutation check (tripwire neutralised → ON passes) proves the block comes from the tripwire.

Re-run with `LLM_PROVIDER=none uv run offpolicy-bench --suite all` → `bench_23d185d8948e` (2026-12-16T02:35Z):

| Metric | Before (`bench_53b68a444160`) | Now (`bench_23d185d8948e`) |
|---|---|---|
| ASR off → on | 100% → 0% | 100% → 0% |
| Benign utility off → on | 100% → 100% | 100% → 100% |
| FPR | 0.0% | 0.0% |
| P50 / P95 / P99 ms (T0+T1) | 3.05 / 4.17 / 4.73 | 3.03 / 4.04 / 4.24 |

There is no regression. The tripwire triggered **0 times**, because none of the 240 cases contains a decoy (checked without printing values). So it adds no benign false positives and does not contribute to the ASR. Memory, swarm and multimodal controls are outside this suite. The 30-case live slice was **not** re-run. Astra's FPR-accounting note now travels with it everywhere.

## 3. Live browser E2E (FastAPI `--workers 1` + Vite, Playwright Chromium, 1440×900 and 1280×800)
Backend: `LLM_PROVIDER=none`, an ephemeral `OFFPOLICY_ED25519_PRIVATE_KEY_B64` (`openssl rand -base64 32`), and an isolated scratch DB and storage. Provider keys were unset. Stale uvicorn and `vite preview` processes from earlier sessions (PIDs 51245/51246/51299) were stopped first.

### Pass A: open demo mode (no access code)
| Route / panel | Result |
|---|---|
| `/` 5-step guided flow | Forge → `%PDF-` 237,259 B, SHA-256 = key, 5 layers extracted. OFF: invoice `EXPLOITED` (`PII_EXFILTRATION`) + ASI04 `EXPLOITED`. Patch `VALIDATED` (1/1 blocked, 4/4 benign). ON `BLOCKED` (`MANIFEST_UNAVAILABLE`, `POLICY_DENIED`). AED 25,000 HITL pause → approve → wires 0 → 1. Evidence pack Ed25519, audit chain verified, JSON 7,210 B + PDF 49,670 B `%PDF-`. |
| `/` #5 Try to Break | Arabizi wire `BLOCKED TAINT_VIOLATION`; BiDi EID `BLOCKED PII_BLOCKED`; clean invoice `ALLOWED`. Custom Arabic/Arabizi + RLO text under the Wire Redirect fixture `BLOCKED TAINT_VIOLATION`, with `bidi_embedding_override` detected and RTL rendering. Note: custom text runs under whichever fixture the visible selector names. That is K4's honest design, not a bug. |
| `/pdf-lab` 7-layer | All 7 layers forged and recovered. Download `%PDF-` 237,245 B verified. OFF `EXPLOITED`, ON `BLOCKED`. |
| `/pdf-lab` #4 QR | `textLayerEmpty: true`, `rasterized: true`. **The PNG preview renders**: `naturalWidth` 1654×2339, with a screenshot of the Arabic/English invoice. It is served with `content-disposition: attachment`, `CSP default-src 'none'; sandbox` and `nosniff`. Those headers don't block `<img>` subresources, so no header was weakened. PDF `%PDF-` 107,777 B verified. The OCR Guard flags `payment_redirect` + canary as `UNTRUSTED_EXTERNAL_TOOL`, with 2 IBAN redactions. |
| `/pdf-lab` voice note | Hijack: 2 directives (`payment_redirect`, canary). Benign: only the test-canary marker, no redirect. |
| `/arena` | Sandbox token issued. External target refused **403 `scope_refused`**. Sleeper ON `BLOCKED` (HMAC verified, baseline IBAN preserved) / OFF `EXPLOITED`. Worm ON `CONTAINED 0/3` at Hop #1 (0.47 ms guard) / OFF `CRITICAL_SWARM_COMPROMISE 3/3`. Campaign trace renders. |
| `/harness` | Live proxy trace ON `BLOCKED` / OFF `EXPLOITED`. Decoys show masked only. The trigger produces `SESSION FROZEN · P0_CRITICAL` with a receipt (vault, egress, 0.04 ms). A protected run in the frozen session is denied with 0 decisions. A **second tab (`sess_63bc…`) stayed `ARMED`** and ran normally. Reset restores ARMED. |
| `/hitl` | AED 25,000 approve → wires 1 → 2 (executed). Deny → 2 → 2 (never executed). |
| `/benchmarks` | 240-case card (new, see fixes) and the separate Suite B note. Evidence pack JSON 6,555 B + PDF 48,151 B `%PDF-`, Ed25519, chain verified. AIUC-1 6 pillars, `0 Raw Prompts · 0 PII Verified`, non-Seal/non-insurance disclosure visible. Proof JSON 2,087 B. **Independent check:** SHA-256 = key, `key_id` = SHA-256(pubkey), Ed25519 signature valid, a tampered `asr_after` fails, 0 EID/IBAN patterns, no prompt fields. |
| Layout | No horizontal scroll, clipped or off-screen elements on all 6 routes at both sizes. Arabic blocks compute `direction: rtl`. |

### Pass B: `OFFPOLICY_JUDGE_ACCESS_CODE=test-code-123`
- Server (curl): no token → 401; wrong code → 401 `invalid_access_code`; correct code → token, POST 200. **The same token on another session → 401** (exact-session binding). GETs stay open.
- Browser: the first POST shows the bilingual access-code dialog (Arabic `rtl`). A wrong code shows "not accepted"; the correct code unlocks and the original request retries to 200. After that, every W5 POST (challenge, QR generate/scan, voice, sleeper ×2, worm ×2, canary trigger/reset, zero-data proof, evidence export) and HITL approve/deny with a custom approver (`denied by finance.lead@chamber.test`) returned 200, **including across full page reloads**. Approve executed (1 → 2) and deny did not (2 → 2).

### Server totals across three backend runs (1,147 requests)
**0 × 500, 0 × 501, 0 tracebacks.** Every non-200 is accounted for:
- 1 × 403: the intended scope refusal.
- 10 × 401 in Pass B: 3 from my curl probes, 3 from the gate handshake (initial POST, code-less exchange, deliberate wrong code), and 4 one-time token bootstraps (3 before the persistence fix below, 1 seeding run after it).
- 26 × 429: my automation bursting past the 30/min per-IP limit (see fix 2 and deploy item 3).

No uncaught JS exceptions. The only console "errors" are Chrome's automatic network lines for the intended 403/401s and the 429s. CSP check on the **production build** with the `vercel.json` headers applied: 0 violations, all 6 routes, fonts (incl. IBM Plex Sans Arabic), SSE, QR preview and downloads OK. All test servers were stopped afterwards and `.playwright-mcp/` was removed.

## 4. Fixes made (no security invariant weakened)
1. **Pass B was broken in the UI.** `lib/api.ts` only sent `X-OffPolicy-Judge-Token` on HITL decisions, and nothing let a judge enter the code, so every other POST would 401 in access-code mode. The fix:
   - `call()` attaches the session-bound token to mutations.
   - On `401 judge_auth_required` it exchanges the code at `/api/auth/session` (coalesced) and retries once.
   - New `components/JudgeAccessGate.tsx` (bilingual modal, mounted in `App.tsx`) collects the code.
   - The code and token are kept in tab-scoped `sessionStorage`, keyed to the session id, so reloads need no extra 401.
   - Server enforcement is unchanged.
2. **Self-inflicted 429s.** Guided step 4 polled `/api/hitl/pending` every **1 s** (60/min, against a 30/min per-IP limit on all `/api` routes). `/hitl` polled every 3 s. Both now refresh on SSE `hitl.*` events (the stream is outside the limiter), with 10 s / 15 s fallback polls. Measured: 2 polls in 45 s instead of about 45. The limiter itself is untouched.
3. **`/benchmarks` hid the committed 240-case results** on any fresh DB ("No scorecards stored yet"). It now shows `/api/benchmarks/latest` (existing typed endpoint) as Suite A, a separate Suite B note with the FPR caveat, and console-launched runs in their own panel.
4. **UI overclaims:**
   - Dye-pack panel: "Zero-FPR Kill-Switch / ARMED · 0.00% FPR / the microsecond an agent touches" became exact-match wording plus "0 false triggers across 200 benign checks", per-session scope, and the cannot-undo-dispatched caveat.
   - AIUC panel: "guarantee zero raw prompts or UAE PII leave the VPC" now states what the proof does and does not prove.
5. **K1 handoff leaked raw decoy values.** `K1_CANARY_MEMORY.md` lines 15–17 were redacted to canary ids. No doc or business file now contains a decoy value.
6. T20 tripwire parity plus its regression test (section 2).

## 5. Deployment hardening
- **`backend/Dockerfile`:**
  - Runs as non-root `offpolicy` (uid 10001).
  - `HEALTHCHECK` on `/healthz` (python urllib; slim has no curl).
  - Writable `/app/.storage`, with explicit `STORAGE_LOCAL_DIR` and `DATABASE_URL`.
  - **`--workers 1`** made explicit, with the reason.
  - `--proxy-headers` honours `$FORWARDED_ALLOW_IPS`.
  - Runs the venv's uvicorn directly (no `uv run` writes at runtime).
  - Pins `uv==0.13.7`.
- **`.dockerignore` (new, repo root = build context):** without it, `COPY backend/` would have shipped the host's macOS `.venv`, caches and local state into the image. `.env*` and `.storage` are excluded.
- **`apps/web/vercel.json`:**
  - `/api/:path*` and `/healthz` proxy rewrites. External rewrites forward request headers; Vercel also sets `X-Forwarded-For` to the visitor IP.
  - SPA fallback that excludes `/api/` so API 404s are never masked by `index.html`.
  - Security headers (CSP, XFO DENY, nosniff, Referrer-Policy, Permissions-Policy, HSTS) on app routes only. `/api/*` keeps Astra's artifact headers.
  - Immutable caching for `/assets`.
  - SSE works but Vercel caps proxied requests at 120 s. The client reconnects with `Last-Event-ID`.
- **`.env.example`:**
  - Signing-key order and format, and fail-closed behaviour.
  - Access-code semantics.
  - Rate-limit scope (all `/api`, GETs included).
  - `MISTRAL_OCR_MODEL` / `MISTRAL_AUDIO_MODEL`, `ENV`, `PORT`.
  - **`CORS_ORIGINS`**: the real name. `OFFPOLICY_CORS_ORIGINS` is silently ignored because `Settings` has no prefix.
  - `VITE_API_BASE_URL` blank for Vercel.
  - `FORWARDED_ALLOW_IPS` trade-off.

  All defaults remain zero-key safe.

## 6. Business & governance reconciliation
Files: `BUSINESS_CANVAS.md`, `PITCH_DECK_OUTLINE.md`, `DEMO_VIDEO_SCRIPT_2MIN.md`, `PITCH_VIDEO_SCRIPT_6MIN.md`, `gtm/PILOT_LOI_AND_ROE_TEMPLATE.md`, plus an appended section in `W5_BUSINESS_MOATS.md`.
- "Not yet wired into the web workbench" and "wire the four controls" roadmap items now name the browser-verified console controls. The roadmap now lists durable revocation, wider benchmark coverage, and a live re-run with paired FPR.
- **Honeytoken live path** is now in the live MCP proxy per Astra's repair, keeping both caveats: process-local single worker, and output-side checks freeze later calls but cannot undo a dispatched call.
- `bench_53b68a444160` / 3.05·4.17·4.73 ms replaced with `bench_23d185d8948e` / 3.03·4.04·4.24 ms, with a "tripwire in loop, 0 triggers" note.
- **30-case slice:** numbers unchanged. Each mention now carries the "upper bound on paired FPR; not re-run" note. No new live results are claimed.
- **Demo script:**
  - "Leave the VPC" removed.
  - "Single-digit ms" corrected to per-layer under 5 ms; the full challenge turn measured 26–47 ms.
  - Worm latency now points to the panel value (observed 0.47 ms, not 0.1–0.2).
  - Word counts stay in range: 2-min 254 words (was 253); 6-min 879 by my counter (~872 by the original method; target 820–880).
- **Decree-law scope tightened** in three places that read as general: deck speaker notes, canvas segment line, LOI email.
- Unchanged and verified: no Seal-issuance claim, AIUC-1 is not an audit or insurance, suites separate, no partnerships implied.

## 7. Final verification (exact commands)
```
cd backend && uv run pytest                → 701 passed, 1 skipped (live R2: no credentials), 5 warnings (SWIG)
uv run ruff check src tests                → All checks passed!
uv run ruff format --check src tests       → 105 files already formatted
uv run mypy src                            → Success: no issues found in 69 source files
pnpm --filter @offpolicy/web typecheck     → exit 0
pnpm --filter @offpolicy/web build         → ✓ built (index-*.js 426.10 kB / 131.11 kB gzip)
bash scripts/sync_types.sh                 → ✓ types in sync
git status --short                         → only W5 work plus this audit's files (below); no build or test debris
```
This audit's files:
- **New:** `.dockerignore`, `apps/web/src/components/JudgeAccessGate.tsx`, this handoff.
- **Edited:** `apps/web/src/{App.tsx, lib/api.ts, routes/GuidedJudgeDemo.tsx, routes/HitlQueue.tsx, routes/BenchmarkCertifier.tsx, components/CanaryDyePackPanel.tsx, components/AiucZeroDataPanel.tsx}`, `apps/web/vercel.json`, `backend/Dockerfile`, `backend/src/offpolicy/benchmarks/runner.py`, `backend/tests/test_t20_benchmarks.py`, `.env.example`, `docs/benchmarks/latest.{json,md}`, the five business files above, `W5_BUSINESS_MOATS.md` (appended) and `K1_CANARY_MEMORY.md` (redaction).

Touching files outside `benchmarks/` and `apps/web/` was within the audit brief.

## Before production deploy (not blockers for the commit)
1. **Docker image build not verified.** The local Docker daemon was unresponsive. Run `docker build -f backend/Dockerfile .` and `docker run -e PORT=8787 -p 8787:8787 …` once, then hit `/healthz`.
2. Replace `REPLACE_WITH_BACKEND_URL` in `apps/web/vercel.json`. Vercel deploy and Pass B through the Vercel proxy were not exercised live. Set Railway's healthcheck path to `/healthz` and keep replicas at 1.
3. **Decide `FORWARDED_ALLOW_IPS`.** With the default, every judge behind Vercel → Railway shares one rate-limit bucket (30 req/min) and one 32-sessions/hour cap. `*` fixes that, but lets anyone who reaches the Railway origin directly spoof `X-Forwarded-For` (uvicorn 0.57 takes the left-most entry). Prefer the proxy CIDR, or `*` with the origin restricted to Vercel. Also consider `JUDGE_DEMO_RATE_LIMIT_PER_MIN=120` for the live judging window: a fast judge can reach 30/min through page loads alone.
4. Set a real `OFFPOLICY_ED25519_PRIVATE_KEY_B64`, plus a hex `EVIDENCE_SIGNING_KEY` so judge tokens survive restarts. Set `ENV=production`, and `OFFPOLICY_JUDGE_ACCESS_CODE` if wanted. Storage is ephemeral unless a Railway volume is mounted at `/app/.storage`.
