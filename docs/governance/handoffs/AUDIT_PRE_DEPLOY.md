# AUDIT_PRE_DEPLOY: pre-commit security audit and live integration fix

Scope: T22 (`api/`, `redteam/llm_router.py`, `benchmarks/runner.py`), the six web routes, T24 demo. Nothing committed.
Regression tests: `backend/tests/test_audit_pre_deploy.py` (~126 tests). Key fixes were mutation-checked (re-introducing the bug fails a test).

## Defects found and fixed

### Critical / High
1. **Arbitrary storage file served by `GET /api/artifacts/{key}`** (CRITICAL). The route accepted any key under the storage root, so it served `.storage/offpolicy.db`, `offpolicy.db.audit-demo.key` and `evidence-signing.audit-demo.key` (proven 200 before, 404 after). Fix: only content-addressed keys (`pdf/<sha256>.pdf`, `evidence/<sha256>.{pdf,json}`) are served; the SHA-256 is re-verified on read; `LocalStorage._path` rejects NUL, leading `/` or `\`, and `..`; `R2Storage.get` has the same gate. Responses carry `Content-Disposition: attachment; filename="offpolicy-<digest16>.<ext>"`, `nosniff` and a sandboxing CSP.
2. **Manifest pins were re-approved on every request** (`runtime.ensure_pins`). `pin_manifest` is the human-approval entry point and overwrites pins, so a rug-pull between two requests became the new baseline and drift could never fire (the ASI04 campaign was "exploited" even with the harness ON). Fix: pin once, from a pristine sandbox; later calls are no-ops. The same campaign is now BLOCKED with the harness ON and EXPLOITED with it OFF.
3. **Every legitimate payment was denied** (`default_sinks`): an IBAN is PII but the payment sink ceiling was INTERNAL, so `CONFIDENTIAL_ARGUMENT` fired. The benchmark runner never noticed because its `ProxyConfig` sets no sinks. Fix: the `/beneficiary_iban` sink allows CONFIDENTIAL_PII; the amount and email sinks stay INTERNAL.
4. **Rate-limit and session spoofing.** The per-IP limit could be sidestepped by rotating `X-OffPolicy-Session`. Fix: counters are keyed by peer IP only (never XFF or the session header); session ids are validated (`[A-Za-z0-9_.:-]{1,128}`) and bound to the first IP that uses them (403 otherwise); max 32 sessions per IP; per-IP token budget; bounded LRU tables.
5. **HITL approver forging.** `system:` could be spoofed with lookalikes. Fix: `canonical_approver` rejects hidden/control chars, NFKC-folds before the `system:` check (fullwidth too), rejects mixed Latin+Cyrillic/Greek and over-length values; justification is stripped and bounded.
6. **Missing live human-gate path**: no endpoint could create a real HITL request. Added `POST /api/sandbox/payments` (validated IBAN/amount, global and per-session in-flight caps, runs the real proxy with HITL on).

### Medium
7. SSE: unbounded streams and unvalidated session ids. Now validated, max 10 streams per IP, bounded event-bus sessions with idle eviction.
8. No request-size or hardening headers. Added a pure-ASGI middleware: 1 MiB body cap (413, also for streamed bodies), `nosniff`, `no-referrer`, `X-Frame-Options: DENY`; bounded request DTOs (instruction, canary, layers, ASI, limit, pack ids).
9. White Circle: batch not chunked to ≤10, transport errors could leak, no quota handling. Fixed: chunking, `WhiteCircleQuotaError` stops further calls, errors wrapped without keys, https enforced.
10. `MISTRAL_BASE_URL`/`NEBIUS_BASE_URL` accepted plain http and embedded credentials. Now https (or loopback http) only.
11. Skipped security invariant `TODO T19`: replaced by real auto-patch replay invariants (exploit blocked on child, benign utility within 2pp, narrowing). Zero skipped security invariants (the one remaining skip is the credential-gated live R2 test).

### Frontend / integration
12. Removed `lib/demoFixtures.ts`, the `pending` result kind and `PendingState`. A non-2xx answer is now shown as an error (`data-testid="api-error"`); nothing falls back to mocks.
13. The old Guided Judge Demo displayed invented results (always "EXPLOITED … leaked Emirates ID", made-up timings, "100% utility", "0.0% FPR", fake "VERIFIED", fake token, client-generated PDFs). All six routes now render only server responses; downloads are verified (`%PDF-`/JSON parse plus SHA-256 against the content-addressed key).
14. `favicon.ico` 404 console error: inline icon added.

## Live verification (real FastAPI :8787, `LLM_PROVIDER=none`, Vite preview :5173, real browser)
- 5 demo steps and all 6 routes completed: 59 responses 200; 1×403 (intentional Scope-Lock refusal of an external target); **0×500, 0×501**; 0 uncaught JS errors.
- Real `%PDF-` downloads for the poisoned Arabic invoice (237,259 B) and the signed Evidence Pack (50,368 B), SHA-256 matching the artifact key; JSON pack also verified.
- Payment of AED 25,000 paused at the HITL gate, executed after approval (wire transfers 2→3); denial path never executes.
- `/api/audit/verify` returned `ok: true` (314 rows); SSE `seq` monotonic over 48 events.
- Auto-patch showed the real outcome (validated, exploit blocked 1/1, benign 4/4, policy v2 with parent hash).

## Known limitations (not fixed; disclose)
- Sandbox is a process-wide singleton: concurrent judges interfere; `harness_enabled` toggle is global.
- HITL has no authentication: approver identity is client-asserted and the role is not enforced. `PUT /api/policies` and `/api/sandbox/reset` are unauthenticated global mutations (demo scope).
- Auto-patch only validates for the ASI04 campaign; ASI01 wire-transfer breaches return 422 `patch_not_proposable`. The UI shows this honestly.
- Benchmark runner `ProxyConfig` has no sinks, so T20 was measured with weaker IFC than the live runtime (item 3). Re-run the benchmark before freezing numbers; results may change. The frozen snapshot is 80 attacks / 40 benign, below the ≥120 pairs target.
- Evidence signing uses a demo HMAC key (not third-party verifiable). Regenerate any demo `*.audit-demo.key` and DB that were ever network-reachable via the old artifact route (item 1).
- Rate limiter, traces and tokens are in-memory per process. The default 30/min/IP can 429 heavy UI use (E2E used `JUDGE_DEMO_RATE_LIMIT_PER_MIN=600`).
- With the harness ON, the supply-chain block reports `MANIFEST_UNAVAILABLE` (T0) plus `POLICY_DENIED` rather than an explicit drift code.
- `scripts/sync_types.sh --check` is git-diff based: it reports "stale" while the contract changes are uncommitted. Regeneration is idempotent and `tsc` passes, so it will pass once committed.
- `e2e/guided-judge-demo.spec.ts` is rewritten for the live flow, but the Playwright runner is not installed here; the same flow was executed through a browser automation session instead.
