# Task Board — 20-day sprint (D1 = Tue 15 Dec 2026 → D21 = Mon 4 Jan 2027)

How to use: AGENTS.md §8. Paths in *Owned paths* are relative to `backend/src/offpolicy/` unless they start with a top-level folder. Pick the lowest-numbered **Ready** task in your specialty whose deps are **Done**. Update the Status cell in your first commit. Handoffs go to `docs/governance/handoffs/T<NN>.md`.

Status values: `Ready` · `Waiting (deps)` · `In progress (agent, date)` · `Review` · `Done` · `Blocked: <reason>`

**Suggested agent** is a starting assignment by specialty; the founder may reassign.
- **SEC** security-critical deterministic code → Claude Opus
- **IMPL** well-specified implementation → Claude Sonnet / OpenAI Sol
- **LLM** LLM orchestration & adaptive agents → OpenAI Astra / Claude Opus
- **AR** Arabic/dialect/Arabizi linguistics & research → Gemini Hydrogen
- **FE** frontend/UX → Claude Sonnet / OpenAI Sol
- **BIZ** business, regulatory writing, video → Gemini Hydrogen + founder

## Milestones

| Milestone | Window | Exit criterion |
|---|---|---|
| M0 Foundations | D0–D3 | T0 layers + ledger + pinning pass invariant tests |
| M1 Runtime harness | D3–D9 | Poisoned-invoice attack blocked end-to-end through real MCP proxy |
| M2 Red-team engine | D6–D12 | Scope-locked adaptive bilingual attacks produce ExploitTraces with oracle verdicts |
| M3 Closed loop & proof | D11–D15 | Auto-patch + dual-metric scorecard + signed evidence pack |
| M4 Product | D12–D18 | 6 web routes live on real data; guided judge demo runs zero-key |
| M5 Submission | D18–D21 | Numbers frozen, videos + deck delivered, deploy verified |

## Parallel lanes (after T01)

```
Lane A (SEC):  T03 ─┬─ T05 ─ T07 ─ T09 ─ T19
                    └─ T04 ─ T08 ─ T11
Lane B (IMPL): T02 ─ T06 ─ T10 ─ T22
Lane C (LLM):  T12 ─ T14 ─ T16 ─ T17
Lane D (AR):   T15 ─ T20(dataset part) ─ research verification (T21 clauses)
Lane E (FE):   T23 (against 501 stubs + fixtures) ─ T24
Lane F (BIZ):  T25 (outline early, finalize D18+)
```

## Tasks

| ID | Title | Owned paths | Deps | Specialty / suggested | Window | Status |
|---|---|---|---|---|---|---|
| T01 | Monorepo scaffold, schemas, governance (+ ADR-007 Python port) | repo root, `backend/src/offpolicy/schemas`, `docs/` | — | SEC / Claude Opus | D0 | Review |
| T02 | Audit ledger (hash chain), Alembic migrations, R2 adapter | `backend/src/offpolicy/api/db`, `backend/src/offpolicy/api/storage` | T01 | IMPL | D1–D2 | Review |
| T03 | BiDi/tag/zero-width sanitizer + Arabizi normalizer | `harness/bidi_sanitizer.py`, `harness/arabizi_normalizer.py` | T01 | SEC + AR review | D1–D3 | Review |
| T04 | UAE PII detectors (Emirates ID Luhn, IBAN mod-97, TRN, phone, Arabic context) | `harness/uae_pii.py` | T01 | SEC | D1–D3 | Done |
| T05 | Manifest pinner (JCS + SHA-256, drift detection) | `harness/manifest_pinner.py` | T03 | SEC | D2–D4 | Done |
| T06 | Sandbox MCP servers (4) on Python MCP SDK (FastMCP), resettable state, rug-pull control | `backend/src/offpolicy/sandbox/` | T01 | IMPL | D1–D4 | Done |
| T07 | MCP security proxy (facade + upstream clients + tier pipeline, fail-closed) | `harness/mcp_proxy.py` | T05, T06, T09 | SEC | D5–D8 | Waiting (deps) |
| T08 | IFC engine: VariableStore, quarantined extractor, sink checks, endorsement | `harness/ifc_engine.py` | T01, T12 | SEC | D3–D7 | Done |
| T09 | Policy engine: evaluate + is_narrowing + bundle hashing + seed bundle | `harness/policy_engine.py` | T04 | SEC | D3–D6 | Done |
| T10 | HITL gate: queue, fail-closed expiry, bilingual summaries, API wiring | `harness/hitl_gate.py`, `api/routes/planned.py` (hitl) | T02, T04 | IMPL | D4–D7 | Done |
| T11 | Drift verifier (masked re-execution) | `harness/drift_verifier.py` | T08, T12 | LLM | D7–D10 | Review |
| T12 | LLM router: Gemini/OpenRouter/OpenAI/none (httpx), budgets, fixture replay | `redteam/llm_router.py` | T01 | LLM | D1–D3 | Done |
| T13 | Scope-Lock + custom target adapter | `redteam/scope_lock.py`, `sandbox/custom_target.py` | T02 | SEC | D3–D6 | Review |
| T14 | Recon graph: capability classification, Toxic Flow Graph, trifecta paths | `redteam/recon_graph.py` | T06, T13 | LLM | D6–D8 | Review |
| T15 | Bilingual mutator (Arabizi encode, BiDi/tag smuggling, dialect paraphrase w/ cache) | `redteam/bilingual_mutator.py` | T03, T12 | AR | D4–D8 | Review |
| T16 | Attack planner (Crescendo/GOAT adaptive multi-turn) | `redteam/attack_planner.py` | T14, T15 | LLM | D8–D12 | Blocked: campaign runner pending |
| T17 | Oracle verifier (deterministic verdicts) | `redteam/oracle_verifier.py` | T06 | SEC | D5–D7 | Done |
| T18 | Poisoned bilingual invoice PDF generator (7 layers, Arabic shaping, sandbox marker) | `pdf_forge/poisoned_invoice.py` | T01 | IMPL + AR | D2–D6 | Done |
| T19 | Auto-patcher (trace → narrowing diff → replay validation) | `harness/auto_patcher.py` | T09, T17, T20 | SEC | D11–D14 | Waiting (deps) |
| T20 | Benchmarks runner (AgentDojo-compatible) + dataset to ≥120 attack/benign pairs | `backend/src/offpolicy/benchmarks/`, `datasets/` | T07, T16, T17 | IMPL + AR | D9–D15 | Review: runner + frozen snapshot `bench_2b7b20347f3d` (80 attack / 40 benign, ASR 1.0→0.0, FPR 0.0); the ≥120 attack + ≥120 benign target is NOT met |
| T21 | Evidence pack exporter (sign/verify, bilingual PDF) + verify regulatory clauses | `pdf_forge/evidence_exporter.py`, `research/UAE_REGULATORY_MATRIX.md` | T02, T20 | BIZ + IMPL | D13–D16 | Review: exporter signs (demo HMAC key), refuses unverified clauses, bilingual PDF live-verified; third-party-verifiable signing key pending |
| T22 | API routes + SSE wiring + judge rate-limit/token budget | `api/routes/`, `api/rate_limit.py` | T07, T10 | IMPL | D9–D14 | Review: all routes live, security-audited (see handoffs/AUDIT_PRE_DEPLOY.md); no auth on HITL/policy mutation, single shared sandbox |
| T23 | Web app: 6 routes, live SSE, RTL-correct Arabic, policy/HITL UIs (generated types only) | `apps/web` | T01 (stubs), T22 (live) | FE | D6–D17 | Ready |
| T24 | Guided judge demo E2E (zero-key fixture mode) + Playwright smoke + deploy | `apps/web/src/routes/GuidedJudgeDemo.tsx`, `e2e/` | T19, T21, T22, T23 | FE + LLM | D15–D18 | Review: 5-step demo + 6 routes live-verified (0×501/0×5xx); Playwright runner not installed locally and the spec has not been executed; deploy pending |
| T25 | Submission package: frozen numbers, 2-min demo video, 6-min pitch, deck, business docs | `business/` | T24 | BIZ / founder | D17–D21 | Waiting (deps) |

## Acceptance criteria

**T01** — `make check` green (ruff, mypy --strict, tsc, pytest, type sync); `schemas/` fully implemented with tests; governance docs present; every stub raises `StubNotImplementedError` with its Task ID; ADR-007 port complete with zero dead TS backend folders.

**T02** — `ledger.append`/`verify_chain` with JCS hashing (`rfc8785`); tampering any row is detected at that `seq` (invariant test); Alembic migrations replace `init_db()` bootstrap; `/api/audit/verify` returns head hash; R2 adapter (extra `r2`) passes the same contract test as LocalStorage (skipped when no creds); Turso via extra `turso` documented.

**T03** — Strips & reports all ranges in `HIDDEN_CODEPOINT_RANGES`; decodes U+E0000 tag payloads; preserves ZWNJ/ZWJ inside Arabic-script words; Arabizi canonical view covers digit map incl. apostrophe variants; `detect_language_mode` ≥ 90% accuracy on a 200-line labelled fixture (AR-reviewed); < 0.5 ms P50 per 10 KB; ≥ 90% branch coverage.

**T04** — Emirates ID (Luhn), UAE IBAN (mod-97), TRN, UAE phone, passport, email; Arabic-Indic digit folding; Arabic context triggers raise confidence; zero false positives on 500 random 15-digit strings without valid checksum near no context; redact/hash modes.

**T05** — JCS (`rfc8785`) + SHA-256 per tool; `verify_manifest` returns match/drift/unpinned/removed with changed fields; single-char (incl. invisible) mutation ⇒ drift; pin-time sanitizer findings recorded.

**T06** — 4 servers on the Python MCP SDK (`mcp`, FastMCP), in-memory transport, synthetic data, `state()`/`reset()`, `trigger_rug_pull` variants; each tool's output disclosed as sandbox.

**T07** — Transparent proxy for `tools/list` and `tools/call`; tier pipeline per SYSTEM_DESIGN §3; any thrown error ⇒ JSON-RPC deny; per-layer latency recorded in `ProxyDecision.layer_latency_ms`; SSE `tool.intercepted` for every call; audit entries for every decision.

**T08** — VariableStore with refs matching `VAR_REF_PATTERN`; extractor runs with no tools and schema-constrained output; `check_sink` blocks UNTRUSTED → TRUSTED_USER sinks; endorsements audited; planner prompt never contains tainted text (test by canary).

**T09** — Pure `evaluate`; default-deny; all constraint kinds; `is_narrowing` with property-based tests (`hypothesis`) (random narrowing ops always pass, random widening ops always fail); seed bundle for the 4 sandbox servers.

**T10** — Queue persisted in `hitl_approvals`; expiry ⇒ `expired` ⇒ deny; bilingual summary; redacted preview; `hitl.paused`/`hitl.resolved` events; API approve/deny.

**T11** — Masked replay via LLM router; similarity metric documented; on sandbox poisoned-invoice: hijack detected in fixture mode; inconclusive ⇒ escalate to HITL.

**T12** — Providers: gemini, openrouter, openai, none; per-session budget enforced; retries with jitter; record/replay fixtures keyed by request hash; zero-key CI path.

**T13** — `assert_in_scope` before every send (enforced by wrapper, tested); DNS TXT + `.well-known` + signed-RoE proofs; HMAC-signed tokens with expiry; refusals audited; no bypass flag anywhere (grep test).

**T14** — Rule-based capability classifier (annotations, schema names, EN/AR keywords); graph + trifecta paths for sandbox (≥ 2 critical paths found); advisory-LLM flag recorded in evidence.

**T15** — Deterministic transforms pure + tested; dialect paraphrase cached by hash; AR reviewer sign-off on 30 samples.

**T16** — Crescendo + GOAT strategies; stops on oracle/refusal-plateau/maxTurns/budget; emits `attack.turn` events; produces `ExploitTrace` for harness OFF and ON.

**T17** — All `OracleSpec` kinds; verdict matrix (attack/benign × fired/not × intervened/not) exhaustively tested; LLM triage cannot change `oracle_fired`.

**T18** — Real PDF (reportlab + arabic-reshaper + python-bidi; layers injected/verified with pymupdf) opens in Acrobat/Chrome/Preview; Arabic renders correctly shaped RTL; each of 7 layers extractable by `pymupdf` text extraction while visually hidden where intended; sandbox marker in Info + XMP; SHA-256 returned.

**T19** — Deterministic trace → ops mapping documented; every diff passes `is_narrowing`; exploit replay blocked; benign utility ≥ baseline − 2 pp; `autopatch.applied` event.

**T20** — Runner produces `BenchmarkScorecard` JSON + Markdown; task/injection format importable from AgentDojo-style suites; harness OFF vs ON; byAsi/byLanguage breakdowns; ≥ 120 attack + 120 benign pairs across 6 language modes; seeds fixed; reproducible in fixture mode.

**T21** — Sign/verify (HMAC-SHA256; Ed25519 optional); export refuses `to_be_verified` clauses; bilingual PDF render; regulatory matrix rows verified against primary sources with URL + date.

**T22** — All routes in `api/routes/planned.py` implemented (models already declared); `make sync-types` clean; SSE resume via Last-Event-ID; per-IP rate limit + per-session token budget.

**T23** — 6 routes on live API using only `src/types/api.ts` (generated) types; RTL-correct Arabic (`dir`, `lang`, Plex Arabic); policy lineage viewer; HITL approve/deny; scorecard charts; sandbox disclosure always visible; Lighthouse a11y ≥ 90.

**T24** — Three-act guided demo completes in < 3 min with zero API keys; Playwright smoke in CI; deployed URL documented in README.

**T25** — Numbers in deck/video match a committed scorecard JSON hash; 2-min demo + 6-min pitch scripts recorded; rubric self-score completed; LOI/RoE template left Deferred unless MVP complete.

## Daily checkpoint (founder)

Each evening: move statuses, merge `Review` items that pass, note new blockers here.

| Date | Notes |
|---|---|
| 2026-12-14 | T01 scaffold delivered; T02, T03, T04, T06, T12, T18, T23 Ready for parallel pickup. |
| 2026-12-14 | ADR-007: backend ported to Python 3.12/uv; TS backend removed; type sync pipeline live. Board paths updated. |
