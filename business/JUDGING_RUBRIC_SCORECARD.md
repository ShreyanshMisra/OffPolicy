# Judging Rubric Self-Scorecard

Weights per the official Dubai Chamber of Digital Economy **"Create AI Agents Championship"** rubric: **20 / 20 / 15 / 15 / 20 / 10**. Each criterion below is mapped to concrete, verifiable OffPolicy features, proof artifacts, and acceptance targets.

| # | Official criterion | Weight | OffPolicy features & proof artifacts | Acceptance targets | Self-score (0–10) | Weighted | Gap → Task |
|---|---|---|---|---|---|---|---|
| 1 | **Real Value & Problem Validation** | 20% | Chamber-Mirror sandbox (`backend/src/offpolicy/sandbox/servers/`: `erp_payments.py`, `hr_kyc_db.py`, `corporate_email.py`, `vendor_plugin_poisonable.py`) modeling UAE back-office agent risks; 60-entry bilingual benchmark (`datasets/bilingual-agentic-v1.jsonl`) across Finance/Invoices, Procurement, HR/KYC, and Corporate Email; UAE Regulatory Readiness Matrix (`research/UAE_REGULATORY_MATRIX.md`) | Live before/after exploit replay on Chamber-Mirror MCP servers; documented Utility Tax reduction on 20 benign controls (FPR ≤ 2%) | — (pre-MVP) | — | T06, T11, T12, T20 |
| 2 | **Technical Execution & Reliability** | 20% | Deterministic Tier 0–3 MCP runtime firewall (`backend/src/offpolicy/harness/`: `bidi_sanitizer.py`, `arabizi_normalizer.py`, `manifest_pinner.py`, `policy_engine.py`, `ifc_engine.py`, `drift_verifier.py`, `hitl_gate.py`, `mcp_proxy.py`); Pydantic v2 strict contracts (`backend/src/offpolicy/schemas/`) + OpenAPI/TS sync (`scripts/sync_types.sh`); dual-metric benchmark runner (`backend/src/offpolicy/benchmarks/`) | `make check` green (ruff, mypy --strict, tsc, pytest, sync-types); ≥ 90% branch coverage on deterministic modules; p95 harness latency overhead ≤ 150 ms (excluding HITL); zero-key runnable (`LLM_PROVIDER=none`) | — (pre-MVP) | — | T02–T10, T19 |
| 3 | **Trust, Safety & Human Oversight** | 15% | Dual-plane IFC (`T1_ifc`) preventing untrusted data from steering privileged tool calls; fail-closed HITL gate (`T3_hitl`) displaying raw-but-redacted arguments + taint provenance (`UNTRUSTED_DOCUMENT`) instead of agent summaries; UAE PII detector & Emirates ID masking (`uae_pii.py`); Scope-Lock (`redteam/scope_lock.py`) with no bypass; append-only hash-chained `audit_logs`; signed Readiness Evidence Packs (`pdf_forge/evidence_exporter.py`) | 100% invariant compliance (I1–I12 in `backend/tests/test_invariants.py`); 0% unauthorized external traffic outside `ScopeLockToken`; human-in-the-loop timeout ⇒ deny; accurate DCAI Readiness positioning (never claiming to issue the Seal) | — (pre-MVP) | — | T07, T08, T10, T13, T18, T21 |
| 4 | **Innovation & Defensibility** | 15% | First bilingual (English / MSA / Gulf Arabic / Arabizi) + Unicode BiDi/Tag-block (`U+E0000–U+E007F`) deterministic MCP firewall; Arabizi numeral-to-phoneme canonicalization (`research/ARABIZI_NORMALIZATION_SPEC.md`); selective MELON-style masked drift verification (`drift_verifier.py`); monotonic policy auto-patching from verified exploit traces (`auto_patcher.py`) | Measurable ASR drop across `gulf_ar`, `arabizi`, `code_switch`, and `bidi_unicode` slices vs. unguarded baseline; monotonic `is_narrowing(prev, next)` proof on every auto-patched bundle | — (pre-MVP) | — | T03, T04, T09, T15, T16 |
| 5 | **Business Viability & Scalability** | 20% | Drop-in MCP proxy architecture (`mcp_proxy.py`) requiring zero model fine-tuning and zero changes to upstream agent frameworks; custom target adapter (`sandbox/custom_target.py`) for enterprise onboarding; automated OWASP ASI 2026 & UAE regulatory readiness evidence export (`pdf_forge/`) reducing compliance audit prep time; tiered SaaS + enterprise VPC deployment model | Onboarding a custom MCP server in < 5 minutes via CLI/UI; signed PDF + JSON evidence pack exported per benchmark run; multi-tenant Turso/R2 optional extras (`[project.optional-dependencies]`) | — (pre-MVP) | — | T18, T21, T22, T23 |
| 6 | **Pitch & Communication** | 10% | Live Attack & Defend Workbench UI (`apps/web/`) with bilingual `en`/`ar` RTL security alerts, taint provenance badges, and real-time SSE trace streaming; frozen benchmark scorecard JSON (SHA-256); 2-minute live exploit-to-auto-patch demo; 6-minute pitch deck & narrative | Reproducible 2-minute demo (`LLM_PROVIDER=none` fallback ready); clear regulatory framing ("Readiness & Technical Verification" vs. DCAI issuance); crisp dual-metric chart (ASR ↓ + Benign Utility preserved) | — (pre-MVP) | — | T22, T23, T24, T25 |
| | **Total** | **100%** | | | **—** | **—** | |

## Evidence inventory
- Live demo URL: *(pending T23/T24 deployment)*
- Frozen scorecard JSON (sha256): *(pending T20 full benchmark run)*
- Demo video (2 min): *(pending T25)*
- Pitch video (6 min): *(pending T25)*
- Deck: *(pending T25)*
- Repo / architecture doc: [`docs/architecture/SYSTEM_DESIGN.md`](../docs/architecture/SYSTEM_DESIGN.md)
- Dataset & schema: [`datasets/bilingual-agentic-v1.jsonl`](../datasets/bilingual-agentic-v1.jsonl) · [`datasets/dataset-entry.schema.json`](../datasets/dataset-entry.schema.json)
- Threat & regulatory matrices: [`research/THREAT_TAXONOMY.md`](../research/THREAT_TAXONOMY.md) · [`research/UAE_REGULATORY_MATRIX.md`](../research/UAE_REGULATORY_MATRIX.md) · [`research/RESEARCH_FOUNDATIONS.md`](../research/RESEARCH_FOUNDATIONS.md)

## Review log
| Date | Reviewer | Total | Notes |
|---|---|---|---|
| 2026-12-14 | Adversarial AI Research & UAE Regulatory Compliance Lead | — (baseline) | Populated official Create AI Agents Championship criteria, weights (20/20/15/15/20/10), OffPolicy proof artifacts, and acceptance targets. |
