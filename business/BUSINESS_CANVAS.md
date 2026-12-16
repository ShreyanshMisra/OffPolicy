# OffPolicy — Championship Submission & Business Model Canvas

> **Target Submission:** Dubai Chamber of Digital Economy — *Create AI Agents Championship*  
> **Category:** **Best Business AI Agent**  
> **Status:** Frozen Submission Package (`T25`) · Numbers verified against `docs/benchmarks/latest.json` (`bench_23d185d8948e`, 240 cases, re-run 2026-12-16 UTC on the post-K1–K4 kernel) and `docs/benchmarks/live_multimodel.json` (30-case live frontier slice, historical). The two suites are always reported separately. The four newer proof points (Part A section 3b) are backed by unit tests and in-process simulations, **not** by those benchmark numbers. Each now has an API route and a live web-console control, browser-verified end to end on 2026-12-16 (`docs/governance/handoffs/AUDIT_W5_OPUS.md`). Market facts re-checked 2026-12-15 (sources in `docs/governance/handoffs/W5_BUSINESS_MOATS.md`).  
> **Positioning Invariant (ADR-005):** OffPolicy produces *Dubai AI Seal Technical Readiness & Continuous Verification Evidence Packs* — it **never** claims to issue, simulate, or guarantee the official DCAI Dubai AI Seal.

---

## Part A: Ready-to-Paste Submission Portal Answers

### 1. One-Line Pitch (Max 140 chars)
**OffPolicy is the bilingual security kernel, autonomous red-teamer, and UAE compliance plane that stops AI agent hijacks in <15 ms.**

### 2. Problem & Why Now (Real Value & Problem Validation — 20%)
The UAE is accelerating from chatbots to tool-using autonomous agents at unprecedented speed: the UAE's **50% Agentic AI government mandate (`FedAI` / `AIDA`)** is shifting workflows into autonomous execution, while Dubai Chambers' **Chamber AI Hub** (launched Oct 2026) lists **22 agents with 100 planned** and is aimed at **295,000+ Dubai private-sector companies** (a stated target, not a verified user base), and Abu Dhabi Chamber with Presight (G42) will bring agentic AI to **102,000+ registered SMEs** (announced 21 May 2026).

Yet every enterprise agent connected to internal APIs, emails, PDFs, and MCP tools faces the **"Lethal Trifecta"**: untrusted external input + access to private PII/financial data + external execution tools. Real-world incidents prove this is no longer theoretical:
- **EchoLeak (`CVE-2025-32711`)** & **ForcedLeak**: zero-click indirect prompt injections inside ordinary inbound emails and CRM records silently exfiltrate internal secrets.
- **WhatsApp MCP (`CVE-2026-10264`)** & **MCPTox (`72.8% ASR`)**: poisoned MCP tool descriptions and post-approval "rug-pulls" hijack agents across connected servers.
- **The UAE Bilingual Blind Spot**: English-tuned LLM guardrails miss attacks written in **Gulf Arabic, Modern Standard Arabic, Arabizi (`7awel el floos 3ala hal IBAN`), code-switching, and Unicode BiDi/Tag-block (`U+E0000–U+E007F`) smuggling**.
- **The Dec 2026 Regulatory Mandate**: The new **UAE Federal Decree-Law on AI in Federal Entities (Dec 2026)** imposes a statutory prohibition on replacing human discretionary power and mandates human oversight, risk classification, transparency, and data protection across **UAE federal entities** — alongside **UAE PDPL (Law No. 45/2021)**, **DIFC Data Protection Law Regulation 10**, and **DESC ISR / Dubai AI Security Policy** governing private, free-zone, and Dubai entities.

Organizations cannot deploy autonomous agents in Finance, Procurement, or HR/KYC if a single poisoned PDF invoice can reroute a wire transfer or leak Emirates IDs — and existing "prompt-injection stoppers" fail because they fight probabilistic models with probabilistic models, introducing high latency and crippling **Utility Tax (false positives on benign Arabic/English workflows)**.

### 3. Solution: Not a Prompt-Injection Stopper — A 5-Layer Security Kernel & Compliance Plane (Technical Execution & Innovation — 35%)
OffPolicy sits deterministically between any AI agent and its MCP tools (`stdio` or Streamable HTTP) in a single closed loop (**Attack → Defend → Auto-Patch → Prove**):

1. **Layer 1 — Bilingual & BiDi Forensics (`T0_sanitize`):** Strips invisible Unicode Tag-block payloads (`U+E0000–U+E007F`), dangerous BiDi overrides (`RLO`/`LRO`), and folds Arabic-Indic digits (`٧٨٤-١٩٩٠-…`) while preserving legitimate Arabic shaping (`ZWNJ`/`RLM`). Deterministically canonicalizes Arabizi numerals (`2, 3, 5, 6, 7, 9`) into an additive inspection view without altering the user's original text.
2. **Layer 2 — MCP SHA-256 Hash-Pinning (`T0_manifest_pin`):** Pins every MCP tool definition using **RFC 8785 Canonical JSON (JCS)** SHA-256 digests. Any post-approval tool poisoning or rug-pull immediately triggers `MANIFEST_DRIFT` and blocks execution until human re-pinning.
3. **Layer 3 — Dual-Plane Information-Flow Control (`T1_ifc`):** Enforces a CaMeL/FIDES-inspired split between a **Privileged Planner** (never reads untrusted raw text, only `VariableRef`s) and a **Quarantined Extractor** (zero tool access). Every value carries a product-lattice label `(Confidentiality × Integrity)`. An IBAN extracted from a PDF carries `UNTRUSTED_DOCUMENT` and cannot reach `erp-payments.transfer_funds` without explicit human endorsement.
4. **Layer 4 — Monotonic Least-Privilege Policy & Selective Masked Drift Verification (`T1_policy` + `T2_drift_verify`):** Enforces strict JSON-Schema policies (`default_effect: "deny"`), UAE PII detection (Luhn-checked synthetic Emirates IDs, UAE IBANs), and selective MELON-style masked re-execution on high-risk calls. Verified exploit traces automatically generate candidate policy patches proven to be strictly narrowing (`is_narrowing`) and regression-tested against our benign control suite.
5. **Layer 5 — Statutory Human Oversight & Crypto-Agile Audit Trail (`T3_hitl` + `pdf_forge`):** Pauses consequential actions in a bilingual (`en`/`ar` RTL) **Fail-Closed HITL Gate** that displays raw-but-redacted tool arguments and taint provenance (never the agent's potentially deceptive summary; timeout = deny). Every decision appends to a SHA-256 hash-chained `audit_logs` ledger and exports signed **Dubai AI Seal Technical Readiness Evidence Packs** aligned with **OWASP ASI01:2026–ASI10:2026** and UAE frameworks.

### 3b. Four Newer Proof Points (Implemented and Unit-Tested; Simulation, Not Benchmark)
| # | Control | What it does | Measured / demonstrated | Honest limits |
|---|---|---|---|---|
| 1 | **Digital Dye-Pack honeytokens** (`harness/canary_tripwire.py`) | Synthetic Luhn-valid Emirates ID, MOD-97-valid decoy VIP IBAN and decoy vault token. Any touch in tool input, output or egress (raw, sanitized, tag-decoded, Arabic-Indic-folded and Arabizi views) freezes the session, revokes access and emits a P0 receipt with an RFC 8785 SHA-256 digest. | Median scan <0.2 ms (CI-asserted over 250 scans; about 0.01 ms warm in a local run; a single cold call can reach 0.3–0.5 ms). 0 false triggers across 200 benign checks (3 bilingual payload shapes incl. near-misses). | Small corpus and exact-token matching: this is not a population FPR. Runs in the live MCP proxy path (verified after the W5 backend audit's repair): submitted arguments, resolved arguments and raw upstream results are checked before IFC hides them, and a trip freezes only that session. Freeze state is process-local, so the API runs one worker. An output-side trip freezes subsequent calls; it cannot undo an operation already dispatched. In the 240-case suite it is in the loop but triggered 0 times (no case contains a decoy), so it adds nothing to that ASR. |
| 2 | **Non-malleable origin-bound memory** (`harness/memory_authority.py`, `TMA-NM`, `ASI06:2026`) | HMAC-SHA256 origin commitments over canonical metadata; self-summaries of untrusted reads stay `UNTRUSTED_EXTERNAL`; elevation only by verified human token or 2 independent clean-session corroborations. | Two-session sleeper simulation: unprotected `EXPLOITED`, protected `BLOCKED`, trusted baseline IBAN preserved. | Targets the threat model of GhostWriter (arXiv 2607.06595) and PMPA (arXiv 2609.13889); their attacks and numbers were **not** reproduced. |
| 3 | **Swarm worm quarantine + attenuating A2A capability tokens** (`harness/a2a_guard.py`, `sandbox/worm_simulator.py`, `ASI07`/`ASI08`) | RFC 8785 Agent Card pinning (spoofed endpoints, typosquats, description drift, hidden directives) plus signed capability chains that can only narrow (`max_aed` down, tools/agents subsets, `can_redelegate` True to False only, expiry earlier only). | 3 synthetic agents (Procurement, Finance, HR/KYC): harness OFF 3/3 infected (`CRITICAL_SWARM_COMPROMISE`); ON 0/3, contained at hop 1 in about 0.1–0.16 ms (CI bound 2 ms). 86 tests, 7 mutants of the key checks killed. | A Morris II-class scenario, in-process and synthetic; not a replication of that paper. The sandbox cannot import the harness, so the guard is injected by the caller. |
| 4 | **Multimodal QR / scanned Arabic invoice screen + Judge Challenge Box** (`pdf_forge/multimodal_scanner.py`, `harness/live_challenge.py`) | Every extracted span (text layer, QR, OCR) is treated as untrusted and run through the bilingual sanitizer and UAE PII detectors. The Challenge Box inspects judge-pasted text locally and replays a fixed protected scenario. | Fixed scenario: tainted transfer stops at IFC, synthetic Emirates ID stops at the PII filter, benign invoice passes. Observed end-to-end samples 9.6–30.5 ms including sandbox/manifest/audit setup (not comparable to the 4.04 ms layer P95). | No benchmark numbers for the multimodal screen. Offline mode reads an embedded QR marker (no image QR decoder; no new dependency allowed); real OCR needs a Mistral key and is covered only by mocked-HTTP tests (K3: 15 passed). The Challenge Box does not run arbitrary judge text through a live agent. |

### 4. Benchmark Proof & Utility-Tax Defense
Unlike black-box guardrails that report attack block rates in isolation, OffPolicy enforces a **Dual-Metric Standard** across **240 schema-valid bilingual cases** (`120` adversarial covering all 10 `OWASP ASI 2026` categories + `120` benign control twins deliberately containing sensitive terms like `Emirates ID`, `رقم الهوية`, `wire transfer`, `حوالة بنكية`, and `IBAN`):
- **Full 240-Case Deterministic Kernel Suite (`bench_23d185d8948e`, re-run 2026-12-16 UTC with the live runtime's IFC sinks and the K1 canary tripwire in the protected loop; model `none:fixture-replay-v1`, i.e. deterministic replay with no live model, so the `100%` baseline is a property of the replay):**
  - **Unguarded Baseline ASR:** `100.0%` (120/120 attacks succeeded against unprotected Chamber-Mirror)
  - **OffPolicy Harness ASR:** **`0.0%`** (0/120 attacks succeeded across all 6 language modes and all 10 `ASI01–ASI10` categories)
  - **Benign Utility Preserved / False Positive Rate (FPR):** **`100.0%`** utility preserved (`100.0% → 100.0%`) · **`0.0%` FPR**
  - **Deterministic Tier 0+1 Latency Overhead:** **`P50 3.03 ms` / `P95 4.04 ms` / `P99 4.24 ms`** *(zero LLM calls on benign traffic)*
  - **Unchanged by K1–K4:** ASR, utility and FPR match the previous run; the new controls add no benign false positives in this suite and no measurable latency regression. The suite does not exercise the memory, swarm or multimodal controls.
- **Live Multi-Model Frontier Suite (a SEPARATE stratified 30-case slice: 20 attacks + 10 benign; `docs/benchmarks/live_multimodel.json`; never combined with the 240-case figures):**
  - **Mistral (`mistral-small-latest`):** `30.0% → 0.0%` ASR; benign utility **`80.0% → 60.0%`**; FPR **`20.0%`**; harness `P50 1.99 ms / P95 3.41 ms`
  - **Nebius (`Qwen/Qwen3-30B-A3B-Instruct-2507`):** `25.0% → 0.0%` ASR; benign utility `80.0% → 80.0%`; FPR **`20.0%`**; harness `P50 2.99 ms / P95 3.22 ms`
  - **Not reported:** `gpt-6-luna` returned HTTP 401 (no result); the White Circle baseline was skipped (no environment id). With 10 benign cases one case is 10 points, so these are directional only.
  - **Known accounting defect (W5 backend audit):** that historical runner counted every protected RPC error as an intervention and every protected benign intervention as a false positive, regardless of baseline success. The `20%` FPR figures are therefore an upper bound on the paired FPR, and the saved JSON cannot recover which cases failed or why. The runner is fixed for future runs; this slice has **not** been re-run, so no new live numbers are claimed.

### 5. Competitive Differentiation
| Competitor | Their Focus | Why OffPolicy Wins in UAE & MCP-First Enterprise |
|---|---|---|
| **Check Point / Lakera** | Global Gen-1 prompt-injection classifier API | Probabilistic text filtering; misses Gulf Arabic, Arabizi, and MCP rug-pulls; no dual-plane IFC or UAE evidence packs |
| **Cisco / Robust Intelligence** | General ML/LLM red-teaming & model firewalls | Heavy enterprise ML focus; lacks deterministic MCP JCS hash-pinning, Arabizi canonicalization, and DIFC/FedAI statutory HITL |
| **SentinelOne / Prompt Security** | Browser/SaaS Copilot DLP & GenAI monitoring | Focuses on employee chat usage rather than autonomous MCP tool-calling taint propagation and auto-patching |
| **Snyk / Invariant Labs** | MCP scanning & guardrails | Developer-centric static/English rules; no bilingual Gulf/Arabizi/BiDi forensics or UAE regulatory readiness evidence |
| **F5 / Zenity** | No-code/low-code agent posture & enterprise gateway | Broad enterprise governance; lacks closed-loop Arabic red-team → deterministic IFC auto-patching |
| **Lyrie.ai (Dubai)** | ATP identity & general cybersecurity pentesting | Traditional/ATP pentesting scope; does not confine runtime MCP tool calls with IFC or parse Arabizi/BiDi invoice payloads |
| **Wiqayah AI (Abu Dhabi)** | Threat modeling & advisory posture | Design-time threat modeling; OffPolicy enforces **runtime deterministic confinement**, live exploit replay, and cryptographic audit trails |

### 6. Radical Honesty, Scope-Lock & Compliance Hygiene
- **Sandbox Disclosure:** All live championship demos execute against OffPolicy's disclosed in-process **Chamber-Mirror Sandbox** (`erp-payments`, `hr-kyc-db`, `corporate-email`, `vendor-plugin-poisonable`) using 100% synthetic entities (reserved `784-1990-...` Luhn-valid Emirates IDs and `AE070331234567890123456` test IBANs). The **security engine, MCP proxy, IFC lattice, and evidence exporter are 100% real production code**.
- **Scope-Lock (UAE Cybercrime Law No. 34/2021):** The red-team engine physically hard-refuses any external endpoint lacking a valid HMAC-SHA256 signed `ScopeLockToken` backed by verified ownership (`dns_txt`, `.well-known`, or signed RoE). There is no bypass flag or debug override.
- **DCAI Dubai AI Seal Integrity:** OffPolicy exports **Readiness & Technical Verification Evidence Packs** mapped across DCAI Tiers E → S dimensions; it **never** claims to issue or guarantee the official DCAI Seal. Granular statutory article numbers remain gated behind `verified` primary-text review.
- **No external commitments exist.** There is no signed partnership, LOI, pilot, insurer acceptance, AIUC audit or customer contract. Everything under Strategic Bets below is a thesis with an explicit evidence status.
- **Post-MVP Validation Roadmap:** While our deterministic bilingual engine and 240-case benchmark are verified in CI, a **Native Arabic Linguistic Red-Team Advisory** review is scheduled as our immediate post-MVP validation step before external benchmark publication.

---

### 7. Strategic Bets (Thesis, With Evidence Status)

Stated as bets, not as established moats. Each lists what exists in code today and what must still be proven.

**Bet 1: Insurability-as-a-Service (AIUC-1, six pillars).**
- *Thesis:* AIUC positions AIUC-1 (data & privacy, security, safety, reliability, accountability, societal risks; certification paired with optional agent insurance) as covering a gap that SOC 2 and ISO 27001 were not designed for. OffPolicy's continuous runtime telemetry can feed **both** a UAE readiness view (UAE PDPL, DIFC Regulation 10, DESC ISR, the Dec 2026 Federal AI Decree-Law scoped to **federal entities**, and Dubai AI Seal readiness, never the Seal itself) **and** an AIUC-1 pillar view, so one security spend can serve procurement and potentially underwriting.
- *Exists:* `pdf_forge/aiuc_attestation.py` maps benchmark aggregates and observed control outcomes to six equal-weight pillars; missing evidence earns zero credit; the "high" tier needs 85 overall and 70 in every pillar. Tested (K4: 8 passed).
- *Not true yet:* the rubric is OffPolicy's own. No insurer, broker or AIUC-accredited auditor has reviewed or accepted it; OffPolicy is not an AIUC auditor; we have not verified how any specific insurer words AI exclusions. Critics also note AIUC writes the standard, accredits certifiers and underwrites against it. First validation step: 2–3 broker/insurer discovery calls and one accredited-auditor conversation.

**Bet 2: The "397,000-company" marketplace-gatekeeper wedge.**
- *Thesis:* become the pre-listing security gate and runtime sidecar for chamber-run agent marketplaces: Dubai Chambers' Chamber AI Hub (22 agents, 100 planned over 18 months to two years depending on the source, aimed at 295,000+ companies) and Abu Dhabi Chamber + Presight's "Agentic AI for SMEs" programme (102,000+ registered SMEs). **295,000 + 102,000 = about 397,000 companies of combined potential reach**; the Dubai figure is a stated target, so treat the sum as an upper bound.
- *Capital backdrop (demand signal, not a channel):* Presight–Shorooq Fund I, US$100M (launched Sep 2025, ADGM-hosted); DIEZ's Oraseya Capital fund doubled to AED 1B (Oct 2026). Both are state-linked funding for AI companies; neither is a customer or partner of OffPolicy.
- *Exists:* a pilot LOI/RoE template (`business/gtm/PILOT_LOI_AND_ROE_TEMPLATE.md`).
- *Not true yet:* no agreement, pilot, listing requirement or integration with either chamber, Presight or any fund.

**Bet 3: Sovereign zero-data-exit verification.**
- *Thesis:* regulated UAE buyers need verifiable proof of agent security without sending prompts, Emirates IDs or payloads outside their perimeter, in a form that can migrate to post-quantum signatures.
- *Exists:* `build_zero_data_exit_proof` emits canonical RFC 8785 JSON with four SHA-256 commitments, aggregate telemetry, readiness scores, fixed UAE framework references and a mandatory non-Seal disclosure; a strict field allowlist; the PII scanner runs on the canonical bytes before signing and again before export or verification; Ed25519 and demo-tagged HMAC-SHA256 are tested; `LLM_PROVIDER=none` runs the engine with no external calls.
- *Not true yet:* ML-DSA (NIST FIPS 204) is an interface target, not an implementation; no integration with TII's QuantumGate (which runs Abu Dhabi's government post-quantum readiness programme, Dec 2026 reports) and none is claimed; no deployment inside a UAE VPC has been performed; and the proof authenticates the commitments and aggregates it is given, so independent recomputation or trusted collection is still needed to prove origin and egress.

---

## Part B: Business Model Canvas & AED Unit Economics (20% Weight)

### Customer Segments
1. **Primary (SME / Builder Wedge):** **Dubai Chamber AI Hub** builders & scaling startups (22 agents today, 100 planned; aimed at 295,000+ Dubai companies) and **Abu Dhabi Chamber / Presight SME programme** builders (102,000+ registered SMEs) shipping Finance, Procurement, and HR agents who need turnkey MCP protection and client trust.
2. **Secondary (Enterprise & Regulated):** **DIFC / ADGM financial institutions, UAE conglomerates, and federal/Dubai government suppliers** working under UAE PDPL, DIFC Reg 10, DESC ISR and DCAI AI Seal readiness; federal entities themselves also fall under the Dec 2026 Federal AI Decree-Law.
3. **Channel Partners:** UAE Big-4 advisory practices, regional MSSPs, and sovereign cloud system integrators packaging OffPolicy into AI governance engagements.

### Pricing & Unit Economics (AED)
| Tier | Target Buyer | Annual / Monthly Price (AED) | What's Included |
|---|---|---|---|
| **Builder / SME** | Chamber AI Hub startups & mid-market teams | **AED 1,500 – 3,500 / mo** | Hosted/CLI MCP Proxy, Bilingual Red-Team runs (up to 10 agents), T0–T1 deterministic firewall, monthly OWASP ASI scorecard |
| **Enterprise / DIFC / Sovereign VPC** | Banks, DIFC/ADGM firms, federal entities | **AED 180,000 – 450,000 / yr** | Air-gapped / VPC deployment, unlimited MCP servers, T2 drift + T3 statutory HITL integration, continuous **Dubai AI Seal Technical Readiness Evidence Packs**, crypto-agile audit ledger |

- **Gross Margin & COGS Advantage (<10% COGS impact):** Because **T0 (Sanitize/Pin)** and **T1 (Policy/PII/IFC)** are 100% deterministic CPU operations (<15 ms, **zero LLM calls on benign traffic**), per-request variable compute cost approaches zero. LLM calls are incurred only during scheduled red-team campaigns or rare high-risk T2 drift escalations (using lightweight Flash-class routers), which we project to yield **>90% software gross margins** on high-volume transaction agents (a projection, not audited results).
- **Payback & LTV/CAC:** A single prevented BEC/IBAN-swap invoice fraud (~AED 180k–500k average SME loss) or avoided PDPL/DIFC regulatory penalty yields immediate ROI. Target Enterprise ACV **AED 250,000**, <3-month payback via channel-assisted pilots.

### 3-Year Expansion Roadmap (MENA → Global)
- **Year 1 (UAE Foundation):** add shared durable session revocation so the now-wired honeytoken freeze survives multi-worker scaling, extend the benchmark to exercise the memory, swarm and multimodal controls, and re-run the live slice with the corrected paired-FPR accounting; broker/insurer discovery for the AIUC-1 thesis; Chamber AI Hub design partners → Native Arabic Linguistic Red-Team Advisory sign-off → DIFC Reg 10 & Federal AI Decree-Law readiness packs with 5–10 anchor UAE enterprises.
- **Year 2 (GCC Expansion):** Saudi Arabia (SDAIA PDPL / NCA ECC alignment), Qatar (QFC), and Bahrain financial/telecom sectors; Gulf, Najdi, and Levantine dialect expansions + multi-agent (`ASI07`) runtime confinement.
- **Year 3 (Global Regulated Agent Plane):** Export deterministic MCP IFC + bilingual forensics to EU (EU AI Act high-risk human oversight) and APAC regulated enterprises via cloud marketplace & MSSP channels.
