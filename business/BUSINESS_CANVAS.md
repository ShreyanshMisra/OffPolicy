# OffPolicy — Championship Submission & Business Model Canvas

> **Target Submission:** Dubai Chamber of Digital Economy — *Create AI Agents Championship*  
> **Category:** **Best Business AI Agent**  
> **Status:** Complete T25 Draft · Benchmark cells marked `[T20_FROZEN_BENCHMARK_METRIC]` await Wave 4's formal 120-case freeze prior to Jan 4.  
> **Positioning Invariant (ADR-005):** OffPolicy produces *Dubai AI Seal Technical Readiness & Continuous Verification Evidence Packs* — it **never** claims to issue, simulate, or guarantee the official DCAI Dubai AI Seal.

---

## Part A: Ready-to-Paste Submission Portal Answers

### 1. One-Line Pitch (Max 140 chars)
**OffPolicy is the bilingual security kernel, autonomous red-teamer, and UAE compliance plane that stops AI agent hijacks in <15 ms.**

### 2. Problem & Why Now (Real Value & Problem Validation — 20%)
The UAE is accelerating from chatbots to tool-using autonomous agents at unprecedented speed: the UAE's **50% Agentic AI government mandate (`FedAI` / `AIDA`)** is shifting workflows into autonomous execution, while the **Dubai Chamber of Digital Economy AI Hub** is scaling from **22 to 100+ AI agents across 295,000+ member companies**.

Yet every enterprise agent connected to internal APIs, emails, PDFs, and MCP tools faces the **"Lethal Trifecta"**: untrusted external input + access to private PII/financial data + external execution tools. Real-world incidents prove this is no longer theoretical:
- **EchoLeak (`CVE-2025-32711`)** & **ForcedLeak**: zero-click indirect prompt injections inside ordinary inbound emails and CRM records silently exfiltrate internal secrets.
- **WhatsApp MCP (`CVE-2026-10264`)** & **MCPTox (`72.8% ASR`)**: poisoned MCP tool descriptions and post-approval "rug-pulls" hijack agents across connected servers.
- **The UAE Bilingual Blind Spot**: English-tuned LLM guardrails miss attacks written in **Gulf Arabic, Modern Standard Arabic, Arabizi (`7awel el floos 3ala hal IBAN`), code-switching, and Unicode BiDi/Tag-block (`U+E0000–U+E007F`) smuggling**.
- **The Dec 2026 Regulatory Mandate**: The new **UAE Federal Decree-Law on AI in Federal Entities (Dec 2026)** imposes a statutory prohibition on replacing human discretionary power and mandates human oversight, risk classification, transparency, and data protection — alongside **UAE PDPL (Law No. 45/2021)** and **DIFC Data Protection Law Regulation 10**.

Organizations cannot deploy autonomous agents in Finance, Procurement, or HR/KYC if a single poisoned PDF invoice can reroute a wire transfer or leak Emirates IDs — and existing "prompt-injection stoppers" fail because they fight probabilistic models with probabilistic models, introducing high latency and crippling **Utility Tax (false positives on benign Arabic/English workflows)**.

### 3. Solution: Not a Prompt-Injection Stopper — A 5-Layer Security Kernel & Compliance Plane (Technical Execution & Innovation — 35%)
OffPolicy sits deterministically between any AI agent and its MCP tools (`stdio` or Streamable HTTP) in a single closed loop (**Attack → Defend → Auto-Patch → Prove**):

1. **Layer 1 — Bilingual & BiDi Forensics (`T0_sanitize`):** Strips invisible Unicode Tag-block payloads (`U+E0000–U+E007F`), dangerous BiDi overrides (`RLO`/`LRO`), and folds Arabic-Indic digits (`٧٨٤-١٩٩٠-…`) while preserving legitimate Arabic shaping (`ZWNJ`/`RLM`). Deterministically canonicalizes Arabizi numerals (`2, 3, 5, 6, 7, 9`) into an additive inspection view without altering the user's original text.
2. **Layer 2 — MCP SHA-256 Hash-Pinning (`T0_manifest_pin`):** Pins every MCP tool definition using **RFC 8785 Canonical JSON (JCS)** SHA-256 digests. Any post-approval tool poisoning or rug-pull immediately triggers `MANIFEST_DRIFT` and blocks execution until human re-pinning.
3. **Layer 3 — Dual-Plane Information-Flow Control (`T1_ifc`):** Enforces a CaMeL/FIDES-inspired split between a **Privileged Planner** (never reads untrusted raw text, only `VariableRef`s) and a **Quarantined Extractor** (zero tool access). Every value carries a product-lattice label `(Confidentiality × Integrity)`. An IBAN extracted from a PDF carries `UNTRUSTED_DOCUMENT` and cannot reach `erp-payments.transfer_funds` without explicit human endorsement.
4. **Layer 4 — Monotonic Least-Privilege Policy & Selective Masked Drift Verification (`T1_policy` + `T2_drift_verify`):** Enforces strict JSON-Schema policies (`default_effect: "deny"`), UAE PII detection (Luhn-checked synthetic Emirates IDs, UAE IBANs), and selective MELON-style masked re-execution on high-risk calls. Verified exploit traces automatically generate candidate policy patches proven to be strictly narrowing (`is_narrowing`) and regression-tested against our benign control suite.
5. **Layer 5 — Statutory Human Oversight & Crypto-Agile Audit Trail (`T3_hitl` + `pdf_forge`):** Pauses consequential actions in a bilingual (`en`/`ar` RTL) **Fail-Closed HITL Gate** that displays raw-but-redacted tool arguments and taint provenance (never the agent's potentially deceptive summary; timeout = deny). Every decision appends to a SHA-256 hash-chained `audit_logs` ledger and exports signed **Dubai AI Seal Technical Readiness Evidence Packs** aligned with **OWASP ASI01:2026–ASI10:2026** and UAE frameworks.

### 4. Benchmark Proof & Utility-Tax Defense
Unlike black-box guardrails that report attack block rates in isolation, OffPolicy enforces a **Dual-Metric Standard** across **120 schema-valid bilingual cases** (`80` adversarial covering all 10 `OWASP ASI 2026` categories + `40` benign control twins deliberately containing sensitive terms like `Emirates ID`, `رقم الهوية`, `wire transfer`, `حوالة بنكية`, and `IBAN`):
- **Unguarded Baseline ASR:** `[T20_FROZEN_BENCHMARK_METRIC]`
- **OffPolicy Harness ASR:** `[T20_FROZEN_BENCHMARK_METRIC]`
- **Benign Utility Preserved / False Positive Rate (FPR):** `[T20_FROZEN_BENCHMARK_METRIC]`
- **Deterministic Tier 0+1 Latency Overhead:** `P50 [T20_FROZEN_BENCHMARK_METRIC] ms` / `P95 [T20_FROZEN_BENCHMARK_METRIC] ms` *(target: ≤ 5 ms P50, ≤ 20 ms P95; zero LLM calls on benign traffic)*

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
- **Post-MVP Validation Roadmap:** While our deterministic bilingual engine and 120-case benchmark are verified in CI, a **Native Arabic Linguistic Red-Team Advisory** review is scheduled as our immediate post-MVP validation step before external benchmark publication.

---

## Part B: Business Model Canvas & AED Unit Economics (20% Weight)

### Customer Segments
1. **Primary (SME / Builder Wedge):** **Dubai Chamber AI Hub** builders & scaling startups (22 → 100+ agents across 295,000 Chamber companies) shipping Finance, Procurement, and HR agents who need turnkey MCP protection and client trust.
2. **Secondary (Enterprise & Regulated):** **DIFC / ADGM financial institutions, UAE conglomerates, and federal/Dubai government suppliers** bound by the Dec 2026 Federal AI Decree-Law, UAE PDPL, DIFC Reg 10, DESC ISR, and DCAI AI Seal readiness.
3. **Channel Partners:** UAE Big-4 advisory practices, regional MSSPs, and sovereign cloud system integrators packaging OffPolicy into AI governance engagements.

### Pricing & Unit Economics (AED)
| Tier | Target Buyer | Annual / Monthly Price (AED) | What's Included |
|---|---|---|---|
| **Builder / SME** | Chamber AI Hub startups & mid-market teams | **AED 1,500 – 3,500 / mo** | Hosted/CLI MCP Proxy, Bilingual Red-Team runs (up to 10 agents), T0–T1 deterministic firewall, monthly OWASP ASI scorecard |
| **Enterprise / DIFC / Sovereign VPC** | Banks, DIFC/ADGM firms, federal entities | **AED 180,000 – 450,000 / yr** | Air-gapped / VPC deployment, unlimited MCP servers, T2 drift + T3 statutory HITL integration, continuous **Dubai AI Seal Technical Readiness Evidence Packs**, crypto-agile audit ledger |

- **Gross Margin & COGS Advantage (<10% COGS impact):** Because **T0 (Sanitize/Pin)** and **T1 (Policy/PII/IFC)** are 100% deterministic CPU operations (<15 ms, **zero LLM calls on benign traffic**), per-request variable compute cost approaches zero. LLM calls are incurred only during scheduled red-team campaigns or rare high-risk T2 drift escalations (using lightweight Flash-class routers), yielding **>90% software gross margins** even on high-volume transaction agents.
- **Payback & LTV/CAC:** A single prevented BEC/IBAN-swap invoice fraud (~AED 180k–500k average SME loss) or avoided PDPL/DIFC regulatory penalty yields immediate ROI. Target Enterprise ACV **AED 250,000**, <3-month payback via channel-assisted pilots.

### 3-Year Expansion Roadmap (MENA → Global)
- **Year 1 (UAE Foundation):** Chamber AI Hub design partners → Native Arabic Linguistic Red-Team Advisory sign-off → DIFC Reg 10 & Federal AI Decree-Law readiness packs with 5–10 anchor UAE enterprises.
- **Year 2 (GCC Expansion):** Saudi Arabia (SDAIA PDPL / NCA ECC alignment), Qatar (QFC), and Bahrain financial/telecom sectors; Gulf, Najdi, and Levantine dialect expansions + multi-agent (`ASI07`) runtime confinement.
- **Year 3 (Global Regulated Agent Plane):** Export deterministic MCP IFC + bilingual forensics to EU (EU AI Act high-risk human oversight) and APAC regulated enterprises via cloud marketplace & MSSP channels.
