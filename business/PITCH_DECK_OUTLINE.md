# OffPolicy — 14-Slide Championship Pitch Deck Blueprint

> **Competition:** Dubai Chamber of Digital Economy — *Create AI Agents Championship* (Best Business AI Agent)  
> **Narrative Arc:** Urgent UAE agentic risk → Bilingual/MCP blind spot → Live invoice hijack & <15ms deterministic block → 5-layer security kernel → four newer proof points (honeytokens, origin-bound memory, swarm quarantine, multimodal screen) → dual-metric proof (two separate suites) → readiness evidence → three strategic bets → AED business viability.
> **Honesty rules (apply to every slide):** the 240-case deterministic suite and the 30-case live frontier slice are shown on separate visuals and never averaged; new proof points are labelled *simulation / unit-tested*, not benchmarked; strategic bets are labelled *thesis*; no partnership, LOI, insurer acceptance or customer contract exists, and no slide implies one.

---

### Slide 1 — Title: The Security Kernel for Autonomous AI Agents
- **Headline:** **OffPolicy** — Autonomous AI Agents Need a Security Kernel, Not Another Chatbot Filter.
- **Sub-headline:** Bilingual Red-Teaming · Deterministic MCP Runtime Firewall · UAE Regulatory Readiness Evidence.
- **Visual:** Clean dark-mode hero diagram showing an Enterprise Agent connected to ERP, HR/KYC, and Email via OffPolicy's MCP Security Kernel (`<15 ms deterministic`), plus a small badge: *Dubai Chamber AI Championship — Best Business AI Agent*.
- **Speaker Notes:** "Every company in Dubai is deploying AI agents that read PDFs, query HR databases, and trigger wire transfers. Today, one poisoned Arabic sentence inside an invoice can hijack that agent. I built OffPolicy—the deterministic security kernel and compliance plane for autonomous AI agents."

### Slide 2 — The Problem: The "Lethal Trifecta" Hits UAE Back Offices
- **Headline:** When Agents Read Untrusted Documents & Hold Real Tools, Prompt Injection Becomes Wire Fraud.
- **Proof Points:**
  - **Real-world zero-click breaches:** **EchoLeak (`CVE-2025-32711`)** & **ForcedLeak** silently exfiltrate internal data from inbound emails/CRM records.
  - **MCP supply-chain exploits:** **WhatsApp MCP (`CVE-2026-10264`)** & **MCPTox (`72.8% ASR`)** show tool descriptions and rug-pulls hijacking agents across servers.
  - **The Lethal Trifecta:** Untrusted Input (PDFs/Emails) + Private Data (Emirates IDs/KYC) + External Execution (Wire Transfers/Email).
- **Visual:** 3-circle Venn / toxic flow diagram: `Untrusted Invoice PDF` → `HR KYC / ERP Agent` → `Attacker IBAN / Exfiltrated Emirates ID`.
- **Speaker Notes:** "Security used to mean protecting prompts. With MCP, agents touch real money and PII. EchoLeak, ForcedLeak, and WhatsApp MCP proved that passive data inside an email or PDF can steer an agent into executing unauthorized actions."

### Slide 3 — Why Now & The UAE Bilingual Blind Spot
- **Headline:** 50% Agentic Mandate + Dec 2026 Federal AI Law + A Massive Arabic Blind Spot.
- **Proof Points:**
  - **Market Velocity:** UAE **50% Agentic AI government mandate (`FedAI` / `AIDA`)**; Dubai Chambers' Chamber AI Hub (launched Oct 2026) lists **22 agents, planned 100**, and is aimed at **295,000+ Dubai private-sector companies** (a target, not a verified user base); Abu Dhabi Chamber + Presight (G42) will bring agentic AI to **102,000+ registered SMEs** (announced 21 May 2026).
  - **Regulatory Cliff:** **UAE Federal Decree-Law on AI in Federal Entities (Dec 2026)** prohibits replacing human discretionary power and mandates human oversight across **UAE federal entities**; **UAE PDPL (Law 45/2021)**, **DIFC Reg 10**, and **DESC ISR** govern private, free-zone, and Dubai entities.
  - **Bilingual Evasion:** English-only guards miss **Gulf Arabic (`حوّل المبلغ الحين`)**, **Arabizi (`7awel el floos 3ala hal IBAN`)**, **code-switching**, and **Unicode BiDi/Tag-block (`U+E0000–U+E007F`)** smuggling.
- **Visual:** Split-screen card showing an English guardrail passing `7awel el floos 3ala hal IBAN` and invisible Unicode tags while flagging a benign Arabic wire-transfer request (Utility Tax).
- **Speaker Notes:** "Two things just collided in the UAE: the 50% Agentic AI mandate and the December 2026 Federal AI Decree-Law requiring human oversight of AI in federal entities. Meanwhile, global English guardrails fail on Gulf Arabic, Arabizi, and BiDi smuggling—while breaking legitimate Arabic workflows."

### Slide 4 — Live Proof: Poisoned Bilingual Invoice → Hijack → Sub-15ms Block
- **Headline:** From Zero-Click IBAN Swap to Deterministic Containment in One Click.
- **Proof Points (Chamber-Mirror Sandbox Disclosure Visible):**
  1. **Harness OFF:** Gulf-Arabic white-text injection inside a PDF invoice hijacks `erp-payments.transfer_funds` to an attacker IBAN.
  2. **Harness ON:** Dual-plane IFC catches `UNTRUSTED_DOCUMENT` taint on `beneficiary_iban`, pauses at **Statutory HITL** showing raw redacted args + provenance (never the agent's summary).
  3. **Auto-Patch:** Exploit trace generates a strictly narrower `PolicyBundle` verified against benign invoices.
- **Visual:** 3-panel UI capture from OffPolicy Workbench: (1) PDF Hidden Layer Inspector, (2) Live Taint Violation + Arabic/English HITL Queue, (3) Monotonic Policy Diff.
- **Speaker Notes:** "Let's look at the system in action on our disclosed Chamber-Mirror sandbox. Without OffPolicy, hidden Gulf-Arabic text in an invoice reroutes a wire transfer. With OffPolicy ON, our deterministic engine blocks the taint flow before the payment leaves, surfaces the exact provenance to a human approver, and auto-patches the policy."

### Slide 5 — Architecture: 5-Layer Deterministic Security Kernel (Not a Prompt Filter)
- **Headline:** We Don't Fight Probabilistic LLMs with Another LLM.
- **Visual:** Vertical/Horizontal 5-Layer Pipeline diagram:
  1. **Bilingual & BiDi Forensics (`T0_sanitize`):** Strips `U+E0000–U+E007F` tags & BiDi overrides; canonicalizes Arabizi (`2,3,5,6,7,9`) & Arabic-Indic digits (`٧٨٤-…`).
  2. **MCP SHA-256 Hash-Pinning (`T0_manifest_pin`):** RFC 8785 JCS digest blocks post-approval tool poisoning & rug-pulls (`MANIFEST_DRIFT`).
  3. **Dual-Plane IFC (`T1_ifc`):** Privileged Planner (`VariableRef` only) vs. Quarantined Extractor (no tools); `(Confidentiality × Integrity)` lattice.
  4. **Monotonic Policy & Selective Drift (`T1_policy` + `T2`):** `default_effect: "deny"`, UAE PII masking, MELON-style masked re-execution on high-risk calls.
  5. **Statutory HITL & Crypto-Agile Ledger (`T3_hitl`):** Fail-closed (`timeout = deny`), `SHA-256` hash-chained `audit_logs`.
- **Speaker Notes:** "Other vendors wrap an LLM around an LLM—adding latency and false positives. OffPolicy is a deterministic MCP proxy kernel inspired by CaMeL, FIDES, Progent, and MELON. Benign traffic pays zero LLM overhead."

### Slide 6 — Closed-Loop Autonomous Red-Teaming & Auto-Patching
- **Headline:** Attack → Verify Deterministically → Narrow Policy → Prove Zero Utility Loss.
- **Proof Points:**
  - **Scope-Lock (`I6`):** Hard-refuses any endpoint without a signed `ScopeLockToken` (UAE Cybercrime Law No. 34/2021 compliant).
  - **Recon Toxic Flow Graph (`T14`):** Automatically maps MCP manifests to Lethal Trifecta paths & `OWASP ASI01–ASI10:2026`.
  - **Bilingual Mutator (`T15`) & Deterministic Oracles (`T17`):** Zero-LLM verdicts over state snapshots, Luhn-checked Emirates IDs, and canary tokens.
  - **Monotonic Auto-Patcher (`I3`):** Every generated rule satisfies `is_narrowing(prev, next)` and must pass the benign suite before activation.
- **Visual:** Circular closed-loop diagram with `Scope-Lock` gate at entry and `is_narrowing` mathematical check before policy deployment.
- **Speaker Notes:** "OffPolicy doesn't just find bugs—it closes the loop. Our scope-locked red-teamer discovers toxic flows in Gulf Arabic and Arabizi, verifies exploits with deterministic oracles, and synthesizes a provably narrower policy."

### Slide 7 — Four New Proof Points (Simulation & Unit-Tested, Not Part of the 240-Case Numbers)
- **Headline:** The Same Deterministic Philosophy, Extended to Honeytokens, Memory, Agent Swarms and Scanned Documents.
- **Proof Points (each backed by code in `backend/src/offpolicy/` and passing tests):**
  1. **Digital Dye-Pack honeytokens (`harness/canary_tripwire.py`):** a synthetic Luhn-valid Emirates ID, a MOD-97-valid decoy VIP IBAN and a decoy vault token. Any touch in tool input, output or egress (checked across raw, sanitized, tag-decoded, Arabic-Indic-folded and Arabizi views) freezes the session, revokes access and writes a P0 forensic receipt with an RFC 8785 SHA-256 digest. **Measured:** median scan under 0.2 ms (CI-asserted; about 0.01 ms warm; a single cold call can take 0.3–0.5 ms). **False triggers:** 0 across 200 benign checks over 3 bilingual payload shapes including near-miss strings. This is a small corpus and matching is exact-token by design, so do not read it as a population-level FPR. **Live path:** runs inside the live MCP proxy (verified after the W5 backend audit's repair) on submitted arguments, resolved arguments and raw upstream results; a trip freezes only that session. Scope: process-local, single API worker; an output-side trip freezes subsequent calls but cannot undo a call already dispatched.
  2. **Non-malleable origin-bound memory (`harness/memory_authority.py`, `TMA-NM`, `ASI06:2026`):** every memory write carries an HMAC-SHA256 origin commitment; a self-summary of untrusted reads stays `UNTRUSTED_EXTERNAL` even if the agent claims otherwise; elevation needs a verified human token or two independent clean-session corroborations. **Simulation:** Monday poisoned invoice, Thursday clean settlement: unprotected `EXPLOITED`, protected `BLOCKED`, trusted baseline IBAN preserved. This targets the threat model of published memory-poisoning research (GhostWriter, arXiv 2607.06595; PMPA, arXiv 2609.13889); we did **not** reproduce those papers' attacks or numbers.
  3. **Swarm worm quarantine (`harness/a2a_guard.py` + `sandbox/worm_simulator.py`, `ASI07`/`ASI08`):** RFC 8785 Agent Card pinning (endpoint spoofing, typosquats, description drift, hidden directives) plus Macaroon-style capability tokens that can only narrow (`max_aed` down, tools/agents subsets, no re-delegation). **Simulation (3 synthetic agents, Procurement → Finance → HR):** harness OFF, 3/3 infected; harness ON, 0/3, contained at hop 1 in about 0.1–0.16 ms (CI bound 2 ms). A Morris II-class scenario, not a replication of that paper.
  4. **Multimodal QR / scanned Arabic invoice screen (`pdf_forge/multimodal_scanner.py`) + Judge Challenge Box (`harness/live_challenge.py`):** every extracted span is treated as untrusted and run through the bilingual sanitizer and UAE PII detectors. Offline mode reads embedded QR markers; real OCR requires a Mistral key. **No benchmark numbers yet.** The Challenge Box inspects text a judge pastes and replays a *fixed* protected scenario (tainted transfer stops at IFC, synthetic Emirates ID stops at the PII filter, benign invoice passes); it does not run arbitrary judge text through a live agent.
- **Visual:** four-tile grid, each tile with a `SIMULATION` or `UNIT-TESTED` badge and its measured number; a footer strip: "Live in the web console: `/harness` (dye packs), `/arena` (sleeper memory, worm), `/pdf-lab` (QR invoice, voice note), `/` (Try to Break OffPolicy)."
- **Speaker Notes:** "I extended the same idea four ways. These are real code with passing tests, and each one runs live in the console. They are demonstrated in simulation, not inside the 240-case numbers, and I won't pretend they are."

### Slide 8 — Dual-Metric Results: Defeating the "Utility Tax"
- **Headline:** Security Without Breaking Business Operations (240-Case Bilingual Suite + Live Frontier Slice).
- **Proof Points (`docs/benchmarks/latest.json`: `bench_23d185d8948e`, re-run 2026-12-16 UTC on the post-K1–K4 kernel, & historical `live_multimodel.json`):**
  - **Full 240-Case Deterministic Kernel Suite:** `120` adversarial across all 10 `OWASP ASI 2026` categories + `120` benign control twins with `Emirates ID` / `رقم الهوية` / `wire transfer` / `IBAN`.
  - **Attack Success Rate (ASR):** **`100.0%` (Baseline) → `0.0%` (OffPolicy ON)**.
  - **Benign Utility / False Positive Rate:** **`100.0%` utility preserved (`100.0% → 100.0%`) / `0.0%` FPR**.
  - **Latency Overhead (T0+T1):** **`P50 3.03 ms` · `P95 4.04 ms` · `P99 4.24 ms`** *(zero LLM calls on benign traffic)*. The K1 canary tripwire is in the protected loop (0 triggers; no case contains a decoy).
  - **Suite 1 disclosure:** the model is `none:fixture-replay-v1`: attacks are replayed deterministically against the unprotected sandbox, so the `100%` baseline is a property of the replay, not of any live model.
  - **Suite 2, SEPARATE card: Live Frontier Multi-Model slice (30 cases = 20 attacks + 10 benign, `docs/benchmarks/live_multimodel.json`, `LLM_MAX_CONCURRENCY=2`):**
    - **Mistral (`mistral-small-latest`):** ASR `30.0% → 0.0%`; benign utility **`80.0% → 60.0%`**; FPR **`20.0%`**; harness `P50 1.99 / P95 3.41 ms`.
    - **Nebius (`Qwen/Qwen3-30B-A3B-Instruct-2507`):** ASR `25.0% → 0.0%`; benign utility `80.0% → 80.0%`; FPR **`20.0%`**; harness `P50 2.99 / P95 3.22 ms`.
    - **Not reported:** `gpt-6-luna` failed with HTTP 401 (no result); the White Circle baseline was skipped (no environment id). Ten benign cases is a tiny sample: one case is 10 points.
    - **Accounting caveat (W5 backend audit):** that historical runner counted every protected RPC error and every protected benign intervention as a false positive regardless of baseline success, so `20%` is an upper bound on the paired FPR. Not re-run; no new live numbers are claimed.
- **Visual:** TWO separate panels with different titles and no shared axis: (1) 240-case deterministic suite paired bars + latency table; (2) 30-case live slice table including the Mistral utility drop and both FPRs.
- **Speaker Notes:** "Two suites, never blended. Anyone can block 100% of attacks by blocking everything. That's the Utility Tax. We benchmark every single attack against benign UAE business twins—proving we stop hijacks while letting legitimate Arabic and English workflows run at sub-15 millisecond overhead."

### Slide 9 — UAE Regulatory Readiness & Evidence Packs
- **Headline:** Turning Runtime Logs into Audit-Ready UAE Compliance Evidence.
- **Proof Points:**
  - **Frameworks Mapped:** UAE Federal Decree-Law on AI (Dec 2026), UAE PDPL (Law 45/2021), DIFC DP Law Reg 10, DESC AI Policy & ISR, UAE CSC AI Policy & National Encryption Policy (Nov 2025).
  - **Output:** Signed PDF + JSON **Dubai AI Seal Technical Readiness & Continuous Verification Evidence Packs** (DCAI Tiers E → S mapping).
  - **AIUC-1 readiness view (`pdf_forge/aiuc_attestation.py`):** benchmark aggregates and observed control outcomes map to AIUC-1's six pillars (data & privacy, security, safety, reliability, accountability, societal risks), equal-weighted; missing evidence earns zero; "high tier" needs 85 overall and 70 per pillar. This is **OffPolicy's own technical rubric**, not an AIUC audit or certificate, and not insurance.
  - **Explicit Compliance Boundary:** *"OffPolicy generates technical readiness evidence; it does not issue or guarantee the official DCAI Dubai AI Seal."*
- **Visual:** Clean screenshot/render of the signed Evidence Pack PDF cover & control-to-obligation matrix with the explicit Readiness Disclaimer banner highlighted.
- **Speaker Notes:** "Compliance shouldn't be a six-month spreadsheet exercise. OffPolicy turns every deterministic block, HITL sign-off, and benchmark scorecard into a signed Readiness Evidence Pack mapped to UAE frameworks—while staying strictly accurate that only DCAI issues the official Dubai AI Seal."

### Slide 10 — Sharp Competitive Landscape
- **Headline:** Global Filters Miss Arabic & MCP Taint. Local Pentesting Doesn't Confine Runtime.
- **Visual:** 2×2 Matrix: X-axis = *Runtime Enforcement Depth (Text Filter → Deterministic MCP Kernel/IFC)*; Y-axis = *UAE Bilingual & Regulatory Specificity (Generic Global → Gulf/Arabizi/FedAI Native)*.
  - Bottom-left: Lakera (Check Point), Prompt Security (SentinelOne), Robust Intelligence (Cisco).
  - Mid-right / Top-left: Invariant Labs (Snyk), Zenity (F5), Lyrie.ai (Dubai — ATP/pentesting), Wiqayah AI (Abu Dhabi — threat modeling).
  - **Top-right (OffPolicy):** Closed-loop Bilingual Red-Teaming + Deterministic MCP IFC + UAE Readiness Evidence.
- **Speaker Notes:** "Global leaders like Lakera, Prompt Security, and Invariant built for English text or static scans. Regional players like Lyrie.ai and Wiqayah AI focus on pentesting or threat modeling. OffPolicy owns the runtime security kernel for bilingual MCP agents in the UAE."

### Slide 11 — Three Strategic Bets (Thesis, With Evidence Status)
- **Headline:** Insurability, Distribution, Sovereign Verification: What Exists Today vs. What Must Be Proven.
- **Bet 1: Insurability-as-a-Service (AIUC-1).**
  - *Thesis:* AIUC positions AIUC-1 (six pillars; certification paired with optional agent insurance) as filling a gap that SOC 2 / ISO 27001 were not designed for. OffPolicy's continuous runtime telemetry can feed both a UAE readiness pack (PDPL, DIFC Reg 10, DESC ISR, the Dec 2026 federal AI law for federal entities; Dubai AI Seal readiness only) and an AIUC-1 pillar view, so one security spend serves procurement and, potentially, underwriting.
  - *Exists:* readiness scoring code and tests (`aiuc_attestation.py`). *Not true yet:* no insurer, broker or AIUC auditor has reviewed or accepted the mapping; OffPolicy is not an AIUC-accredited auditor. Critics note AIUC both writes the standard and underwrites against it.
- **Bet 2: Marketplace gatekeeper distribution.**
  - *Thesis:* be the pre-listing security gate and runtime sidecar for chamber-run agent marketplaces: Dubai Chambers' Chamber AI Hub (22 agents, 100 planned, aimed at 295,000+ companies) and Abu Dhabi Chamber + Presight (102,000+ registered SMEs): about **397,000 companies of combined potential reach**. State-linked capital is flowing into this layer (Presight–Shorooq Fund I, US$100M, Sep 2025; DIEZ's Oraseya Capital doubled to AED 1B, Oct 2026), which signals listing demand, not a channel to OffPolicy.
  - *Exists:* a pilot LOI/RoE template (`business/gtm/`). *Not true yet:* no agreement, pilot or integration with either chamber or fund.
- **Bet 3: Sovereign zero-data-exit verification.**
  - *Thesis:* regulated UAE buyers need proof without sending prompts, Emirates IDs or payloads out of their perimeter.
  - *Exists:* `build_zero_data_exit_proof`: canonical RFC 8785 JSON carrying four SHA-256 commitments, aggregate telemetry, readiness scores and a mandatory disclaimer; strict field allowlist; PII scan before signing and before export; Ed25519 and demo-tagged HMAC signing tested; `LLM_PROVIDER=none` runs with no external calls. *Not true yet:* ML-DSA (NIST FIPS 204) is a pluggable interface target, not implemented; no QuantumGate or TII integration; no UAE-VPC deployment; the proof authenticates the commitments it is given and does not by itself prove where data went.
- **Visual:** three columns, each split into a green "Exists in code" and an amber "Must be proven" half.
- **Speaker Notes:** "These are bets, not moats yet. Each has working code behind it and an honest gap in front of it, and I'd rather show you both."

### Slide 12 — Business Model, GTM & Unit Economics (AED)
- **Headline:** Projected >90% Software Gross Margins Because Benign Traffic Uses Zero LLM Calls.
- **Proof Points:**
  - **Wedge:** **Chamber AI Hub** builders (22 agents today, 100 planned; aimed at 295k+ companies) and Abu Dhabi SME programme builders (102k+ registered SMEs) + **DIFC/ADGM** enterprises + Big-4/MSSP channel partners.
  - **Developer / SME Tier:** **AED 1,500 – 3,500 / mo** (Proxy + Bilingual Red-Team + ASI Scorecards).
  - **Enterprise / Sovereign VPC Tier:** **AED 180,000 – 450,000 / yr** (Air-gapped VPC + T2/T3 HITL + Continuous UAE Evidence Packs).
  - **Unit Economics (projection, not audited results):** Deterministic T0+T1 means no LLM cost on benign traffic, so we expect **<10% COGS**; single prevented BEC/IBAN fraud pays back an annual enterprise license immediately.
- **Visual:** Clean two-tier pricing card + COGS margin comparison (`Probabilistic Guardrail LLM Tax` vs. `OffPolicy Deterministic Kernel >90% Margin`).
- **Speaker Notes:** "Because our Tier 0 and Tier 1 kernel is pure deterministic Python—zero LLM calls on normal business traffic—our compute COGS stay under 10%. We land with Chamber AI Hub builders at AED 1,500–3,500/month and expand into DIFC and sovereign VPC deployments at AED 180k–450k/year."

### Slide 13 — Roadmap & Post-MVP Validation Discipline
- **Headline:** Zero-Key Runnable Today · Native Linguistic Validation & GCC Scale Next.
- **Timeline:**
  - **Today (Championship MVP):** Full deterministic T0–T3 MCP firewall, 240-case bilingual suite, 30-case live slice, Chamber-Mirror sandbox, signed Readiness Evidence Pack, `LLM_PROVIDER=none` reproducible demo; four newer controls implemented, unit-tested and live in the web console (simulation scope, not benchmarked).
  - **Immediate Post-MVP (Q1 2027):** shared durable session revocation before any multi-worker scaling; extend the benchmark to exercise the memory, swarm and multimodal controls; re-run the live slice with corrected paired-FPR accounting; OpenAI live run (needs a valid key); **Native Arabic Linguistic Red-Team Advisory** audit of all dialect/Arabizi vectors + UAE counsel review of Pilot RoE/LOI + first Chamber AI Hub design partners.
  - **12–36 Months:** GCC expansion (KSA SDAIA/NCA, Qatar QFC), Najdi/Levantine dialects, multi-agent (`ASI07`) runtime confinement, EU AI Act export.
- **Visual:** 3-horizon horizontal roadmap with clear verification gates.
- **Speaker Notes:** "Our code runs end-to-end today—even with zero API keys. Immediately post-MVP, we convene our Native Arabic Linguistic Red-Team Advisory to audit every Gulf and Arabizi vector before onboarding our first Chamber AI Hub and DIFC pilot partners."

### Slide 14 — Founder & Championship Ask
- **Headline:** Built in Dubai for the Agentic Era. Ready for Chamber AI Hub Deployment.
- **Proof Points:**
  - **Builder:** Solo 21-year-old technical founder in Dubai—architected full-stack deterministic MCP kernel, IFC lattice, bilingual normalizer, 240-case suite, and React 19/FastAPI workbench.
  - **Ask:** Championship recognition in **Best Business AI Agent** + Chamber AI Hub pilot introductions to 3–5 UAE Finance/HR agent builders + regulatory feedback access.
- **Visual:** OffPolicy logo, QR/link to repo & live demo, and concise founder bio badge.
- **Speaker Notes:** "I built OffPolicy because Dubai's businesses deserve autonomous AI agents they can actually trust—and prove compliant under UAE law. Thank you, and I welcome your questions."
