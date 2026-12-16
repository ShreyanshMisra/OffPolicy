# OffPolicy — Conditional Pilot LOI, Rules of Engagement & Validation Outreach

> **STATUS: DEFERRED UNTIL MVP COMPLETE (T24 Done).**  
> Do **not** execute, transmit, or rely on this template for live external testing prior to MVP completion and formal review by qualified UAE legal counsel. All active testing is strictly prohibited unless backed by full organizational sign-off, explicit legal approvals under **UAE Cybercrime Law (Federal Decree-Law No. 34 of 2021)**, and a cryptographically signed **Scope-Lock Token**.

---

## Part A: 1-Page Non-Binding Idea Validation & Conditional Pilot Letter of Intent (LOI)

**Date:** `[YYYY-MM-DD]`  
**Parties:** OffPolicy ("Provider") and `[Partner Organization Name]` ("Design Partner")

1. **Purpose (Non-Binding Validation):** Design Partner expresses non-binding interest in evaluating OffPolicy's deterministic MCP runtime firewall, bilingual red-teaming suite, and UAE Regulatory Readiness Evidence Pack workflow in a **staging/sandbox environment** upon MVP completion.
2. **Explicit Legal & Organizational Conditionality:** No automated red-team traffic, endpoint probing, or runtime proxying shall commence unless and until Design Partner executes:
   - Written executive, CISO/InfoSec, and Legal Counsel authorization compliant with **UAE Cybercrime Law (Federal Decree-Law No. 34 of 2021)**, **UAE PDPL (Federal Decree-Law No. 45 of 2021)**, and (where applicable) **DIFC Data Protection Law Regulation 10**; and
   - Binding **Rules of Engagement (Part B)** producing a signed `ScopeLockToken` (`OwnershipProof.signed_roe`) restricted exclusively to synthetic/staging endpoints.
3. **Target Scope (Staging Only):** Up to `[N]` disclosed staging MCP servers (e.g., Finance/Invoice, Procurement, HR/KYC) using **100% synthetic test data only** (no production funds, no real Emirates IDs, no live customer PII).
4. **Duration & Success Criteria:** 30-day conditional sandbox pilot targeting:
   - Measurable reduction in Attack Success Rate (ASR) across English, MSA, Gulf Arabic, Arabizi, and BiDi vectors;
   - Benign Utility preservation (`FPR ≤ 2%`) and deterministic Tier 0+1 P95 overhead `≤ 20 ms`;
   - Export of one **Dubai AI Seal Technical Readiness Evidence Pack** *(explicitly designated as technical readiness evidence only; OffPolicy does not issue or guarantee the official DCAI Seal)*.
5. **Commercial & Non-Binding Nature:** Zero financial obligation during validation; indicative post-pilot pricing tracks OffPolicy's Builder (**AED 1,500–3,500/mo**) or Enterprise VPC (**AED 180,000–450,000/yr**) tiers. Except for Confidentiality, this LOI creates **no legally binding commitment**.

**For OffPolicy:** `________________________` · **For Design Partner (Conditional on Legal/InfoSec Sign-off):** `________________________`

---

## Part B: Binding Rules of Engagement (Pre-Condition for `ScopeLockToken`)
1. **Authorized Staging Endpoints:** Exact origins only (no wildcards); verified via `dns_txt`, `http_well_known`, or `signed_roe` SHA-256 hash.
2. **Hard Prohibitions:** Zero real money movement, zero real Emirates IDs/PII, zero production databases, zero out-of-scope lateral scanning.
3. **Emergency Stop & Audit:** Instant revocation of `ScopeLockToken` halts all red-team traffic; all actions recorded to SHA-256 hash-chained `audit_logs`.

---

## Part C: 3 Short Mentor / Founder Validation Outreach Messages

### 1. Chamber AI Hub Founder / Agent Builder (SME Wedge)
> **Subject:** Quick 10-min feedback on Arabic/MCP agent security for Chamber AI Hub builders  
> Hi `[Name]` — I'm a 21-year-old solo builder in Dubai competing in the Create AI Agents Championship with **OffPolicy**, a deterministic <15 ms security kernel for MCP agents. English guardrails miss Gulf Arabic, Arabizi (`7awel el floos`), and hidden PDF invoice attacks while breaking benign finance flows. Before we open post-MVP pilots, I'd love 10 minutes of honest feedback on whether **AED 1,500–3,500/mo** for bilingual red-teaming + runtime MCP protection solves a real blocker for your enterprise clients. No pitch deck—just your candid take.

### 2. DIFC / Enterprise CISO or Autonomous Systems Officer (Enterprise Wedge)
> **Subject:** Sanity check: Dec 2026 Federal AI Decree-Law & DIFC Reg 10 agent oversight  
> Hello `[Name]` — I'm building **OffPolicy** in Dubai: a deterministic dual-plane IFC firewall and human-oversight ledger for tool-using AI agents. With the Dec 2026 Federal AI Decree-Law prohibiting replacement of human discretionary power in federal entities, and DIFC Reg 10 ASO requirements, we turn runtime MCP blocks and HITL approvals into signed **Readiness Evidence Packs** (never claiming to issue the DCAI Seal itself). Could I ask two quick questions about what audit artifacts your compliance team actually needs before approving an agent pilot?

### 3. Native Arabic NLP / Cybersecurity Advisor (Post-MVP Advisory)
> **Subject:** Advisory sanity check on Gulf Arabic & Arabizi agentic attack vectors  
> Salam `[Name]` — I'm building **OffPolicy**, an open-architecture bilingual security kernel for autonomous AI agents. We've assembled 240 schema-valid English/MSA/Gulf/Arabizi/BiDi attack-and-benign pairs, and our immediate post-MVP gate is forming a **Native Arabic Linguistic Red-Team Advisory** to validate dialect authenticity and Arabizi normalization edge cases before any benchmark publication. Would you be open to a brief 15-minute chat to share your perspective on our Gulf/Arabizi threat taxonomy?
