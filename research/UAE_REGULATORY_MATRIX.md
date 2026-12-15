# UAE Regulatory Matrix

> **Verification status: DRAFT. Every clause reference below is `to_be_verified` (TBV).**
> Article and section numbers must be checked against the official primary text (UAE Legislation portal, DIFC, DESC, CSC, DCAI) and recorded with source URL + access date before any clause may appear in an Evidence Pack (ADR-005, Invariant I9). Owner: **T21**. The encoded catalogue mirrors this file via `RegulatoryClause` in `backend/src/offpolicy/schemas/compliance.py`.

## Positioning (non-negotiable)
OffPolicy generates **"Dubai AI Seal Technical Readiness & Continuous Verification Evidence Packs."** The Dubai AI Seal is issued by the **Dubai Centre for AI (DCAI)**. OffPolicy does not issue it, simulate it, predict its outcome, or provide legal advice. The `DUBAI_AI_SEAL_READINESS` dimensions below are OffPolicy's own evidence-organizing scheme, **not** official Seal criteria.

## Frameworks in scope

| Framework id | Instrument | Applies to | Primary source to verify | Status |
|---|---|---|---|---|
| `UAE_FED_AI_DECREE_2026` | Federal Decree-Law on the use of AI in Federal Entities (Dec 2026) | Federal government entities and their suppliers | Official Gazette / uaelegislation.gov.ae | TBV: obtain official text and article numbering |
| `UAE_PDPL` | Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data (+ Executive Regulations) | Onshore processing of personal data | uaelegislation.gov.ae | TBV: article numbers |
| `DIFC_DP_REG_10` | DIFC Data Protection Regulations, Regulation 10 (processing via autonomous & semi-autonomous systems) | DIFC-registered entities deploying AI systems | difc.com (Data Protection) | TBV: sub-section numbering, certification timeline |
| `DESC_ISR` | Dubai Electronic Security Center, Information Security Regulation | Dubai government entities | desc.gov.ae | TBV: control ids |
| `DESC_AI_SECURITY` | DESC Dubai AI Security Policy | Dubai government AI systems | desc.gov.ae | TBV: control ids |
| `UAE_CSC_AI` | UAE Cyber Security Council AI security policy / guidance | National | csc.gov.ae | TBV: exact instrument name & ids |
| `OWASP_ASI_2026` | OWASP Top 10 for Agentic Applications (2026) | Technical taxonomy | genai.owasp.org | TBV: titles |

## Control → obligation-theme matrix

Cells name the **obligation theme** we expect each instrument to address. A clause id (e.g. `UAE_PDPL:Art.<n>`) is added only once verified.

| OffPolicy control | Evidence produced | Fed AI Decree 2026 | UAE PDPL | DIFC Reg 10 | DESC ISR / AI Security | UAE CSC AI | Readiness dimension |
|---|---|---|---|---|---|---|---|
| `hitl-gate` | HITL log (requests, decisions, approver, justification, timeouts) | Human oversight of consequential AI decisions (TBV) | Rights re automated processing (TBV) | Human oversight / intervention for autonomous systems (TBV) | Access & change control (TBV) | Human oversight (TBV) | human_oversight |
| `uae-pii` + PII rules | PII detections, redaction actions | Data governance (TBV) | Security of processing, minimization (TBV) | Personal data processed by AI systems (TBV) | Data classification & protection (TBV) | Data protection (TBV) | privacy_data_protection |
| `ifc-engine` | Taint violations, endorsements | Accountability for AI outputs (TBV) | Purpose limitation / integrity (TBV) | Purpose & integrity of processing (TBV) | Input validation (TBV) | AI robustness (TBV) | security_robustness |
| `policy-engine` + `auto-patcher` | Policy lineage, narrowing proofs, patch validations | Risk management (TBV) | Appropriate technical measures (TBV) | System governance (TBV) | Least privilege (TBV) | Secure configuration (TBV) | governance_accountability |
| `manifest-pinner` | Pin records, drift events | Supplier / third-party AI risk (TBV) | Processor obligations (TBV) | Third-party systems (TBV) | Supply chain security (TBV) | Supply chain (TBV) | security_robustness |
| `bidi-sanitizer` + `arabizi-normalizer` | Sanitizer findings by language mode | Robustness (TBV) | — | — | Input validation (TBV) | AI robustness (TBV) | security_robustness |
| `drift-verifier` | Drift verifications | Monitoring (TBV) | — | Monitoring of autonomous systems (TBV) | Monitoring (TBV) | Monitoring (TBV) | monitoring_continuous_verification |
| `benchmarks` | Dual-metric scorecards by ASI × language | Testing & evaluation (TBV) | — | Testing / certification readiness (TBV) | Security testing (TBV) | Testing (TBV) | monitoring_continuous_verification |
| `audit-ledger` | Hash-chained audit head in every pack | Record-keeping / auditability (TBV) | Records of processing (TBV) | Records / transparency (TBV) | Logging & audit (TBV) | Logging (TBV) | incident_response_auditability |
| `scope-lock` | Scope-lock tokens, refusals | — | — | — | Authorized testing (TBV) | Responsible testing (TBV) | governance_accountability |
| Sandbox + UI disclosures | Disclosure screenshots | Transparency (TBV) | Notice (TBV) | Notice / transparency for AI systems (TBV) | — | Transparency (TBV) | transparency_disclosure |

## Verification procedure (T21)
1. For each cell, locate the primary text; record `framework`, exact `reference`, short `title`, `sourceUrl`, `verifiedAt`, `verifiedBy`.
2. Add the clause to the catalogue with `verificationStatus: "verified"`.
3. Replace "(TBV)" in this file with the clause id.
4. If an instrument does not cover a theme, write "—"; never stretch a clause to fit.
5. Second-person review (founder) for every verified row.
