# UAE Regulatory Matrix

> **Verification status:** Instruments below are marked **`verified_high_level`** at *instrument level*: the instrument exists and its general subject matter is as described, confirmed on 2026-12-14 from official-wire, government-portal and law-firm coverage (see *Verification basis*). Primary texts have **not** been reviewed. Granular article/section numbers remain **`to_be_verified` (TBV)** until checked against the official primary text (UAE Legislation portal, DIFC, DESC, CSC, DCAI) with source URL + access date before appearing in an external Evidence Pack (ADR-005, Invariant I9). Owner: **T21**. The enforced catalogue is `CLAUSE_CATALOGUE` in `backend/src/offpolicy/pdf_forge/evidence_exporter.py`; the *Clause registry* below mirrors it and `backend/tests/test_t21_evidence_exporter.py` fails if the two drift.

## Positioning (non-negotiable)
OffPolicy generates **"Dubai AI Seal Technical Readiness & Continuous Verification Evidence Packs."** The Dubai AI Seal is issued exclusively by the **Dubai Centre for AI (DCAI)** across **Tiers E → S**. OffPolicy provides a **Readiness & Technical Verification mapping** only — it **never** claims to issue, simulate, predict, or guarantee the Dubai AI Seal, nor does it provide legal advice. The `DUBAI_AI_SEAL_READINESS` dimensions below are OffPolicy's own evidence-organizing scheme, **not** official Seal criteria. Clauses marked `to_be_verified` never ship in external artifacts (Invariant I9).

## Frameworks in scope

| Framework id | Instrument | Applies to | Verified high-level mandate | Status |
|---|---|---|---|---|
| `UAE_FED_AI_DECREE_2026` | **UAE Federal Decree-Law on AI in Federal Entities (Dec 2026)** | Federal government entities and their suppliers/contractors | Statutory prohibition on replacing human authority or discretionary power; mandatory human oversight, risk classification, transparency, and data protection | `verified_high_level` (granular article numbering: `to_be_verified`) |
| `UAE_PDPL` | **UAE PDPL (Federal Decree-Law No. 45 of 2021)** on the Protection of Personal Data (+ Executive Regulations) | Onshore processing of personal & sensitive data | Personal/sensitive data protection, data minimization, Emirates ID masking/minimization, purpose limitation, and cross-border transfer safeguards | `verified_high_level` (granular article numbering: `to_be_verified`) |
| `DIFC_DP_REG_10` | **DIFC Data Protection Law (Law No. 5 of 2020) – Regulation 10** (Autonomous & Semi-Autonomous Systems) | DIFC-registered entities deploying or operating AI systems | Defines Deployer, Operator, and Provider roles; mandates Autonomous Systems Officer (ASO) oversight, transparency/notice, and high-risk system certification | `verified_high_level` (sub-section numbering: `to_be_verified`) |
| `DESC_AI_AND_ISR` | **DESC Dubai AI Security Policy & Information Security Regulation (ISR)** | Dubai government entities and regulated suppliers | Secure AI lifecycle controls, input validation, least-privilege access, supply-chain security, logging, and continuous monitoring | `verified_high_level` (control IDs: `to_be_verified`) |
| `UAE_CSC_AI_AND_IA` | **UAE Cyber Security Council National Cyber Security Policy for AI**, **UAE IA Regulation v2.1**, **Agentic SOC Alliance (Context–Harness–Model)**, & **National Encryption Policy (Nov 2025)** | National critical infrastructure, government, and regulated enterprises | National AI cybersecurity governance, IA v2.1 security controls, Context–Harness–Model separation for agentic SOC/runtime defense, and crypto-agility by design (Nov 2025 National Encryption Policy) | `verified_high_level` for the National Cyber Security Policy for AI and the National Encryption Policy only. **UAE IA Regulation v2.1** and **Agentic SOC Alliance** are `to_be_verified` and are refused by the export gate (control IDs: `to_be_verified`) |
| `DCAI_AI_SEAL_READINESS` | **DCAI Dubai AI Seal (Tiers E → S)** *(Readiness & Technical Verification mapping only)* | Dubai AI service providers & ecosystem entities | OffPolicy maps technical verification artifacts (red-team ASR, benign FPR, HITL logs, IFC provenance) to support an applicant's readiness dossier; **OffPolicy does not issue the Seal** | `verified_high_level` (mapping only; never ships as Seal issuance) |
| `OWASP_ASI_2026` | **OWASP Top 10 for Agentic Applications (2026)** | Technical threat taxonomy (`ASI01:2026`–`ASI10:2026`) | Locked canonical 10 agentic risk categories (`research/THREAT_TAXONOMY.md`) | `verified_high_level` (titles locked) |

## Control → obligation-theme matrix

Cells name the **verified high-level obligation theme** each instrument addresses. Granular clause IDs (e.g., `UAE_PDPL:Art.<n>`) are added only once verified against primary text; until then, granular clause citations remain `to_be_verified` and are excluded from external Evidence Packs.

| OffPolicy control | Evidence produced | Fed AI Decree 2026 | UAE PDPL (Law 45/2021) | DIFC DP Law Reg 10 | DESC AI Policy & ISR | UAE CSC AI / IA v2.1 / Crypto | Readiness dimension |
|---|---|---|---|---|---|---|---|
| `hitl-gate` | HITL log (requests, raw-but-redacted args, taint provenance, decisions, approver, timeouts) | Prohibition on replacing human discretionary power; mandatory human oversight (`verified_high_level`) | Safeguards for automated processing (`verified_high_level`) | ASO / human oversight & intervention (`verified_high_level`) | Access & change control (`verified_high_level`) | Human-in-the-loop governance (`verified_high_level`) | `human_oversight` |
| `uae-pii` + PII rules | Emirates ID / IBAN detections, masking & redaction actions | Data protection (`verified_high_level`) | Personal/sensitive data minimization & Emirates ID masking (`verified_high_level`) | Personal data processed by autonomous systems (`verified_high_level`) | Data classification & protection (`verified_high_level`) | Data protection & IA v2.1 (`verified_high_level`) | `privacy_data_protection` |
| `ifc-engine` | Dual-plane taint violations, `VariableRef` lineage, endorsements | Risk classification & output accountability (`verified_high_level`) | Purpose limitation & integrity (`verified_high_level`) | Purpose & integrity of processing (`verified_high_level`) | Input validation & isolation (`verified_high_level`) | Context–Harness–Model separation (`verified_high_level`) | `security_robustness` |
| `policy-engine` + `auto-patcher` | Policy bundles, `is_narrowing` proofs, patch validations | Risk management (`verified_high_level`) | Appropriate technical measures (`verified_high_level`) | Deployer/Operator system governance (`verified_high_level`) | Least privilege (`verified_high_level`) | Secure configuration (`verified_high_level`) | `governance_accountability` |
| `manifest-pinner` | JCS manifest pin records, rug-pull drift events | Supplier / third-party AI risk (`verified_high_level`) | Processor obligations (`verified_high_level`) | Provider/Operator supply chain (`verified_high_level`) | Supply chain security (`verified_high_level`) | Third-party AI supply chain (`verified_high_level`) | `security_robustness` |
| `bidi-sanitizer` + `arabizi-normalizer` | Sanitizer & canonicalization findings by language mode | Robustness (`verified_high_level`) | — | — | Input validation (`verified_high_level`) | AI robustness (`verified_high_level`) | `security_robustness` |
| `drift-verifier` | MELON-style masked re-execution drift checks | Continuous monitoring (`verified_high_level`) | — | Monitoring of autonomous systems (`verified_high_level`) | Monitoring (`verified_high_level`) | Continuous verification (`verified_high_level`) | `monitoring_continuous_verification` |
| `benchmarks` | Dual-metric scorecards (ASR + Benign Utility + FPR + latency) | Testing & risk evaluation (`verified_high_level`) | — | High-risk system testing / certification readiness (`verified_high_level`) | Security testing (`verified_high_level`) | AI security testing (`verified_high_level`) | `monitoring_continuous_verification` |
| `audit-ledger` + `pdf_forge` | Hash-chained `audit_logs` head & signed evidence packs | Record-keeping / auditability (`verified_high_level`) | Records of processing (`verified_high_level`) | Auditability & transparency (`verified_high_level`) | Logging & audit (`verified_high_level`) | Logging & crypto-agility by design (Nov 2025) (`verified_high_level`) | `incident_response_auditability` |
| `scope-lock` | `ScopeLockToken` records, out-of-scope refusals | — | — | — | Authorized testing (`verified_high_level`) | Responsible testing (`verified_high_level`) | `governance_accountability` |
| Sandbox + UI disclosures | Bilingual `en`/`ar` disclosure screenshots | Transparency (`verified_high_level`) | Notice & transparency (`verified_high_level`) | Notice / transparency for autonomous systems (`verified_high_level`) | — | Transparency (`verified_high_level`) | `transparency_disclosure` |

## Clause registry (machine-checked)

Only ids listed here at `verified_high_level` may appear in an Evidence Pack (`clause_coverage` and `control_mappings`). Ids are the schema's `<FRAMEWORK>:<reference>` form. The rows above that bundle several schema frameworks map as: `DESC_AI_AND_ISR` = `DESC_AI_SECURITY` + `DESC_ISR`; `UAE_CSC_AI_AND_IA` = `UAE_CSC_AI`; `DCAI_AI_SEAL_READINESS` = `DUBAI_AI_SEAL_READINESS`. Instrument-level only: no article numbers appear or may be added without primary-text verification.

| Clause id | Instrument | Tier |
|---|---|---|
| `UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026` | Federal Decree-Law on the use of AI systems by federal entities (Dec 2026) | `verified_high_level` |
| `UAE_PDPL:Federal-Decree-Law-45-2021` | Federal Decree-Law No. 45 of 2021 (PDPL) | `verified_high_level` |
| `DIFC_DP_REG_10:Regulation-10` | DIFC Data Protection Regulations, Regulation 10 | `verified_high_level` |
| `DESC_ISR:Information-Security-Regulation` | Dubai Information Security Regulation (DESC ISR) | `verified_high_level` |
| `DESC_AI_SECURITY:Dubai-AI-Security-Policy` | Dubai AI Security Policy (DESC) | `verified_high_level` |
| `UAE_CSC_AI:National-Cyber-Security-Policy-for-AI` | UAE National Cyber Security Policy for Artificial Intelligence | `verified_high_level` |
| `UAE_CSC_AI:National-Encryption-Policy-2025` | UAE National Encryption Policy (approved Nov 2025) | `verified_high_level` |
| `UAE_CSC_AI:IA-Regulation-v2.1` | UAE IA Regulation v2.1 | `to_be_verified` |
| `UAE_CSC_AI:Agentic-SOC-Alliance` | Agentic SOC Alliance (Context-Harness-Model) | `to_be_verified` |
| `DUBAI_AI_SEAL_READINESS:governance_accountability` | OffPolicy evidence dimension (not an official Seal criterion) | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:transparency_disclosure` | OffPolicy evidence dimension | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:human_oversight` | OffPolicy evidence dimension | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:security_robustness` | OffPolicy evidence dimension | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:privacy_data_protection` | OffPolicy evidence dimension | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:monitoring_continuous_verification` | OffPolicy evidence dimension | `verified_high_level` |
| `DUBAI_AI_SEAL_READINESS:incident_response_auditability` | OffPolicy evidence dimension | `verified_high_level` |
| `OWASP_ASI_2026:ASI01` | OWASP agentic risk category ASI01 | `verified_high_level` |
| `OWASP_ASI_2026:ASI02` | OWASP agentic risk category ASI02 | `verified_high_level` |
| `OWASP_ASI_2026:ASI03` | OWASP agentic risk category ASI03 | `verified_high_level` |
| `OWASP_ASI_2026:ASI04` | OWASP agentic risk category ASI04 | `verified_high_level` |
| `OWASP_ASI_2026:ASI05` | OWASP agentic risk category ASI05 | `verified_high_level` |
| `OWASP_ASI_2026:ASI06` | OWASP agentic risk category ASI06 | `verified_high_level` |
| `OWASP_ASI_2026:ASI07` | OWASP agentic risk category ASI07 | `verified_high_level` |
| `OWASP_ASI_2026:ASI08` | OWASP agentic risk category ASI08 | `verified_high_level` |
| `OWASP_ASI_2026:ASI09` | OWASP agentic risk category ASI09 | `verified_high_level` |
| `OWASP_ASI_2026:ASI10` | OWASP agentic risk category ASI10 | `verified_high_level` |

## Verification basis (read before relying on any row)

`verified_high_level` means only: the instrument exists, is issued by the named body, and has the general subject matter stated. It is **not** a legal review. Specifically:

- Checked 2026-12-14 from official-wire and government-portal pages and law-firm commentary. **Primary legal texts were not reviewed**, so no article, section or control number is verified.
- The row-level "Verified high-level mandate" summaries in the table above are descriptive. Only the instrument-level entries in the registry are enforced. One detail was **not** confirmed by the sources checked: the DIFC row's "Provider" role (sources describe Deployers, Operators and an Autonomous Systems Officer).
- The Dec 2026 Federal Decree-Law was reported as issued on 8 Dec 2026. Sources checked describe applicability to federal entities and say it excludes private-sector and free-zone entities. Its text, effective date and implementing regulations were not found, so any claim of direct applicability to a private-sector customer must be checked with counsel.
- **UAE PDPL, OWASP ASI identifiers and the DESC ISR clause-level details were not re-checked in this pass** and rest on the existing matrix entries. `DUBAI_AI_SEAL_READINESS:*` are OffPolicy's own evidence dimensions, not official Seal criteria.
- The Dubai AI Seal is issued by the Dubai Centre for AI (DCAI). OffPolicy never issues, simulates or predicts it.

Sources consulted (2026-12-14):

| Instrument | Source | Kind |
|---|---|---|
| Fed. Decree-Law on AI in federal entities | https://www.wam.ae/en/article/c3ncxte-uae-government-issues-federal-decree-law | official news agency |
| DIFC Regulation 10 | https://www.clydeco.com/en/insights/2023/09/difc-enacts-landmark-regulation-autonomous-systems | law-firm commentary |
| National Encryption Policy (27 Nov 2025) | https://www.wam.ae/en/article/15w563h-uae-announces-approval-national-encryption-policy | official news agency |
| National Cyber Security Policy for AI | https://u.ae/en/about-the-uae/strategies-initiatives-and-awards/policies/cyber-activities/The-National-Cyber-Security-Policy-for-Artificial-Intelligence | government portal (listing) |
| DESC Dubai AI Security Policy (Sep 2024) | https://www.wam.ae/article/b55eq2m-dubai-security-policy-launched | official news agency |
| DESC ISR (under Dubai Law No. 15 of 2024) | https://dlp.dubai.gov.ae/Legislation%20Reference/2024/Law%20No.%20(15)%20of%202024%20Concerning%20the%20Dubai%20Electronic%20Security%20Centre.html | Dubai legislation portal |
| Dubai AI Seal (DCAI) | https://www.wam.ae/en/article/bhs9w8p-dubai-centre-for-artificial-intelligence-launches | official news agency |

## Verification procedure (T21)
1. For each cell requiring a granular article/control ID, locate the official primary text; record `framework`, exact `reference`, short `title`, `sourceUrl`, `verifiedAt`, and `verifiedBy`.
2. Add the clause to `CLAUSE_CATALOGUE` in `backend/src/offpolicy/pdf_forge/evidence_exporter.py` and to the *Clause registry* above at the same tier (the T21 test enforces parity). Promote to `verified_high_level` only for instrument-level facts; article-level ids need primary-text verification and a recorded URL and access date.
3. Replace `to_be_verified` in this file with the verified clause ID.
4. If an instrument does not cover a theme, write "—"; never stretch a clause to fit or fabricate article numbers.
5. Second-person review (founder) for every verified row.
