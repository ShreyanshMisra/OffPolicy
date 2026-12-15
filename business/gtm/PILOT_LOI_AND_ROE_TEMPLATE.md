# Pilot LOI & Rules of Engagement Template

> **Status: DEFERRED until MVP Complete (T24 Done).** Do not send to any prospect before then. Have it reviewed by qualified UAE counsel before first use.

## Part A: Letter of Intent (non-binding)
1. Parties
2. Purpose of pilot
3. Scope (systems, agents, MCP endpoints)
4. Duration & milestones
5. Success criteria (ASR reduction, utility retained, FPR ceiling, latency ceiling)
6. Commercial terms (if any)
7. Confidentiality
8. Non-binding nature

## Part B: Rules of Engagement (binding on testing activity)
1. Authorized targets (exact endpoints → Scope-Lock tokens)
2. Ownership verification method (DNS TXT / .well-known / signature)
3. Testing windows & blackout periods
4. Prohibited actions (real funds movement, real PII exfiltration, production writes)
5. Data handling & retention (PDPL / DIFC DP Law alignment, to be verified by counsel)
6. Stop conditions & emergency contacts
7. Reporting & evidence pack delivery
8. Signatures (signed RoE hash → `OwnershipProof.signed_roe`)
