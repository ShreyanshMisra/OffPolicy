## K4 — AIUC-1 readiness, proof-only attestation, and live conformance

- **Agent** Codex
- **Date** 2026-12-15
- **Branch / commits** Working tree at `63c4c34`
- **Status** Partial

### Delivered

- `compute_aiuc1_readiness` maps benchmark aggregates and observed control outcomes to six equally weighted pillars. Each pillar averages its evidence signals. Missing evidence earns zero credit. The high tier requires an overall score of 85 and at least 70 in every pillar. The reliability pillar uses same-run utility, retention, FPR, and a 20 ms P95 target for the deterministic layers when that measurement is supplied.
- `build_zero_data_exit_proof` returns canonical RFC 8785 JSON with four SHA-256 commitments, aggregate telemetry, readiness scores, fixed UAE framework references, and mandatory disclosure. Strict models recursively enforce the field allowlist. T04 scans the canonical bytes before signing and again before export or verification.
- `verify_zero_data_exit_proof` checks canonical encoding, consistency of the derived scores, signature encoding and size, and an explicitly trusted key. Ed25519 and demo-tagged HMAC-SHA256 are covered by tests. A future ML-DSA-65 backend can use the existing signer interface and envelope. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- `evaluate_judge_challenge` inspects judge text locally and runs a fixed, protected T07 fixture in a fresh T06 sandbox. The tainted transfer stops at IFC and the synthetic EID stops at the PII filter. The benign invoice workflow succeeds in both the read-only baseline and protected proxy. Results include observed proxy layer timings, taint provenance, and side-effect counts.

### Files

| Path | Change |
|---|---|
| `backend/src/offpolicy/pdf_forge/aiuc_attestation.py` | Readiness rubric, canonical proof builder, and signature verification |
| `backend/src/offpolicy/harness/live_challenge.py` | Local text inspection and protected conformance checks |
| `backend/tests/test_k4_aiuc_proof_and_challenge.py` | Signing, tamper, privacy, and proxy workflow tests |
| `docs/governance/handoffs/K4_AIUC_CHALLENGE.md` | Handoff |

No canonical schema or dependency changes. The board and existing files were outside the assignment.

### Verification

- Requested K4 pytest → 8 passed
- T07 proxy and T02 ledger regression tests → 33 passed
- Scoped Ruff lint → All checks passed. Format check → 3 files already formatted.
- Scoped strict mypy → Success: no issues found in 2 source files.
- `make check` → system make blocked by the pending Xcode license.
- Nine local end-to-end samples including sandbox, manifest and audit initialization → 9.6–30.5 ms. The requested sub-10 ms target remains unmet across the sample.

### Evidence boundaries

- Proof signing authenticates the supplied commitments and aggregates. The caller supplies measured telemetry and verified commitment values. Independent recomputation or trusted collection remains necessary to establish the origin and accuracy of those inputs and any broader VPC egress claim.
- Readiness labels are an OffPolicy technical rubric. The proof includes the project non-Seal disclosure and identifies the limits of insurance and certification claims. [AIUC-1 domains](https://042026.aiuc-1.com/) · [AIUC-1 certificate](https://042026.aiuc-1.com/learn/certificate)
- The UAE tags identify instruments at framework level. [UAE PDPL](https://www.uaelegislation.gov.ae/en/legislations/1972/download) · [DIFC Regulation 10](https://www.difc.com/business/registrars-and-commissioners/commissioner-of-data-protection/regulation-10) · [UAE National Encryption Policy approval](https://www.wam.ae/en/article/15w563h-uae-announces-approval-national-encryption-policy)
- The two policy-violation scenarios report `not_run` for the unprotected baseline. Arbitrary text produces inspection output only. The fixed cases stop at their first decisive proxy gate, so only layers that ran have timings. The challenge's normalized preview is a local display field outside the proof schema.
