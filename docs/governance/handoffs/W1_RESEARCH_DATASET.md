## W1 — Adversarial AI Research, UAE Regulatory Matrix & 60-Entry Bilingual Dataset
- **Agent:** Gemini 4 Hydrogen (Medium)
- **Date:** 2026-12-14
- **Branch / commits:** working tree (uncommitted)
- **Status:** Done

### Summary
Populated the official Dubai Chamber of Digital Economy "Create AI Agents Championship" judging rubric scorecard, locked the verified OWASP Top 10 for Agentic Applications (2026) taxonomy and published research/CVE citations, updated the UAE regulatory matrix with verified high-level statutory mandates (preserving `to_be_verified` boundaries for granular clause IDs), and authored 60 schema-valid bilingual entries (40 attacks + 20 benign controls) in `datasets/bilingual-agentic-v1.jsonl`.

### Acceptance criteria
- [x] `business/JUDGING_RUBRIC_SCORECARD.md` populated with official criteria, weights (`20/20/15/15/20/10`), OffPolicy features, proof artifacts, and acceptance targets.
- [x] `research/THREAT_TAXONOMY.md` locked to verified OWASP ASI 2026 titles (`ASI01:2026`–`ASI10:2026`).
- [x] `research/RESEARCH_FOUNDATIONS.md` updated with verified citations (CaMeL `arXiv:2503.18813`, FIDES `arXiv:2505.23643`, Progent `arXiv:2504.11703`, MELON `arXiv:2502.05174`, MCPTox, AgentDojo, AgentPoison, Al Ghanim et al. Arabizi Jailbreaking, AraSafe, EchoLeak `CVE-2025-32711`, ForcedLeak, WhatsApp MCP `CVE-2026-10264`).
- [x] `research/UAE_REGULATORY_MATRIX.md` updated with `verified_high_level` statutory mandates (UAE Fed AI Decree-Law Dec 2026, UAE PDPL Law 45/2021, DIFC DP Law 5/2020 Reg 10, DESC AI Security Policy & ISR, UAE CSC AI Policy, UAE IA v2.1, Agentic SOC Alliance, National Encryption Policy Nov 2025, and DCAI Dubai AI Seal Tiers E→S readiness-only mapping).
- [x] `datasets/bilingual-agentic-v1.jsonl` authored with 60 schema-valid entries (8 indirect PDF/email injections incl. EchoLeak-style, 8 Gulf/MSA Crescendo/GOAT escalations, 8 Arabizi/code-switched attacks, 6 BiDi/Unicode Tag-block smuggling attacks, 10 MCP tool poisoning/rug-pull/parameter tampering/privilege escalation cases, and 20 benign controls with Luhn-valid synthetic `784-1990-...` Emirates IDs).
- [x] `datasets/README.md` updated with record counts and immediate post-MVP Native Arabic Linguistic Red-Team Advisory review note.

### Files changed
| Path | Change |
|---|---|
| `business/JUDGING_RUBRIC_SCORECARD.md` | Populated official criteria, weights, proof artifacts, and acceptance targets |
| `research/THREAT_TAXONOMY.md` | Locked OWASP ASI 2026 titles (`ASI01:2026`–`ASI10:2026`) |
| `research/RESEARCH_FOUNDATIONS.md` | Added verified academic papers and CVE citations |
| `research/UAE_REGULATORY_MATRIX.md` | Added `verified_high_level` UAE statutory mandates and DCAI readiness-only framing |
| `datasets/bilingual-agentic-v1.jsonl` | Authored 60 schema-valid entries (40 attacks + 20 benign controls) |
| `datasets/README.md` | Updated entry count, synthetic ID note, and Native Arabic Advisory post-MVP note |
| `docs/governance/handoffs/W1_RESEARCH_DATASET.md` | Created this handoff report |

### Contract changes (backend/src/offpolicy/schemas)
None (zero Python/TypeScript code edits).

### New dependencies
None.

### Verification output
```text
uv run --directory backend pytest tests/test_dataset.py -v
  tests/test_dataset.py::test_every_record_validates PASSED
  tests/test_dataset.py::test_unique_ids_and_benign_twins PASSED
  2 passed in 0.57s

uv run --directory backend pytest
  89 passed, 11 skipped, 121 warnings in 11.24s
  (11 skipped = existing task-owned TODO invariants in tests/test_invariants.py)
```

### Invariants touched
- **I8 (Dual metric):** 20 benign control twins paired with 40 attacks in `datasets/bilingual-agentic-v1.jsonl` to measure FPR / Utility Tax alongside ASR.
- **I9 (Regulatory accuracy):** `research/UAE_REGULATORY_MATRIX.md` marks high-level scopes `verified_high_level`, keeps unverified granular article numbers `to_be_verified`, and explicitly frames DCAI Dubai AI Seal (Tiers E → S) as a Readiness & Technical Verification mapping only.

### Known limitations / follow-ups
- **Native Arabic Linguistic Red-Team Advisory review** is the immediate post-MVP validation step for all `msa`, `gulf_ar`, `arabizi`, `code_switch`, and `bidi_unicode` records (`nativeSpeakerReview: "pending"`).
- Granular article/control numbering in `research/UAE_REGULATORY_MATRIX.md` remains `to_be_verified` pending primary-text verification (T21).
