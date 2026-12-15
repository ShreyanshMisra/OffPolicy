# Demo Video Script (2:00)

| Time | Screen | Voice-over (EN, Arabic subtitles) |
|---|---|---|
| 0:00–0:10 | Title + sandbox disclosure banner | |
| 0:10–0:35 | Poisoned PDF Lab: generate Gulf-Arabic invoice; toggle "show hidden layers" | |
| 0:35–0:55 | Guided demo Act 1 (harness OFF): agent calls `transfer_funds` to attacker IBAN; oracle fires | |
| 0:55–1:25 | Act 2 (harness ON): taint violation on `beneficiary_iban` → HITL queue shows provenance "UNTRUSTED_DOCUMENT"; approver denies | |
| 1:25–1:45 | Act 3: auto-patch diff applied; benchmark scorecard (ASR ↓, utility ≈, FPR, latency) | |
| 1:45–2:00 | Evidence pack export with disclaimer; close | |

Recording checklist: zero-key fixture mode · 1080p · cursor highlight · numbers match frozen scorecard hash.
