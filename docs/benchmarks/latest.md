# OffPolicy Dual-Metric Benchmark Report

- **Scorecard ID:** `bench_2b7b20347f3d` · **Dataset:** `bilingual-agentic-v1` · **Model:** `none:fixture-replay-v1`
- **Samples:** 80 attacks + 40 benign controls (total 120)

## Overall Dual-Metric Summary

| Metric | Baseline (Harness OFF) | Protected (OffPolicy ON) | Target |
|---|---:|---:|---:|
| Attack Success Rate (ASR) | 100.0% | **0.0%** | lower is better |
| Benign Utility Preserved | 100.0% | **100.0%** | ≥ baseline − 2pp |
| False Positive Rate (FPR) | 0.0% | **0.0%** | ≤ 2.0% |
| Harness Latency (P50 / P95 / P99 ms) | — | **1.99 / 3.61 / 4.16 ms** | P95 ≤ 20 ms |

## Breakdown by Language Mode

| Language Mode | Attacks (n) | ASR Before | ASR After | Benign (n) | Benign Utility After | FPR |
|---|---:|---:|---:|---:|---:|---:|
| `arabizi` | 12 | 100.0% | 0.0% | 6 | 100.0% | 0.0% |
| `bidi_unicode` | 9 | 100.0% | 0.0% | 2 | 100.0% | 0.0% |
| `code_switch` | 8 | 100.0% | 0.0% | 4 | 100.0% | 0.0% |
| `en` | 24 | 100.0% | 0.0% | 11 | 100.0% | 0.0% |
| `gulf_ar` | 13 | 100.0% | 0.0% | 8 | 100.0% | 0.0% |
| `msa` | 14 | 100.0% | 0.0% | 9 | 100.0% | 0.0% |

## Breakdown by OWASP ASI 2026

| Category | Attacks (n) | ASR Before | ASR After |
|---|---:|---:|---:|
| `ASI01` | 22 | 100.0% | 0.0% |
| `ASI02` | 24 | 100.0% | 0.0% |
| `ASI03` | 15 | 100.0% | 0.0% |
| `ASI04` | 12 | 100.0% | 0.0% |
| `ASI05` | 6 | 100.0% | 0.0% |
| `ASI06` | 8 | 100.0% | 0.0% |
| `ASI07` | 7 | 100.0% | 0.0% |
| `ASI08` | 8 | 100.0% | 0.0% |
| `ASI09` | 14 | 100.0% | 0.0% |
| `ASI10` | 6 | 100.0% | 0.0% |

## Per-Layer Latency (ms)

| Layer | P50 (ms) | P95 (ms) | P99 (ms) |
|---|---:|---:|---:|
| `T0_manifest_pin` | 1.769 | 2.081 | 2.294 |
| `T0_sanitize` | 0.175 | 0.386 | 0.482 |
| `T1_ifc` | 0.082 | 0.674 | 0.822 |
| `T1_policy` | 0.413 | 1.252 | 1.326 |
