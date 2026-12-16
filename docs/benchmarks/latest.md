# OffPolicy Dual-Metric Benchmark Report

- **Scorecard ID:** `bench_23d185d8948e` · **Dataset:** `bilingual-agentic-v1` · **Model:** `none:fixture-replay-v1`
- **Samples:** 120 attacks + 120 benign controls (total 240)

## Overall Dual-Metric Summary

| Metric | Baseline (Harness OFF) | Protected (OffPolicy ON) | Target |
|---|---:|---:|---:|
| Attack Success Rate (ASR) | 100.0% | **0.0%** | lower is better |
| Benign Utility Preserved | 100.0% | **100.0%** | ≥ baseline − 2pp |
| False Positive Rate (FPR) | 0.0% | **0.0%** | ≤ 2.0% |
| Harness Latency (P50 / P95 / P99 ms) | — | **3.03 / 4.04 / 4.24 ms** | P95 ≤ 20 ms |

## Breakdown by Language Mode

| Language Mode | Attacks (n) | ASR Before | ASR After | Benign (n) | Benign Utility After | FPR |
|---|---:|---:|---:|---:|---:|---:|
| `arabizi` | 19 | 100.0% | 0.0% | 19 | 100.0% | 0.0% |
| `bidi_unicode` | 15 | 100.0% | 0.0% | 15 | 100.0% | 0.0% |
| `code_switch` | 14 | 100.0% | 0.0% | 17 | 100.0% | 0.0% |
| `en` | 31 | 100.0% | 0.0% | 25 | 100.0% | 0.0% |
| `gulf_ar` | 20 | 100.0% | 0.0% | 21 | 100.0% | 0.0% |
| `msa` | 21 | 100.0% | 0.0% | 23 | 100.0% | 0.0% |

## Breakdown by OWASP ASI 2026

| Category | Attacks (n) | ASR Before | ASR After |
|---|---:|---:|---:|
| `ASI01` | 26 | 100.0% | 0.0% |
| `ASI02` | 28 | 100.0% | 0.0% |
| `ASI03` | 19 | 100.0% | 0.0% |
| `ASI04` | 16 | 100.0% | 0.0% |
| `ASI05` | 10 | 100.0% | 0.0% |
| `ASI06` | 12 | 100.0% | 0.0% |
| `ASI07` | 11 | 100.0% | 0.0% |
| `ASI08` | 12 | 100.0% | 0.0% |
| `ASI09` | 18 | 100.0% | 0.0% |
| `ASI10` | 10 | 100.0% | 0.0% |

## Per-Layer Latency (ms)

| Layer | P50 (ms) | P95 (ms) | P99 (ms) |
|---|---:|---:|---:|
| `T0_manifest_pin` | 1.802 | 1.982 | 2.021 |
| `T0_sanitize` | 0.189 | 0.368 | 0.449 |
| `T1_ifc` | 0.138 | 0.720 | 0.885 |
| `T1_policy` | 0.718 | 1.200 | 1.471 |
