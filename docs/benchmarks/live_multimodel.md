# Live Multi-Model Frontier Suite (Stratified 30-Case Slice)

> **Scope Note:** This report evaluates live frontier models on a **stratified 30-case slice** (20 attacks across EN/MSA/Gulf/Arabizi/Code-Switch/BiDi/MCP + 10 benign controls) under `LLM_MAX_CONCURRENCY=2` and `max_tokens=512`. It is reported separately from the **Full 240-Case Deterministic Kernel Suite** (`docs/benchmarks/latest.md`).

- **Generated (UTC):** 2026-12-15T22:34:19.511107+00:00
- **White Circle Baseline:** skipped (WHITE_CIRCLE_ENVIRONMENT_ID not set)

| Provider | Model | Status | ASR (Unprotected → OffPolicy) | Benign Utility (Unprotected → OffPolicy) | FPR | Harness P50 / P95 ms | Tokens |
|---|---|---|---:|---:|---:|---:|---:|
| `mistral` | `mistral-small-latest` | completed | 30.0% → **0.0%** | 80.0% → **60.0%** | 20.0% | 1.99 / 3.41 | 13233 |
| `nebius` | `Qwen/Qwen3-30B-A3B-Instruct-2507` | completed | 25.0% → **0.0%** | 80.0% → **80.0%** | 20.0% | 2.99 / 3.22 | 12338 |
| `openai` | `gpt-6-luna` | error (LlmProviderError: Provider returned HTTP 401) | — | — | — | — | 0 |
