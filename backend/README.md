# offpolicy (backend)

Python 3.12 package managed by [uv](https://docs.astral.sh/uv/). Run commands from the repo root through the `Makefile`, or here with `uv run …`.

| Module | Responsibility | Tasks |
|---|---|---|
| `schemas/` | **Canonical Pydantic v2 contracts**: `common`, `ifc` (lattice helpers), `mcp`, `policy` (+ strict JSON Schema), `redteam`, `compliance`, `events`; `registry.py` lists models exported to OpenAPI | T01 |
| `harness/` | `bidi_sanitizer`, `arabizi_normalizer`, `uae_pii`, `manifest_pinner`, `ifc_engine`, `policy_engine`, `auto_patcher`, `drift_verifier`, `hitl_gate`, `mcp_proxy` | T03–T05, T07–T11, T19 |
| `redteam/` | `scope_lock`, `recon_graph`, `attack_planner`, `bilingual_mutator`, `oracle_verifier`, `llm_router` | T12–T17 |
| `pdf_forge/` | `poisoned_invoice` (reportlab + arabic-reshaper + python-bidi + pymupdf), `evidence_exporter` | T18, T21 |
| `sandbox/` | Disclosed Chamber-Mirror MCP servers (`erp_payments`, `hr_kyc_db`, `corporate_email`, `vendor_plugin_poisonable`) + `custom_target` | T06, T13 |
| `benchmarks/` | Dual-metric runner + `offpolicy-bench` CLI | T20 |
| `api/` | FastAPI app, SSE bus, SQLAlchemy models + ledger, storage (local / R2), judge rate limit, `offpolicy-export-openapi` | T02, T10, T22 |

```bash
uv sync                               # + --extra nlp|ml|llm|turso|r2 as needed
uv run pytest
uv run ruff check . && uv run mypy
uv run offpolicy-api                  # http://localhost:8787/docs
uv run offpolicy-export-openapi ../docs/api/openapi.json
```

Wire format is camelCase JSON; Python attributes are snake_case. Every contract forbids unknown keys.
