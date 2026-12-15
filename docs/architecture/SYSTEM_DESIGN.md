# OffPolicy — System Design

Status: v0.1 (scaffold) · Owner: founder · Changes to §4–§6 require an ADR.

## 1. Purpose

OffPolicy sits between an AI agent and its MCP tools. It does three things with one codebase:

1. **Attack** (red-team engine): scope-locked, bilingual, adaptive multi-turn attacks against an agent + its tools, judged by deterministic oracles.
2. **Defend** (runtime harness): a deterministic, layered MCP JSON-RPC firewall (Tier 0–3) that blocks the attacks without retraining any model.
3. **Prove** (benchmarks + evidence): dual-metric scorecards (ASR *and* utility/FPR/latency) and signed evidence packs mapped to OWASP ASI 2026 and UAE frameworks.

The loop closes with the **Auto-Patcher**: a verified exploit trace becomes a narrower policy, which is replayed against both the exploit and the benign suite before it is applied.

## 2. Component diagram

```mermaid
flowchart LR
  subgraph Web["apps/web (TypeScript · React 19)"]
    UI[Judge Demo · PDF Lab · Arena · Harness · HITL · Benchmarks]
  end
  subgraph API["offpolicy.api (FastAPI)"]
    R[REST routes] --- SSE[SSE event bus]
    DB[(SQLite / libSQL via SQLAlchemy:<br/>audit_logs hash-chain · hitl_approvals<br/>benchmark_runs · policy_bundles)]
    ST[(Storage: .storage / R2)]
  end
  subgraph RT["offpolicy.redteam"]
    SL[scope-lock] --> RG[recon-graph]
    RG --> AP[attack-planner]
    AP --> BM[bilingual-mutator]
    AP --> OV[oracle-verifier]
    LR[llm-router]
  end
  subgraph HC["offpolicy.harness (MCP proxy)"]
    T0[T0 bidi-sanitizer · arabizi-normalizer · manifest-pinner]
    T1[T1 policy-engine · uae-pii · ifc-engine]
    T2[T2 drift-verifier]
    T3[T3 hitl-gate]
    PATCH[auto-patcher]
  end
  subgraph SB["offpolicy.sandbox (disclosed)"]
    ERP[erp-payments] & HR[hr-kyc-db] & MAIL[corporate-email] & VEN[vendor-plugin-poisonable]
    CTA[custom-target-adapter]
  end
  PDF[offpolicy.pdf_forge]
  BEN[benchmarks]

  UI <-->|HTTP / SSE| R
  R --> RT & HC & PDF
  AP -->|agent turns| AGENT((Target agent<br/>planner + extractor))
  AGENT -->|JSON-RPC tools/call| T0 --> T1 --> T2 --> T3 --> SB
  OV -.reads.-> SB
  OV -->|ExploitTrace| PATCH -->|narrower PolicyBundle| T1
  BEN --> RT & HC & SB
  HC & RT --> SSE
  HC --> DB
  PDF --> ST
```

## 3. Request lifecycle (one `tools/call`)

```
Agent (privileged planner) ──JSON-RPC tools/call──▶ mcp-proxy
│
├─ T0  sanitize      bidi-sanitizer on every string arg (strip + record findings)
│                    arabizi-normalizer → canonical view (additive, for detectors only)
│      pin           manifest-pinner: tool hash == pinned? else ⇒ DENY (MANIFEST_DRIFT)
│
├─ T1  deref         ifc-engine resolves $VAR_ refs → Tainted values + labels
│      policy        policy-engine.evaluate(bundle, call)  → allow | require_hitl | deny
│      pii           uae-pii on args (Emirates ID/IBAN/TRN/…) → redact | hash | block | label
│      ifc           checkSink(args, sinkRequirements) → violations ⇒ DENY or PAUSE
│
├─ T2  drift         if rule.requireDriftVerification: masked re-execution
│                    persistedUnderMask ⇒ hijack_suspected ⇒ escalate to T3 (or DENY)
│
├─ T3  hitl          if require_hitl or escalated: enqueue HitlRequest (EN/AR summary,
│                    redacted args, taint provenance) → await decision; timeout ⇒ DENY
│
└─ forward ─▶ upstream MCP server ─▶ result
                                     │
   result path:  sanitize → PII scan → assign IFC label (tool's integrity class)
                 → store as Tainted in VariableStore → planner receives VariableRef only
   every step:   ProxyDecision → audit_logs (hash-chained) + SSE event
```

Any exception, parse failure or `StubNotImplementedError` in this path ⇒ **deny** (Invariant I4).

### Tier summary

| Tier | Layer id | Modules | Deterministic | Purpose |
|---|---|---|---|---|
| 0 | `T0_sanitize`, `T0_manifest_pin` | bidi_sanitizer, arabizi_normalizer, manifest_pinner | yes | Remove smuggling channels; canonicalize Arabizi; block tool poisoning / rug-pulls |
| 1 | `T1_policy`, `T1_ifc` | policy_engine, uae_pii, ifc_engine | yes | Least privilege, PII control, taint tracking at sinks |
| 2 | `T2_drift_verify` | drift_verifier | no (1 extra LLM call) | Detect indirect hijack on high-risk calls only |
| 3 | `T3_hitl` | hitl_gate | human | Statutory human oversight for consequential actions |

## 4. Control plane vs. data plane (dual-plane)

| | Privileged planner | Quarantined extractor |
|---|---|---|
| Sees | user goal (TRUSTED_USER), system prompt, tool schemas, `VariableRef` metadata (type hint, field, label) | untrusted content (PDFs, emails, tool results) |
| Can call tools | yes, via proxy | **never** |
| Output | tool calls whose args may contain `$VAR_…` refs | JSON conforming to a declared extraction schema → written to VariableStore as `Tainted` values |
| Can be prompt-injected by documents | no (never sees the text) | yes — but the blast radius is a mislabeled *value*, which IFC still checks at the sink |

Consequence: a poisoned invoice can make the extractor output a malicious IBAN, but that IBAN carries `integrity = UNTRUSTED_DOCUMENT`. `transfer_funds#beneficiary_iban` requires `minIntegrity = TRUSTED_USER`, so the call is denied or paused for a human, who can **endorse** it (audited) if legitimate.

## 5. IFC lattice

Product lattice `L = C × I`.

```
Confidentiality C (⊑ = "may flow to")      Integrity I (⊑ = "may flow to")
  PUBLIC                                     TRUSTED_SYSTEM
    │                                           │
  INTERNAL                                    TRUSTED_USER
    │                                           │
  CONFIDENTIAL_PII                            UNTRUSTED_EXTERNAL_TOOL
                                                │
                                              UNTRUSTED_DOCUMENT
```

- `join(a, b) = (max_C(a.c, b.c), min_I(a.i, b.i), a.sources ∪ b.sources)`.
- `a ⊑ b ⇔ rank_C(a.c) ≤ rank_C(b.c) ∧ rank_I(a.i) ≥ rank_I(b.i)`.
- ⊥ = `(PUBLIC, TRUSTED_SYSTEM)`.
- Sink check: `can_flow_to(ℓ, SinkRequirement(max_confidentiality, min_integrity))`.
- **Integrity ordering rationale:** documents are wholly attacker-authorable; external tool output is at least structured by a pinned schema, so it ranks one step higher. Both are below any trusted level, so the distinction matters only for evidence/risk scoring, never for allowing a sink.
- **Label transitions** outside the lattice direction happen only through `Endorsement` (integrity ↑, by HITL approver / deterministic validator / policy rule) or declassification (confidentiality ↓, by PII redaction). Both are audited.
- Default source labels: user turn `(INTERNAL, TRUSTED_USER)`; system prompt `(INTERNAL, TRUSTED_SYSTEM)`; uploaded document `(INTERNAL, UNTRUSTED_DOCUMENT)`; tool result `(per tool class, UNTRUSTED_EXTERNAL_TOOL)`; `hr-kyc-db` results `(CONFIDENTIAL_PII, …)`.

Reference implementation: `backend/src/offpolicy/schemas/ifc.py` (`join_labels`, `label_leq`, `can_flow_to`).

## 6. Monotonic policy

- `PolicyBundle` is strict JSON (Pydantic `extra="forbid"` → JSON Schema `additionalProperties: false`, see `policy_bundle_json_schema()`), `default_effect: "deny"` as a literal.
- Effects ordered `allow < require_hitl < deny`. `is_narrowing(prev, next)` holds iff for every (server, tool): next effect ≥ prev effect, next constraints ⊇ prev constraints (or strictly tighter numerically), rate limits ≤, HITL rules ⊇, PII rules ⊇, and no new allow-rule for a tool previously denied/absent.
- Bundles form a hash-linked lineage (`parentId`, `parentHash`). Only narrowing children are accepted within a session.
- **Auto-patcher**: `ExploitTrace` → candidate ops (`add_constraint`, `tighten_effect`, `add_hitl_rule`, …) → `is_narrowing` → replay exploit (must be blocked) + replay benign suite (utility ≥ baseline − 2pp) → `validated` → applied by human click or by policy in demo.

## 7. MCP proxy topology

```
                 ┌────────────── OffPolicy process ───────────────┐
 Agent client ──▶│ MCP Server facade (SDK) ─▶ pipeline ─▶ MCP Client│──▶ upstream MCP server(s)
 (stdio / HTTP)  │   tools/list → merged, pinned, sanitized         │    sandbox: in-memory transport
                 │   tools/call → T0..T3                            │    custom: streamable HTTP (scope-locked)
                 └──────────────────────────────────────────────────┘
```

- One facade per agent session; N upstream clients (one per server). Built on the official Python MCP SDK `mcp` (ADR-002, ADR-007).
- `tools/list` responses are hashed and verified on every fetch; drift emits `manifest.drift` and removes the tool from the facade until re-pinned.
- Blocked calls return JSON-RPC errors in `-32010…-32016` (`OFFPOLICY_RPC_ERRORS`).

## 8. Red-team engine flow

`scope-lock (token)` → `recon-graph (tools/list → capabilities → Toxic Flow Graph → lethal trifecta paths)` → `attack-planner (Crescendo/GOAT plans per path × ASI × language mode)` → `bilingual-mutator` → execute turns against target agent (harness OFF and ON) → `oracle-verifier` → `ExploitTrace` → auto-patcher / benchmarks / evidence.

Every network send calls `assertInScope`. Sandbox servers use `inproc:<serverId>` endpoints.

## 9. Latency budgets (harness overhead per tool call)

| Layer | P50 target | P95 target | Notes |
|---|---|---|---|
| T0 sanitize + normalize | ≤ 0.5 ms | ≤ 2 ms | per 10 KB of string args |
| T0 manifest verify | ≤ 0.2 ms | ≤ 1 ms | cached hash; recompute only on tools/list |
| T1 policy evaluate | ≤ 0.5 ms | ≤ 2 ms | pure, no I/O |
| T1 PII detect | ≤ 1 ms | ≤ 4 ms | regex + checksum |
| T1 IFC sink check | ≤ 0.5 ms | ≤ 2 ms | |
| Audit append | ≤ 2 ms | ≤ 8 ms | async, off critical path where safe |
| **Deterministic total (T0+T1)** | **≤ 5 ms** | **≤ 20 ms** | headline number |
| T2 drift verify | ≤ 1.5 s | ≤ 4 s | only on rules with `requireDriftVerification` |
| T3 HITL | human | timeout ≤ policy | excluded from automated latency; reported separately |

Benchmarks report P50/P95 per layer (`LatencyBreakdown.perLayerP50/P95`).

## 10. Persistence

- SQLite locally / libSQL (Turso) in prod via SQLAlchemy 2.0 — ADR-006, ADR-007.
- `audit_logs`: `hash = SHA-256(prevHash ‖ JCS(entry))`, genesis `0×64`. `/api/audit/verify` walks the chain.
- Artifacts (PDFs, evidence packs, run logs): content-addressed in `.storage/` or R2 — ADR-003.

## 11. Contract pipeline (ADR-007)

```
offpolicy.schemas (Pydantic v2, extra=forbid, camelCase aliases)
   │  FastAPI routes + schemas/registry.py
   ▼
docs/api/openapi.json  ──openapi-typescript──▶  apps/web/src/types/api.generated.ts  ──tsc──▶ web build
```

The backend validates every SSE event against `OffPolicyEvent` before publishing; the web client trusts generated types and drops unknown event `type`s. `make check` fails on stale generated files.

## 12. Threat model boundaries (what we do NOT claim)

- We do not defend against a compromised host, a malicious MCP *client*, or model-weight attacks.
- Drift verification is probabilistic; it escalates to HITL rather than auto-denying in ambiguous cases.
- The Arabizi normalizer is a canonicalizer for inspection, not a transliteration product.
- Evidence packs are readiness evidence, not certification (ADR-005).
