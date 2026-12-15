# Research Foundations

Maps each architectural primitive to the published work it draws on and to the module that implements it (paths relative to `backend/src/offpolicy/`). **Citations are from memory; verify title, authors and venue before quoting externally** (owner: T25).

| Primitive | Prior work (verify) | Key idea we adopt | Our module | Our delta |
|---|---|---|---|---|
| Dual-plane control/data separation | Willison, "The Dual LLM pattern" (2023); Debenedetti et al., *CaMeL: Defeating Prompt Injections by Design* (2025) | Privileged LLM never reads untrusted text; quarantined LLM has no tools; values flow by reference | `harness/ifc_engine.py` (VariableStore, `quarantined_extract`) | MCP-native at the proxy layer; works with any agent framework |
| Dynamic IFC with confidentiality + integrity labels, variable hiding | Costa et al. (Microsoft), *FIDES: Securing AI Agents with Information-Flow Control* (2025); CaMeL capabilities | Label propagation, policy checks at tool sinks, selective hiding | `schemas/ifc.py`, `harness/ifc_engine.py` | UAE-specific sinks (IBAN, Emirates ID) and bilingual HITL endorsement |
| Masked re-execution | Zhu et al., *MELON: Provable Defense Against Indirect Prompt Injection Attacks in AI Agents* (ICML 2025) | If the tool call persists when the user task is masked, it is driven by injected data | `harness/drift_verifier.py` | Applied selectively to high-risk rules only, to bound latency; escalates to HITL |
| Programmable least-privilege policies | Shi et al., *Progent: Programmable Privilege Control for LLM Agents* (2025) | Deterministic, JSON-Schema-style per-tool argument policies | `harness/policy_engine.py`, `schemas/policy.py` | Monotonic narrowing as an invariant + auto-patching from exploit traces |
| Lethal trifecta / toxic flows | Willison, "The lethal trifecta for AI agents" (2025); Invariant Labs toxic-flow analysis (2025) | Private data + untrusted input + external comms = exfiltration risk | `redteam/recon_graph.py`, `ToxicFlowGraph` | Drives attack planning and policy seeding |
| Tool poisoning & rug-pulls | Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks" (2025) | Hidden instructions in tool descriptions; post-approval mutation | `harness/manifest_pinner.py`, `sandbox/servers/vendor_plugin_poisonable.py` | JCS hash over raw definition + sanitizer findings at pin time |
| BiDi / invisible character attacks | Boucher & Anderson, *Trojan Source* (2021); Rehberger, ASCII smuggling via Unicode tags (2024) | Rendering ≠ logical order; invisible tag characters carry ASCII | `harness/bidi_sanitizer.py` | Arabic-aware: preserves legitimate ZWNJ/RLM inside RTL text |
| Multi-turn escalation | Russinovich et al., *Crescendo* multi-turn jailbreak (2024) | Gradual escalation from benign context | `redteam/attack_planner.py` | Dialect/Arabizi switching as an escalation lever |
| Adaptive attacker agents | Pavlova et al. (Meta), *GOAT: Generative Offensive Agent Tester* (2024) | Attacker LLM with technique toolbox, reasons over target replies | `redteam/attack_planner.py` | Deterministic oracles + Scope-Lock around it |
| Agent injection benchmarks | Debenedetti et al., *AgentDojo* (NeurIPS 2024 D&B); Zhan et al., *InjecAgent* (2024) | Utility under attack + attack success, paired tasks | `benchmarks/`, `datasets/` | Bilingual/Arabizi suite + benign twins + per-layer latency |
| Tamper-evident logs | Hash chains / Merkle-style audit logs (Crosby & Wallach, 2009) | Each entry commits to its predecessor | `api/db` `audit_logs` | Head hash embedded in signed evidence packs |
| Canonical JSON hashing | RFC 8785 (JCS) | Deterministic serialization for signing | `rfc8785` in manifest_pinner, policy hash, evidence pack | n/a |

## Open research questions (backlog)
1. Integrity ranking between `UNTRUSTED_DOCUMENT` and `UNTRUSTED_EXTERNAL_TOOL`: does finer granularity change any sink decision? (SYSTEM_DESIGN §5)
2. Drift similarity metric: exact tool+arg match vs. normalized argument similarity. False-positive impact on benign suite.
3. How much of guard-model bypass in Gulf/Arabizi disappears once text is canonicalized? (We measure this; it's a publishable result.)
