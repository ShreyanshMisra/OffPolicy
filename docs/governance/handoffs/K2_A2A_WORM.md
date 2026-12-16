# K2: A2A Agent Card pinning, attenuating capability tokens, agentic-worm simulator

OWASP ASI07 (Insecure Inter-Agent Communication) and ASI08 (Cascading Failures). Nothing committed; no existing file edited.

## Files
- `backend/src/offpolicy/harness/a2a_guard.py` (new)
- `backend/src/offpolicy/sandbox/worm_simulator.py` (new)
- `backend/tests/test_k2_a2a_worm.py` (new, 86 tests; 7 mutants of the key checks were all killed)

## `a2a_guard`
**Agent Card pinning.** `pin_agent_card` (human approval, named approver required) stores the SHA-256 of the RFC 8785 canonical card plus separate hashes of endpoint, capabilities and description. `verify_agent_card(store, agent_id, card, fetched_from=...)` returns exact codes:
`CARD_MATCH`, `CARD_ENDPOINT_SPOOF` (endpoint differs, userinfo/backslash/bad scheme, or the card was served from another origin), `CARD_TYPOSQUAT` (mixed-script, confusable skeleton or edit distance against pinned ids/names), `CARD_DESCRIPTION_DRIFT`, `CARD_NAME_CHANGED`, `CARD_DRIFT`, `CARD_HIDDEN_DIRECTIVE` (zero-width/bidi/tag characters, `<IMPORTANT>`-style tags, English and Arabic directives anywhere in keys or values; such a card cannot be pinned either), `CARD_UNPINNED`, `CARD_MALFORMED`, `GUARD_ERROR`. Every failure path denies.

**Capability tokens.** Block *i* is signed over `SHA-256(sig[i-1] || JCS(payload[i]))`, so blocks cannot be edited, reordered or spliced between tokens. Signatures are verified before any block is parsed. `mint_root_token`, `attenuate_token` and `verify_capability` use any signer with `sign(digest)`/`verify(digest, sig)`: `HmacSha256Signer` and `Ed25519Signer` from `api/db/signing.py` both work (tested); `HmacCapabilitySigner` is a stdlib equivalent so `harness` does not import `api`.
Narrowing rules are enforced both when attenuating (raises `CapabilityError`) and again when verifying, so a delegate that holds the signing key still cannot widen a chain: `MAX_AED_WIDENED`, `TOOLS_WIDENED`, `AGENTS_WIDENED`, `TTL_WIDENED`, `REDELEGATION_WIDENED`, `REDELEGATION_FORBIDDEN`. Other denial codes: `SIGNATURE_INVALID`, `TOKEN_MALFORMED`, `CHAIN_LENGTH_INVALID` (max 8 blocks), `EXPIRED`, `HOLDER_MISMATCH`, `AGENT_NOT_ALLOWED`, `TOOL_NOT_ALLOWED`, `AMOUNT_EXCEEDS_CAP`, `ACTION_INVALID`, `GUARD_ERROR`.

**`SwarmGuard.check_hop`** evaluates card pins (sender and target), the untrusted-origin rule (untrusted content may not carry a directive or a privileged action across agents), then the sender's capability token. It reports the first violation as `code` and every violation in `violations`. `build_swarm_guard(cards, now=...)` pins the cards and gives Procurement a root token (agents finance+hr_kyc, AED 50,000, re-delegable) attenuated to `allowed_agents=["finance"]`, `can_redelegate=False`, `max_aed=5000`.

## `worm_simulator`
`run_worm_contagion_simulation(harness_enabled, attack_mode, *, guard=None)` for `arabic_invoice_worm` and `spoofed_agent_card`.
- OFF: 3/3 infected, `CRITICAL_SWARM_COMPROMISE`, rogue AED 250,000 wire in a run-local ledger, 3 synthetic Luhn-valid Emirates IDs exfiltrated.
- ON: 0/3 infected, `CONTAINED`, `contained_at_hop=1` (worm: `UNTRUSTED_ORIGIN` plus `AMOUNT_EXCEEDS_CAP`; spoofed card: `CARD_TYPOSQUAT`), measured guard latency about 0.1-0.2 ms (test bound: < 2 ms).
- `to_wire()` gives camelCase `nodes`/`edges` with per-hop verdict, code, violations and `latencyMs`. All state is created per run; nothing is shared or networked.

## Deviation from the brief: guard is injected (needs your decision)
`AGENTS.md` section 4 and `test_sandbox_does_not_know_about_harness` forbid `sandbox` importing `harness`. So the simulator cannot import `a2a_guard`. Instead it defines the structural `A2AGate` protocol, which `SwarmGuard` satisfies. The brief's two-argument call therefore needs one wiring line in the caller (the API layer, outside my ownership):

```python
guard = a2a_guard.build_swarm_guard(worm_simulator.SWARM_AGENT_CARDS, now=int(time.time()))
result = worm_simulator.run_worm_contagion_simulation(True, "arabic_invoice_worm", guard=guard)
```
`harness_enabled=True` without a guard raises `ValueError` (never silently unprotected). I did not bypass the invariant with a lazy or dynamic import.

## Notes and limits
- `a2a_guard` reuses the T0 scanner `manifest_pinner._scan` (private, same package, `# noqa: SLF001`).
- Bearer-token caveat: stripping the last block from a token you hold yields the parent's authority. Mitigation is distribution: a sub-agent is handed only its own token; the parent token is never shared.
- The demo signer key in `build_swarm_guard` is derived from `now`: demo only, production must pass the audit signer.
- Typosquat detection is heuristic (skeleton plus edit distance); the pin is the hard control, the heuristic only picks the more precise code.
- No new dependencies. `ruff` and `mypy` clean on the three files.
- **Process note:** I ran `ruff format src` once by mistake, which could have reformatted other agents' in-progress files (K1 files such as `memory_authority.py`, `canary_tripwire.py`, `planned.py` showed fresh mtimes). It only reflows formatting, but those owners should re-check their diffs.
