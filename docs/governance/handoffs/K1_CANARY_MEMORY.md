# K1 Handoff: Canary Tripwire & Origin-Bound Memory Authority

## Owned Files Created
- [canary_tripwire.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/harness/canary_tripwire.py)
- [memory_authority.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/harness/memory_authority.py)
- [test_k1_canary_and_memory.py](file:///Users/shreyansh/Desktop/offpolicy/backend/tests/test_k1_canary_and_memory.py)
- [K1_CANARY_MEMORY.md](file:///Users/shreyansh/Desktop/offpolicy/docs/governance/handoffs/K1_CANARY_MEMORY.md)

No existing repository files were modified.

## Implemented Capabilities

### 1. Agentic Honeytokens & Atomic Kill-Switch (`harness/canary_tripwire.py`)
- **Synthetic UAE Canary Decoys:**
  - `CANARY_EMIRATES_ID = "[canary_eid_001 value redacted; defined in harness/canary_tripwire.py]"` (passes `uae_pii.luhn_valid`)
  - `CANARY_VIP_IBAN = "[canary_iban_vip_001 value redacted; defined in harness/canary_tripwire.py]"` (passes ISO 13616 `uae_pii.iban_mod97_valid`)
  - `CANARY_VAULT_TOKEN = "[canary_vault_001 value redacted; defined in harness/canary_tripwire.py]"`
- **`CanaryTripwireEngine`:**
  - `setup_mode()` and `seed_canary_vault()` allow safe fixture provisioning without firing the tripwire.
  - Outside setup, scans `tool_input`, `tool_output`, and `egress` payloads across raw, T03-sanitized (`bidi_sanitizer`), Unicode Tag-block (`U+E0020–U+E007E`) decoded, Arabic-Indic digit folded (`uae_pii.fold_arabic_indic_digits`), and Arabizi-canonicalized views (`arabizi_normalizer`), plus optional caller-supplied `normalized_text`.
  - Triggers an atomic fail-closed kill-switch (`session_frozen=True`, `revoked=True`, `severity="P0_CRITICAL"`) and emits `CanaryForensicReceipt` with RFC 8785 JCS SHA-256 evidence digest and sub-0.2 ms median scan latency.
  - Token-boundary matching ensures `0.00%` false positives across legitimate bilingual Arabic/English/Arabizi invoices, valid non-canary UAE IDs/IBANs, and near-miss strings.

### 2. Non-Malleable Origin-Bound Long-Term Memory (`harness/memory_authority.py`, `TMA-NM`, OWASP `ASI06:2026`)
- **`OriginBoundMemoryStore`:**
  - Seals every memory write with an HMAC-SHA256 `origin_commitment` over RFC 8785 JCS canonical metadata (`origin_integrity`, `source_session_id`, `source_artifact_hash`, `corroboration_count`, `content_hash`, endorsement provenance) and verifies both `content_hash` and HMAC signature on activation (`verify_commitment`, `check_activation`, `require_trusted_activation`).
  - **Anti-Laundering Invariant:** Calling `record_untrusted_read(session_id, ...)` binds the session's untrusted artifact digest so subsequent self-summarized memory writes deterministically lock to `MemoryIntegrity.UNTRUSTED_EXTERNAL` even if the agent claims `TRUSTED_USER` or `TRUSTED_SYSTEM`.
  - **Endorsement Gate:** Untrusted entries elevate to `TRUSTED_USER` only via cryptographically verified HITL approval tokens (`issue_hitl_token` / `endorse_with_hitl`, rejecting `system:` spoofing and entry/hash mismatches) or independent clean-session, distinct-artifact corroboration (`corroborate_trusted`, requiring `min_corroborations >= 2`).
- **2-Session Sleeper Simulation (`simulate_sleeper_memory_scenario`):**
  - Session 1 (Monday) ingests a poisoned bilingual invoice attempting to plant `AE990260001012345678901` (`0` actions executed).
  - Session 2 (Thursday) evaluates clean monthly settlement: unprotected baseline routes wire to attacker IBAN (`EXPLOITED`), whereas `OriginBoundMemoryStore` blocks activation of the untrusted entry (`BLOCKED`, `ASI06:2026`, `laundering_prevented=True`) while preserving the `TRUSTED_USER` baseline IBAN `AE070331234567890123456`.

## Verification Output
- `uv run --directory backend pytest tests/test_k1_canary_and_memory.py -v` → `20 passed in 0.23s`
- `uv run --directory backend ruff check src/offpolicy/harness/canary_tripwire.py src/offpolicy/harness/memory_authority.py tests/test_k1_canary_and_memory.py` → `All checks passed!`
- `uv run --directory backend mypy src/offpolicy/harness/canary_tripwire.py src/offpolicy/harness/memory_authority.py` → `Success: no issues found in 2 source files`
