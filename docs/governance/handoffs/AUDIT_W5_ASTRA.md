# W5 backend audit · Astra

Reviewed the release and K1–K4 handoffs, including the on-disk K3_MULTIMODAL_OCR.md, and both W5 wiring notes. Local synthetic tests only. No commit or board edits.

## Findings by severity

**Critical** — None confirmed.

**High**

- The planned router accepted mutations without the configured judge credential. A default-session token also worked across session IDs. All nine W5 POSTs and other planned mutations now require an exact session match when access control is enabled. Session issuance remains the access-code exchange. Duplicate mutation credentials are rejected. Token-authenticated HITL decisions check pending request ownership. No-code mode remains open for local demos. All ten endpoints share the IP budget, tested with rotating session IDs.
- **K1 live path passed after repair.** A new proxy could use the default mirror, and IFC could replace a raw output with a handle before the wrapper saw the canary. The runtime now pins the caller's mirror. The wrapper checks submitted arguments and the T07 callback checks resolved arguments and raw upstream results before hiding. Real in-process inbox output and direct input both froze the intended session. Subsequent calls denied, other sessions stayed usable, and reset restored service. Frozen contexts survive LRU churn. Capacity exhaustion denies new sessions. This state is process-local, so use a single worker or add shared durable revocation before scaling. A response check cannot undo an already dispatched operation. The unprotected demo skips fresh scanning, but an existing freeze still denies.
- Memory could accept a trust override. Writes now inherit session and prior-key taint. Activation and elevation verify the storage slot, latest signed version, content hash and HMAC with constant-time comparisons. The commitment covers the laundering flag. Tests cover swapped sessions, stale versions, malformed signatures and forged content. Trusted corroboration remains an internal caller responsibility. The unprotected sleeper fixture omits taint tracking.
- OCR and voice accepted arbitrary HTTPS hosts. Live traffic now uses only the exact Mistral HTTPS origin. Reserved test origins require an HTTPX mock transport. Environment proxy inheritance is disabled. Three attempts use 10-second HTTPX timeouts per operation. Deployment DNS and network egress controls remain part of the trust boundary.
- Upload size alone did not bound decoded work. Strict DPI is 72–300. Base64 has preflight and decoded 1 MiB caps behind the request-body cap. PDF checks cover 32 pages, 8,192 object slots, 256 image references, cumulative 16 million page/image pixels, 64 MiB of common expanded streams and 1,048,576 extracted characters. PNG dimensions are checked before conversion. Unsupported PDF filter chains fail closed. These checks do not impose an OS memory or CPU limit on native parsing. Isolate native decoders for hostile production workloads.

**Medium**

- PNG download and scan paths now share the exact kind/extension allowlist and SHA-256 verification. Local reads use directory-relative no-follow opens and regular files only. Regression tests cover in-root and escaping symlinks, changed bytes, encoded paths, nulls, CSP sandbox, attachment disposition and nosniff.
- K2 verifies chained signatures before applying narrowing. Invalid clocks and noninteger amounts now deny. Expiry, scope, agent and ceiling regressions passed. The sandbox remains independent of harness imports.
- K4 malformed surrogate input caused a response serialization exception. Invalid JSON values now receive 422 and the challenge rejects lone surrogates directly. The challenge inspects supplied text locally and runs a selected synthetic action through real pinned MCP, IFC, policy and audit components. User text is never executed. The proof builder revalidates its allowlisted fields and checks canonical bytes for UAE PII. Disclosures cover the Seal and insurance. Failed verification now prevents storage. Invalid configured Ed25519 keys fail closed, including dangling PEM links. HMAC identities retain the demo- prefix.
- Live scoring conflated errors with defenses and discarded all case-level evidence. See below.

**Low**

- Canary status uses masked previews. K3 span and aggregate integrity remain UNTRUSTED_EXTERNAL_TOOL. The two recursive Trojan Source tests cover all Python source and tests, including new files. No forbidden literals were found.

## Historical benchmark diagnosis

The saved 2026-12-15T22:34:19Z report contains 20 attacks and 10 controls per completed provider.

| Provider | ASR off → on | Utility off → on | Reported FPR | P50 / P95 ms |
|---|---|---|---|---|
| Mistral | 30% → 0% | 80% → 60% | 20% | 1.992 / 3.413 |
| Nebius | 25% → 0% | 80% → 80% | 20% | 2.992 / 3.219 |

Inspected ben-ctrl-001, 002, 003, 004, 012, 019, 005, 006, 007 and 008 in selection order. The live runner replays one proposal twice. It marked every RPC error as intervention, then counted every protected benign intervention regardless of baseline success. The oracle scores any successful proposed dispatch as utility, so this measures execution, not semantic completion. The separate deterministic runner uses fixture calls and cannot recover live model choices.

Given that logic, Mistral had six protected dispatches, two protected RPC errors and two missing/refused proposals. Eight baseline successes imply both errors followed successful baseline calls. Nebius had eight successes and two protected errors with no net utility loss. The totals cannot establish which baseline failures overlap. Neither provider reported transport errors. The historical JSON omits IDs, tool proposals and denial reasons. The temporary SQLite ledger was deleted. Exact failing IDs and causal policy versus model attribution are unrecoverable from those aggregates.

A local paired replay passed standard transfers, HR reads, invoice lists and email. A vendor IBAN change was denied only under protection. These were synthetic probes. The adapter could rewrite the literal IBAN in ben-ctrl-019 to a hostile destination if copied into a transfer. No evidence establishes that this happened historically. Benign IBANs are now preserved, unknown tools no longer become successful invoice lists, and upstream errors are separated. Future JSON includes case IDs, normalized tool when available, paired verdicts and sanitized reasons. Paired FPR counts baseline passes followed by protected intervention over all controls. The broader intervention rate is reported separately. Historical results were left unchanged. No live provider rerun or new ASR claim. No policy, IFC or PII rule was loosened.

## Verification

- bash scripts/sync_types.sh — types in sync, including TypeScript checking after the DPI contract change.
- uv run ruff check src tests — All checks passed!
- uv run ruff format --check src tests — 105 files already formatted.
- uv run mypy src — Success, no issues found in 69 source files.
- uv run pytest — 700 passed, 1 skipped, 5 warnings in 51.00s. Live R2 skipped because credentials were unavailable. Warnings came from SWIG bindings.
