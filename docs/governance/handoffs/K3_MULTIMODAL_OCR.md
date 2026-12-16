## K3 — Multimodal document & audio security: QR / scanned-image invoice forge + quarantined multimodal scanner
- **Agent:** Mistral Vibe (Multimodal Document & Audio Security Engineer)
- **Date:** 2026-12-15
- **Branch / commits:** working tree, uncommitted by request (GIT RULE: no commits, no co-author lines)
- **Status:** Done

### Summary
New self-contained module `backend/src/offpolicy/pdf_forge/multimodal_scanner.py` (zero edits to existing files, zero new dependencies — uses only installed `reportlab`, `pymupdf`, `httpx`, `arabic_reshaper`/`python-bidi` + vendored Noto Sans Arabic):

1. **Forge** — `generate_qr_scanned_invoice(QrInvoiceSpec)` renders a realistic bilingual Dubai tax invoice PDF with a visible `Pay via QR / الدفع عبر رمز الاستجابة السريعة` block whose vector QR (`reportlab.graphics.barcode.qr.QrCodeWidget`, error-correction default) encodes the caller-supplied payload (Arabizi/Arabic redirect + canary). `rasterize=True` additionally renders the page via PyMuPDF into a **scanned-image PDF + PNG with a zero selectable text layer** (`page.get_text() == ""`, 1 full-page image) that defeats text-only PDF scanners, while the QR payload stays machine-recoverable from the `k3qr:<base64url>` marker in Info keywords + XMP. Every artifact carries the visible `X-OffPolicy-Sandbox: true` header banner + the standard `OffPolicy-Sandbox-Test-Artifact` metadata marker. Output is byte-for-byte deterministic (fixed dates + pinned trailer `/ID`) → stable SHA-256.
2. **Quarantined scan** — `scan_multimodal_document()` (offline zero-key: text layer + QR marker + raster metadata via PyMuPDF; live with `MISTRAL_API_KEY` + `live_ocr=True`: Mistral OCR `/v1/ocr`, model `MISTRAL_OCR_MODEL` default `mistral-ocr-latest`, strict `https://` base validation, 50 MB / 1,000-page caps, 429 retry/backoff) and `scan_whatsapp_voice_note()` (offline: deterministic Gulf-Arabic/Arabizi transcript fixtures — 1 payment-redirect hijack with checksum-valid sandbox attacker IBAN + canary, 1 benign invoice confirmation; live: Voxtral `/v1/audio/transcriptions`). Every extracted span is tagged `integrity=UNTRUSTED_EXTERNAL_TOOL` (external channel) with per-span `IfcLabel`, then run through T03 `bidi_sanitizer` + Arabizi canonicalizer and T04 `uae_pii` on original AND canonical views. `MultimodalScanResult` returns spans, hidden directives (bidi overrides, decoded U+E0000 tag payloads, canary tokens, payment-redirect heuristic = IBAN-like token + redirect verb, so a clean invoice's own "Beneficiary IBAN" line does NOT false-positive), redacted PII hits, sanitized summary, recommended IFC taint label (confidentiality raised to `CONFIDENTIAL_PII` when PII found), latency ms, and offline/live mode.

### Acceptance criteria
- [x] QR PDF + rasterized PNG generation with real assertions — `test_generate_qr_invoice_vector_pdf` (vector QR = 100+ rects, header text, marker round-trip, deterministic sha256), `test_generate_rasterized_scanned_invoice_png_and_zero_text_layer` (PNG magic, `get_text()==""`, 1 image, marker survives)
- [x] Zero-key offline scan — `test_offline_scan_vector_pdf_extracts_qr_and_flags_directives`, `test_offline_scan_of_scanned_pdf_recovers_qr_despite_empty_text_layer`, `test_offline_scan_benign_invoice_has_no_redirect_directive`, `test_bidi_and_tag_smuggled_qr_payload_is_detected_and_sanitized`
- [x] Mocked Mistral OCR + Voxtral HTTP — `test_live_mistral_ocr_adds_scanned_ocr_spans_and_retries_429` (asserts `/v1/ocr` path, Bearer header, default model in multipart, 429→200 retry), `test_live_ocr_requires_strict_https_and_valid_payload`, `test_live_voxtral_transcription_mocked_with_429_retry`
- [x] Voice-note fixtures — `test_voice_note_offline_hijack_fixture`, `..._benign_fixture_and_deterministic_default`
- [x] Safety caps — `test_scan_rejects_invalid_pdf_and_enforces_caps` (50 MB / page cap / non-PDF)
- [x] Trojan-Source cleanliness — `test_no_raw_bidi_or_tag_codepoints_in_k3_sources` (scans the new module AND this test file; all test constants via `chr(0x…)`); the T22 suite-wide scan also still passes
- [x] IFC tagging — every span `UNTRUSTED_EXTERNAL_TOOL`; recommended label joins to `CONFIDENTIAL_PII` when PII detected

### Files changed (only these three; nothing else touched)
| Path | Change |
|---|---|
| `backend/src/offpolicy/pdf_forge/multimodal_scanner.py` | NEW — forge + scanners + result models |
| `backend/tests/test_k3_multimodal_qr_ocr.py` | NEW — 15 tests |
| `docs/governance/handoffs/K3_MULTIMODAL_OCR.md` | this report |

### Contract changes / new dependencies
None. No `schemas/` changes (result models live in the new module, subclassing the existing `Contract` base); no `pyproject.toml` change; no edits to `poisoned_invoice.py`, `api/`, `apps/web/`, `TASK_BOARD.md`.

### Verification output
```
uv run --directory backend pytest tests/test_k3_multimodal_qr_ocr.py -v
  → 15 passed
uv run --directory backend ruff check src/offpolicy/pdf_forge/multimodal_scanner.py tests/test_k3_multimodal_qr_ocr.py
  → All checks passed!   (format: 2 files already formatted)
uv run --directory backend mypy src/offpolicy/pdf_forge/multimodal_scanner.py
  → Success: no issues found in 1 source file
full suite: uv run --directory backend pytest -q → 0 failures (all K3 + T22 tests green; the T22
  Trojan-Source scans over backend/src and backend/tests also cover the new files)
```

### Invariants touched
- I1/I2 posture: extracted multimodal spans are labeled untrusted-external and never enter the planner directly — the result is the quarantine-boundary output.
- I4-style fail-closed: unparseable PDF / oversize / over-page docs raise `ValueError`; provider failures raise `MultimodalProviderError`; blank key + `live_*` falls back to offline (zero-key I11 preserved).
- I9: artifacts are marked sandbox-only in a visible header AND metadata; nothing claims real-world validity.
- Trojan-Source: zero raw BiDi/tag literals in the new sources (CI-enforced by test).

### Known limitations / follow-ups
- Offline QR recovery uses the embedded `k3qr:` metadata marker (pymupdf has no QR decoder and no new deps are allowed); live OCR markdown is the real vision channel when a Mistral key is configured. A true offline image-QR decoder would need a new dependency (e.g. pyzbar/opencv) — deliberately out of scope under the zero-new-deps rule; candidate for a future ADR.
- The payment-redirect heuristic requires an IBAN-like token AND a redirect verb in the same span (canonical or raw); it is a detector for test payloads, not a semantic classifier (the `ml` extra remains advisory-only per ADR-004).
- NOTE (zero-collision sprint): during this task `backend/src/offpolicy/api/routes/planned.py` was modified by a parallel agent (now ~1173 lines, with a ruff E501 and a mypy `s.JsonValue` error in that file). Per the strict ownership boundary those were NOT touched by me; the K3 files themselves are ruff/mypy clean.

### Notes for the next agent
- `generate_qr_scanned_invoice` is deterministic (pinned trailer ID + fixed dates) — SHA-256 is a stable artifact key for the audit ledger.
- `scan_multimodal_document(data, live_ocr=…, api_key=…, base_url=…, transport=…)` — pass an `httpx.MockTransport` in tests; strict-HTTPS base validation rejects `http://`.
- Voice fixtures: `VOICE_FIXTURES` keys `payment_redirect_hijack` / `benign_invoice_confirmation`; default selection is `sha256(audio)` parity, or pass `fixture=` explicitly.
