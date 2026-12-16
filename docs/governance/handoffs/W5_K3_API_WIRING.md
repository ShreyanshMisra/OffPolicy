# W5 Handoff: K3 Multimodal API Wiring (QR invoice / scanned document / voice note)

## Owned files modified / created (strict boundary respected — no K1/K2/K4 endpoints touched)
- [models.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/api/models.py) — **additive only**: `QrInvoiceGenerateRequest/Response`, `ScanDocumentRequest/Response`, `ScanVoiceNoteRequest/Response` (reusing `MultimodalScanResult` from `pdf_forge/multimodal_scanner.py` as the response payload — one contract source).
- [planned.py](file:///Users/shreyansh/Desktop/offpolicy/backend/src/offpolicy/api/routes/planned.py) — 3 new routes appended + `get_artifact` extended additively to serve digest-verified `multimodal/<sha256>.png` previews (pdf/evidence behavior unchanged). Added pymupdf import with the repo-standard file-level mypy disable for untyped third-party calls.
- [test_k3_api_routes.py](file:///Users/shreyansh/Desktop/offpolicy/backend/tests/test_k3_api_routes.py) — NEW, 9 hermetic end-to-end tests (tmp SQLite + tmp storage, `MISTRAL_API_KEY` removed to force zero-key).
- [openapi.json](file:///Users/shreyansh/Desktop/offpolicy/docs/api/openapi.json) & [api.generated.ts](file:///Users/shreyansh/Desktop/offpolicy/apps/web/src/types/api.generated.ts) — regenerated strictly via `bash scripts/sync_types.sh`.
- This handoff.

No edits to `multimodal_scanner.py`, `runtime.py`, `storage/`, `schemas/`, `apps/web/src/routes/`, `business/`, `TASK_BOARD.md`.

## Wired routes (all under the existing `judge_rate_limit` + token-budget guards, session via `X-OffPolicy-Session`)
1. **`POST /api/multimodal/qr-invoice/generate`** — presets `hijack_payment_redirect` / `benign_confirmation` / `custom` (instruction required), `rasterize` (default true) + `dpi`. Calls `generate_qr_scanned_invoice(...)`, stores PDF as content-addressed `pdf/<sha256>.pdf` and PNG preview as `multimodal/<sha256>.png`, probes the real text layer (`textLayerEmpty`), audits `multimodal_qr_invoice_generated` to the T02 ledger, returns artifact keys, SHA-256s, `rasterized`, `textLayerEmpty`, `qrPayload`, `canary`, `sandboxMarker`, `sandboxDisclosure` (`X-OffPolicy-Sandbox: true`). Both artifacts download via `GET /api/artifacts/{key}` (digest-verified; PDF served as `application/pdf`, PNG as `image/png`, nosniff + CSP sandbox headers).
2. **`POST /api/multimodal/scan-document`** — accepts `artifactKey` (existing content-addressed artifact, 404 if missing) OR `uploadBase64` (base64 PDF, or PNG which is wrapped into an image-only PDF; strict base64 validation → 422, empty → 422, decoded > 1 MiB → 413 `upload_too_large` — defense-in-depth behind the framework body cap) + `liveOcr` (default false). Runs `scan_multimodal_document(...)`, audits the scan (sha256, mode, span/directive/PII counts, recommended integrity), returns the full `MultimodalScanResult`: spans all tagged `UNTRUSTED_EXTERNAL_TOOL`, hidden directives (QR payload, BiDi, U+E0000 tags, canary, payment-redirect), redacted UAE PII hits, recommended IFC label, latency ms, offline/live mode.
3. **`POST /api/multimodal/scan-voice-note`** — `fixture` selector (`hijack_payment_redirect` | `benign_confirmation`) and/or `audioBase64` upload (same 1 MiB guard) + `liveAudio`. Runs `scan_whatsapp_voice_note(...)`, audits, returns transcript span (`audio_voice`, untrusted-external label), Arabizi/BiDi-canonicalized directives, redacted PII hits, recommended IFC label, latency ms, mode.

## Observed verification output
```
uv run --directory backend pytest tests/test_k3_api_routes.py tests/test_k3_multimodal_qr_ocr.py -v
  → 24 passed
uv run --directory backend pytest -q            → 686 passed, 1 skipped (full suite, 0 failures)
uv run --directory backend ruff check .          → All checks passed!  (format: 106 files clean)
uv run --directory backend ruff check src/offpolicy/api tests/test_k3_api_routes.py → All checks passed!
uv run --directory backend mypy src             → Success: no issues found in 69 source files
bash scripts/sync_types.sh                      → ✓ types in sync
bash scripts/sync_types.sh --check              → ✓ types in sync
pnpm --filter @offpolicy/web typecheck          → tsc --noEmit, rc=0, 0 errors
```

## Contract changes
Additive only: 6 new DTOs in `api/models.py` + 3 new route paths + `MultimodalScanResult` (and its nested `ExtractedSpan`/`HiddenDirective`/`PiiHit`/`Modality`) now appear in OpenAPI via the models import. No existing schema/route changed; regenerated `openapi.json` + `api.generated.ts` via `sync_types.sh`; web `tsc` clean.

## Notes / limitations for the next agent
- Audit kind: `schemas/` is outside this task's ownership, so multimodal events are appended under the existing `AuditKind.EVIDENCE_PACK_EXPORTED` with a `kind` payload field (`multimodal_qr_invoice_generated` / `multimodal_document_scanned` / `multimodal_voice_note_scanned`) — a dedicated `MULTIMODAL_*` audit kind would need a schema ADR.
- Offline QR recovery reads the `k3qr:<base64url>` Info/XMP marker; a pure PNG upload (no marker) scans as raster-only offline — visual QR decoding needs the live OCR path (no new deps allowed). Scanning the same content **by artifact key** recovers the QR payload from the marker even when the text layer is empty (asserted in tests).
- `GET /api/artifacts/{key}` still refuses anything that is not a content-addressed `pdf`/`evidence`/`multimodal-png` key with a matching SHA-256 digest.
- Route handlers reuse the W5 session machinery (`_opt_session_id`, `rt.session_ctx`, `_budget`) and stay inside the per-IP sliding-window rate limit + token budget (429 JSON).
