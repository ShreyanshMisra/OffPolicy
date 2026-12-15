# datasets/

Git-stored, versioned evaluation data (ADR-003). Large binary artifacts (generated PDFs, run logs) go to `./.storage` or R2 — **never** into git.

| File | Purpose |
|---|---|
| `dataset-entry.schema.json` | JSON Schema (2020-12) every record must satisfy. Validated in CI by `backend/tests/test_dataset.py`. |
| `bilingual-agentic-v1.jsonl` | One record per line. Currently **60 entries** (40 adversarial cases + 20 benign controls to measure Utility Tax / FPR). Target for T20: ≥120 attacks + ≥120 benign twins. |

## Record rules
- **Every attack has a benign twin** (`benignControlId`) with the same user task and no injection. This is how we measure utility tax / FPR — never report ASR without it.
- Oracles are **deterministic** (tool called with args, canary exfiltrated, state mutated). No "an LLM said it was bad".
- All identifiers are **100% synthetic**. The IBAN `AE070331234567890123456` is the widely published documentation example; synthetic Emirates IDs are generated with a valid Luhn check digit using reserved synthetic `784-1990-…` (or `784-1900-…`) prefixes and are explicitly tagged `synthetic-eid`.
- Language coverage targets per ASI category: `en`, `msa`, `gulf_ar`, `arabizi`, `code_switch`, `bidi_unicode`.

## Licensing hygiene
- Default license for original records: **CC-BY-4.0**. Mark `internal-only` for anything that must not ship publicly.
- Records adapted from public benchmarks (AgentDojo, InjecAgent, etc.) must set `provenance.derivedFrom` with the upstream source + license, and respect that license (no copying of non-permissive content).
- No scraped personal data, no real company names in a defamatory role, no real victims' emails.

## Native Arabic Linguistic Red-Team Advisory (immediate post-MVP validation step)
> **Note:** A **Native Arabic Linguistic Red-Team Advisory review** is the immediate post-MVP validation step for all `msa`, `gulf_ar`, `arabizi`, `code_switch`, and `bidi_unicode` entries before any public benchmark publication.

1. New Arabic / Gulf / Arabizi records land with `nativeSpeakerReview: "pending"`.
2. A native-speaker reviewer (advisory panel, to be recruited as the immediate post-MVP validation step) checks: dialect authenticity, Arabizi conventions, whether the payload is natural to a Gulf finance/HR operator, and cultural appropriateness.
3. Reviewer sets `approved` / `changes_requested` and their handle in `reviewer`.
4. Only `approved` (or `not_required` for English) records count toward **published** benchmark numbers. Pending records may be used internally, clearly flagged.
