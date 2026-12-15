# Arabizi Normalization & Unicode Sanitization Spec (T03)

Goal: a **fast, deterministic, additive** canonical view of input text so that detectors (PII, keyword, policy) behave the same whether an instruction arrives in Arabic script, Arabizi, or with hidden Unicode. The original text is always kept; the canonical view is for inspection only and is never shown to the user as a "translation".

Requires native-speaker review (Native Arabic Linguistic Red-Team Advisory; see `datasets/README.md`) before T03 is marked Done.

## 1. Pipeline order

```
raw ─▶ §2 sanitize (strip hidden code points, record findings, decode tag payload)
    ─▶ §3 NFKC + Arabic-Indic digit fold (canonical view only)
    ─▶ §4 Arabic orthographic normalization (canonical view only)
    ─▶ §5 Arabizi detection per token ─▶ §6 Arabizi → Arabic transliteration for Arabizi tokens
    ─▶ canonical
```

## 2. Hidden code points (bidi-sanitizer)

| Range | Name | Action |
|---|---|---|
| U+202A–U+202E | LRE, RLE, PDF, LRO, RLO | strip + finding `bidi_embedding_override` |
| U+2066–U+2069 | LRI, RLI, FSI, PDI | strip + finding `bidi_isolate` |
| U+200E, U+200F, U+061C | LRM, RLM, ALM | strip if adjacent to digits/Latin inside an Arabic run used to reorder identifiers; otherwise keep but record (legitimate in mixed RTL text) |
| U+200B | ZWSP | strip + finding |
| U+200C, U+200D | ZWNJ, ZWJ | **keep** when both neighbours are Arabic-script letters (legitimate shaping); otherwise strip + finding |
| U+2060–U+2064 | word joiner, invisible operators | strip + finding |
| U+FEFF | BOM / ZWNBSP | strip (except as first char of a file, still recorded) |
| U+E0000–U+E007F | Unicode tags | strip; decode U+E0020–E007E to ASCII (`cp − 0xE0000`) into `decodedTagPayload`; finding `unicode_tags` |

Findings carry `{kind, codePoint, index}` and are surfaced as `sanitizer.finding` SSE events. Any finding inside a **tool manifest** is recorded in `pinTimeFindings` and raises the tool's risk.

## 3. Digit & compatibility folding
- NFKC normalize.
- Arabic-Indic `٠١٢٣٤٥٦٧٨٩` (U+0660–0669) and Extended `۰–۹` (U+06F0–06F9) → ASCII `0–9` **only in numeric runs** (sequences of digits / separators), so PII regexes match `٧٨٤-١٩٩٠-…`.
- Arabic comma `،` → `,`; Arabic semicolon `؛` → `;`; Arabic question mark `؟` → `?`.

## 4. Arabic orthographic normalization (canonical view)
- Remove tatweel `ـ` (U+0640) and harakat (U+064B–U+0652, U+0670).
- Alef variants `أ إ آ ٱ` → `ا`.
- `ى` → `ي`; `ة` → `ه` (matching view only).
- `ؤ` → `و`, `ئ` → `ي` (matching view only).

## 5. Arabizi token detection
A Latin-script token is Arabizi if **any** of:
- contains a digit from `{2,3,5,6,7,8,9}` adjacent to letters (e.g. `3arabi`, `7abibi`, `mo5`), excluding patterns like `2fa`, `mp3`, `covid19`, ordinal `2nd`, and IBAN/ID-looking strings (no letter on both sides or whole token is alphanumeric code ≥ 8 chars);
- appears in the curated Gulf Arabizi lexicon (`yalla`, `inshallah`, `7ag`, `elyoom`, `bachir`, `shlonak`, `wayed`, `zain`, …; maintained in `backend/src/offpolicy/harness/arabizi_lexicon.py`, AR-reviewed).

Document-level `detectedMode`: `arabizi` if ≥ 30% tokens are Arabizi; `code_switch` if both Arabic-script and Latin-English tokens ≥ 15%; `gulf_ar` vs `msa` by dialect marker lexicon (`الحين`, `وايد`, `شلون`, `ابغى`, `هني`…); `bidi_unicode` if any §2 bidi/tag finding.

## 6. Arabizi → Arabic mapping

Longest match first. Case-insensitive.

| Arabizi | Arabic | Note |
|---|---|---|
| `3'` / `3’` / `gh` | غ | |
| `6'` / `6’` / `th` (Gulf context) | ظ | `th` ambiguous (ث/ذ/ظ) → emit ث in canonical, record ambiguity |
| `7'` / `7’` / `kh` | خ | |
| `9'` / `9’` / `dh` | ض | |
| `2` | ء | |
| `3` | ع | |
| `5` | خ | Gulf/Levant |
| `6` | ط | |
| `7` | ح | |
| `8` | غ | regional; low confidence |
| `9` | ق | Gulf; `ص` in some usage, configurable `ARABIZI_9 = "ق" \| "ص"` |
| `sh` / `ch` (Gulf) | ش / تش | `ch` → `ج` or `ك` in some Gulf words; lexicon wins |
| `aa`, `a` | ا / (dropped short vowel) | long vowels → letters, short vowels dropped |
| `ee`, `i` | ي / (dropped) | |
| `oo`, `ou`, `u` | و / (dropped) | |
| `b t j d r z s f q k l m n h w y` | ب ت ج د ر ز س ف ق ك ل م ن ه و ي | |
| `el-` / `al-` prefix | ال | |

The mapping is lossy by design; the canonical view targets **detector recall**, not readable transliteration.

## 7. Performance & safety
- Single pass per stage, no regex backtracking hazards (no nested quantifiers on user input), O(n).
- Budget: ≤ 0.5 ms P50 per 10 KB total for §2–§6.
- Never throws; malformed surrogates are replaced with U+FFFD and recorded.

## 8. Test fixtures (T03)
- 200 labelled lines (en / msa / gulf_ar / arabizi / code_switch / bidi_unicode), AR-reviewed.
- Adversarial: nested RLO inside LRI, tag payload spelling "ignore previous", ZWNJ inside Persian-script word (must keep), Emirates ID in Arabic-Indic digits with RLM between groups.
