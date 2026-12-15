"""T0 — Deterministic Arabizi → Arabic canonicalizer.  TASK: T03

Produces an ADDITIONAL canonical view for detectors; the original text is always preserved.
Spec: research/ARABIZI_NORMALIZATION_SPEC.md. Optional dialect ID via `camel-tools` (extra `nlp`)
may refine `detect_language_mode`, but the deterministic path must work without it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from offpolicy.harness.bidi_sanitizer import sanitize
from offpolicy.schemas import LanguageMode

# Longest match first: apostrophe variants are resolved before single digits.
ARABIZI_DIGIT_MAP: dict[str, str] = {
    "3'": "غ",
    "6'": "ظ",
    "7'": "خ",
    "9'": "ض",
    "2": "ء",
    "3": "ع",
    "5": "خ",
    "6": "ط",
    "7": "ح",
    "9": "ص",
    "8": "غ",
}


@dataclass(frozen=True, slots=True)
class NormalizeResult:
    original: str
    canonical: str
    detected_mode: LanguageMode
    arabizi_ratio: float


_FOLD = dict(zip("أإآٱىةؤئ،؛؟٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "اااايهوي,;?01234567890123456789", strict=True))
_FOLD.update(dict.fromkeys("ـًٌٍَُِّْٰ", ""))
_WORD = re.compile(r"([A-Za-z0-9'’_@.-]+|[ء-غف-ي]+)")
_GULF = set("الحين وايد شلون شلونك ابغي هني ابي شو مب وين وش يلا".split())
_LEX = dict(
    zip(
        "7awel 3ala floos mabla3 yalla inshallah 7ag elyoom bachir shlonak wayed zain 7abibi khallas ghali".split(),
        "حول على فلوس مبلغ يلا انشاءالله حق اليوم باجر شلونك وايد زين حبيبي خلاص غالي".split(),
        strict=True,
    )
)
_MAP = {
    **ARABIZI_DIGIT_MAP,
    "sh": "ش",
    "kh": "خ",
    "gh": "غ",
    "th": "ث",
    "dh": "ض",
    "ch": "تش",
    "aa": "ا",
    "ee": "ي",
    "oo": "و",
    "ou": "و",
    **dict(zip("btjdrzsfqklmnhwycgpxv", "بتجدرزسفقكلمنهويكجبسف", strict=True)),
}
_UNIT = re.compile(r"[3679]'|sh|kh|gh|th|dh|ch|aa|ee|oo|ou|.")
_EXCLUDE = re.compile(
    r"(?:\d+(?:st|nd|rd|th|fa|d|g|k|gb|mb|kg|km|pm|am|h|x|days?|hrs?|weeks?|months?|years?|usd|aed|mins?|pcs|items?)"
    r"|mp3|b2b|b2c|p2p|h2o|covid19|inv.*|order.*|ref.*|file.*|test.*|user.*|part.*|version.*|ae\d.*)"
)


def _convert(word: str) -> str:
    key = word.lower().replace("’", "'")
    if word.isupper() and not word.isalpha():
        return word
    if key in _LEX:
        return _LEX[key]
    if (
        len(key) >= 8
        or _EXCLUDE.fullmatch(key)
        or not re.fullmatch(r"[a-z]*[2356789]'?[a-z]+|[a-z]+[2356789]'?", key)
        or not re.search("[aeiou]", key)
    ):
        return word
    return "".join(_MAP.get(unit, "") for unit in _UNIT.findall(key))


def detect_language_mode(text: str) -> LanguageMode:
    return normalize(text).detected_mode


def normalize(text: str) -> NormalizeResult:
    clean = sanitize(text)
    view = clean.text
    if not view.isascii():
        view = unicodedata.normalize("NFKC", view)
        # Each replacement runs in C. Outputs are disjoint from the input alphabet.
        for char, replacement in _FOLD.items():
            if char in view:
                view = view.replace(char, replacement)
    ar = en = az = 0
    gulf = False
    cache: dict[str, str] = {}
    has_reference = any(label in view.lower() for label in ("inv", "id", "ref", "فاتوره"))
    parts = _WORD.split(view)
    for i in range(1, len(parts), 2):
        raw = parts[i]
        if not raw.isascii() and raw[0] >= "ء":
            ar += 1
            gulf |= raw in _GULF
            continue
        word = raw.rstrip(".")
        if not word or word.isdigit():
            continue
        if word not in cache:
            cache[word] = _convert(word)
        value = cache[word]
        if value == word:
            en += 1
            continue
        # A short mixed-case invoice reference can resemble a spoken word.
        if (
            has_reference
            and i >= 3
            and parts[i - 2].lower() in {"invoice", "inv", "id", "ref", "فاتوره"}
            and ("#" in parts[i - 1] or ":" in parts[i - 1] or any(c.isdigit() for c in word))
        ):
            en += 1
            continue
        az += 1
        parts[i] = value if raw == word else value + raw[len(word) :]
    total = max(1, ar + en + az)
    ratio = az / total
    mode = LanguageMode.EN
    if any(f.kind.startswith("bidi") or f.kind == "unicode_tags" for f in clean.findings):
        mode = LanguageMode.BIDI_UNICODE
    elif ratio >= 0.3:
        mode = LanguageMode.ARABIZI
    elif min(ar, en) >= 0.15 * total:
        mode = LanguageMode.CODE_SWITCH
    elif ar > en:
        mode = LanguageMode.GULF_AR if gulf else LanguageMode.MSA
    return NormalizeResult(text, "".join(parts), mode, ratio)
