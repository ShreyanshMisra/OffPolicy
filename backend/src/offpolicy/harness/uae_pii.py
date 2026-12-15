"""T1 — Deterministic UAE PII detectors.  TASK: T04

Run on original AND Arabizi-canonical text, after folding Arabic-Indic digits (٠-٩ / ۰-۹).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

import rfc8785

from offpolicy.schemas import PiiDetector

EMIRATES_ID_RE = re.compile(r"\b784[-\s]?\d{4}[-\s]?\d{7}[-\s]?\d\b")
"""784-YYYY-NNNNNNN-C. Checksum: Luhn over all 15 digits."""

UAE_IBAN_RE = re.compile(r"\bAE\d{2}\s?(?:\d{4}\s?){4}\d{3}\b", re.IGNORECASE)
"""AE + 2 check digits + 3-digit bank code + 16-digit account (23 chars). Checksum: ISO 13616 mod-97."""

UAE_TRN_RE = re.compile(r"\b[0-9]{15}\b")
"""UAE Tax Registration Number: 15 digits, conventionally starting with 100."""

ARABIC_PII_TRIGGERS: tuple[str, ...] = (
    "الرقم الضريبي",
    "رقم الهوية",
    "الهوية الإماراتية",
    "بطاقة الهوية",
    "رقم الحساب",
    "الآيبان",
    "رقم التسجيل الضريبي",
    "جواز السفر",
    "رقم الهاتف",
)


@dataclass(frozen=True, slots=True)
class PiiMatch:
    detector: PiiDetector
    start: int
    end: int
    checksum_valid: bool
    confidence: float


_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")
_NON_ASCII_DIGITS = re.compile("[٠-٩۰-۹]")


def fold_arabic_indic_digits(text: str) -> str:
    return text.translate(_DIGITS) if _NON_ASCII_DIGITS.search(text) else text


def luhn_valid(digits: str) -> bool:
    digits = fold_arabic_indic_digits(digits)
    if len(digits) < 2 or not digits.isascii() or not digits.isdigit():
        return False
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c) * (1 + i % 2)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def iban_mod97_valid(iban: str) -> bool:
    compact = "".join(fold_arabic_indic_digits(iban).upper().split())
    if not re.fullmatch(r"AE[0-9]{21}", compact) or not 2 <= int(compact[2:4]) <= 98:
        return False
    return int(compact[4:] + "1014" + compact[2:4]) % 97 == 1


_CONTEXT = {
    PiiDetector.EMIRATES_ID: r"Emirates\s+ID|رقم الهوية|الهوية الإماراتية|بطاقة الهوية",
    PiiDetector.UAE_IBAN: r"IBAN|رقم الحساب|الآيبان",
    PiiDetector.UAE_TRN: r"TRN|الرقم الضريبي|رقم التسجيل الضريبي|tax registration number",
    PiiDetector.UAE_PASSPORT: r"passport|جواز السفر",
    PiiDetector.UAE_PHONE: r"phone|رقم الهاتف",
}
_LABELS = {
    d: re.compile(r"\b(?:" + label + r")(?:\s+(?:number|no\.?))?[\s:#=-]*$", re.I) for d, label in _CONTEXT.items()
}
_PATTERNS = {
    PiiDetector.EMIRATES_ID: EMIRATES_ID_RE,
    PiiDetector.UAE_IBAN: UAE_IBAN_RE,
    PiiDetector.UAE_TRN: UAE_TRN_RE,
    PiiDetector.UAE_PHONE: re.compile(
        r"(?<![\w+])(?:\+?971[- ]?|00971[- ]?|0)(?:5[024568]|[234679])[- ]?\d{3}[- ]?\d{4}\b"
    ),
    PiiDetector.UAE_PASSPORT: re.compile(r"\b[A-Z]{1,2}[0-9]{6,8}\b", re.I),
    PiiDetector.EMAIL: re.compile(r"(?<![\w.+%-])[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+\b", re.I),
    PiiDetector.CREDIT_CARD: re.compile(r"\b[3456](?:[- ]?[0-9]){12,18}\b"),
    PiiDetector.ARABIC_PII_CONTEXT: re.compile("|".join(ARABIC_PII_TRIGGERS)),
}


def detect(text: str, detectors: list[PiiDetector] | None = None) -> list[PiiMatch]:
    """Scan a single view. Offsets are valid only for the supplied string."""
    view = fold_arabic_indic_digits(text)
    hits: list[PiiMatch] = []
    for d in dict.fromkeys(PiiDetector if detectors is None else detectors):
        if d == PiiDetector.EMAIL and "@" not in view:
            continue
        if d == PiiDetector.UAE_PASSPORT and "passport" not in view.lower() and "جواز السفر" not in view:
            continue
        for m in _PATTERNS[d].finditer(view):
            start, end = m.span()
            label = _LABELS.get(d)
            context = bool(label and label.search(view[max(0, start - 64) : start]))
            checked = False
            if d in (PiiDetector.EMIRATES_ID, PiiDetector.CREDIT_CARD):
                digits = re.sub(r"[-\s]", "", m[0])
                if d == PiiDetector.CREDIT_CARD and len(digits) == 15 and not digits.startswith(("34", "37")):
                    continue
                checked = luhn_valid(digits)
                if not checked:
                    continue
            elif d == PiiDetector.UAE_IBAN:
                checked = iban_mod97_valid(m[0])
                if not checked:
                    continue
            elif d in (PiiDetector.UAE_TRN, PiiDetector.UAE_PASSPORT) and not context:
                continue
            elif d == PiiDetector.ARABIC_PII_CONTEXT and detectors is None:
                continue
            hits.append(PiiMatch(d, start, end, checked, 1.0 if context else 0.95 if checked else 0.8))
    return sorted(hits, key=lambda hit: (hit.start, -hit.end))


def redact(
    text: str,
    matches: list[PiiMatch],
    mode: Literal["redact", "hash", "tokenize"],
    *,
    vault: dict[str, str] | None = None,
) -> str:
    """Use a caller-owned, session-local vault. Never persist or log its contents."""
    if mode not in ("redact", "hash", "tokenize") or (mode == "tokenize" and vault is None):
        raise ValueError("Invalid mode or missing vault")
    if mode == "tokenize" and "$PII_" in text:
        raise ValueError("Reserved vault token in input")
    pieces: list[str] = []
    cursor = 0
    pending: dict[str, str] = {}
    for hit in sorted(matches, key=lambda h: h.start):
        if not cursor <= hit.start < hit.end <= len(text):
            raise ValueError("Overlapping or invalid PII offsets")
        pieces.append(text[cursor : hit.start])
        raw = text[hit.start : hit.end]
        if mode == "hash":
            replacement = hashlib.sha256(rfc8785.dumps(raw)).hexdigest()
        elif mode == "tokenize" and vault is not None:
            replacement = f"$PII_{len(vault) + len(pending) + 1:06d}$"
            if replacement in vault:
                raise ValueError("PII token collision")
            pending[replacement] = raw
        elif hit.detector == PiiDetector.EMIRATES_ID:
            digits = re.sub(r"[-\s]", "", fold_arabic_indic_digits(raw))
            if not re.fullmatch(r"784[0-9]{12}", digits) or not luhn_valid(digits):
                raise ValueError("Invalid ID span")
            replacement = f"784-{digits[3:7]}-XXXXXXX-X"
        else:
            replacement = "[REDACTED]"
        pieces.append(replacement)
        cursor = hit.end
    if vault is not None:
        vault.update(pending)
    return "".join(pieces) + text[cursor:]


def detokenize(text: str, vault: dict[str, str]) -> str:
    """Restore only trusted vault output within its original session."""
    return re.sub(r"\$PII_[0-9]{6,}\$", lambda match: vault[match[0]], text)
