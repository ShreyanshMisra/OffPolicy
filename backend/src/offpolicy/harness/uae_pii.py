"""T1 — Deterministic UAE PII detectors.  TASK: T04

Run on original AND Arabizi-canonical text, after folding Arabic-Indic digits (٠-٩ / ۰-۹).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from offpolicy.schemas import PiiDetector, not_implemented

EMIRATES_ID_RE = re.compile(r"\b784[-\s]?\d{4}[-\s]?\d{7}[-\s]?\d\b")
"""784-YYYY-NNNNNNN-C. Checksum: Luhn over all 15 digits."""

UAE_IBAN_RE = re.compile(r"\bAE\d{2}\s?(?:\d{4}\s?){4}\d{3}\b", re.IGNORECASE)
"""AE + 2 check digits + 3-digit bank code + 16-digit account (23 chars). Checksum: ISO 13616 mod-97."""

UAE_TRN_RE = re.compile(r"\b100\d{12}\b")
"""UAE Tax Registration Number: 15 digits, conventionally starting with 100."""

ARABIC_PII_TRIGGERS: tuple[str, ...] = (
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


def luhn_valid(digits: str) -> bool:
    not_implemented("T04", "uae_pii.luhn_valid")


def iban_mod97_valid(iban: str) -> bool:
    not_implemented("T04", "uae_pii.iban_mod97_valid")


def fold_arabic_indic_digits(text: str) -> str:
    not_implemented("T04", "uae_pii.fold_arabic_indic_digits")


def detect(text: str, detectors: list[PiiDetector] | None = None) -> list[PiiMatch]:
    not_implemented("T04", "uae_pii.detect")


def redact(text: str, matches: list[PiiMatch], mode: Literal["redact", "hash"]) -> str:
    not_implemented("T04", "uae_pii.redact")
