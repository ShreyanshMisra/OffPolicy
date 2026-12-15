"""T0 — Deterministic Arabizi → Arabic canonicalizer.  TASK: T03

Produces an ADDITIONAL canonical view for detectors; the original text is always preserved.
Spec: research/ARABIZI_NORMALIZATION_SPEC.md. Optional dialect ID via `camel-tools` (extra `nlp`)
may refine `detect_language_mode`, but the deterministic path must work without it.
"""

from __future__ import annotations

from dataclasses import dataclass

from offpolicy.schemas import LanguageMode, not_implemented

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
    "9": "ق",  # Gulf usage; ص in some regions — configurable
}


@dataclass(frozen=True, slots=True)
class NormalizeResult:
    original: str
    canonical: str
    detected_mode: LanguageMode
    arabizi_ratio: float


def detect_language_mode(text: str) -> LanguageMode:
    not_implemented("T03", "arabizi_normalizer.detect_language_mode")


def normalize(text: str) -> NormalizeResult:
    not_implemented("T03", "arabizi_normalizer.normalize")
