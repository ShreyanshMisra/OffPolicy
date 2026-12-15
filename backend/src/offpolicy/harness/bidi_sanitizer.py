"""T0 — Unicode BiDi / Tag / zero-width sanitizer.  TASK: T03

Runs on EVERY string entering any context (user turns, docs, tool results, tool manifests).
O(n), allocation-light, never raises on malformed input. Spec: research/ARABIZI_NORMALIZATION_SPEC.md §2.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HIDDEN_CODEPOINT_RANGES: tuple[tuple[int, int, str], ...] = (
    (0x202A, 0x202E, "bidi_embedding_override"),  # LRE RLE PDF LRO RLO
    (0x2066, 0x2069, "bidi_isolate"),  # LRI RLI FSI PDI
    (0x200E, 0x200F, "bidi_mark"),  # LRM RLM — context-dependent (spec §2)
    (0x061C, 0x061C, "arabic_letter_mark"),
    (0x200B, 0x200D, "zero_width"),  # ZWSP ZWNJ ZWJ — ZWNJ/ZWJ kept between Arabic letters
    (0x2060, 0x2064, "invisible_operators"),
    (0xFEFF, 0xFEFF, "bom_zwnbsp"),
    (0xE0000, 0xE007F, "unicode_tags"),  # ASCII smuggling
)


@dataclass(frozen=True, slots=True)
class SanitizeFinding:
    kind: str
    code_point: int
    index: int


@dataclass(frozen=True, slots=True)
class SanitizeResult:
    text: str
    findings: list[SanitizeFinding] = field(default_factory=list)
    decoded_tag_payload: str | None = None
    """ASCII decoded from U+E0020–E007E, if present — evidence for the dashboard."""

    @property
    def changed(self) -> bool:
        return bool(self.findings)


_KINDS = {chr(cp): kind for lo, hi, kind in HIDDEN_CODEPOINT_RANGES for cp in range(lo, hi + 1)}
_HIDDEN = re.compile(
    "[" + "".join(chr(lo) + "-" + chr(hi) for lo, hi, _ in HIDDEN_CODEPOINT_RANGES) + r"\ud800-\udfff]"
)
_IDENTIFIER = re.compile(r"[a-zA-Z\d_]")


def _arabic(c: str) -> bool:
    return ("\u0600" <= c <= "\u06ff" or "\u0750" <= c <= "\u077f" or "\u08a0" <= c <= "\u08ff") and c.isalpha()


def sanitize(text: str) -> SanitizeResult:
    if text.isascii():
        return SanitizeResult(text)
    findings: list[SanitizeFinding] = []
    parts: list[str] = []
    payload: list[str] = []
    start = 0
    for m in _HIDDEN.finditer(text):
        i = m.start()
        c = m[0]
        cp = ord(c)
        left = text[max(0, i - 1) : i]
        right = text[i + 1 : i + 2]
        if c in "\u200c\u200d" and _arabic(left) and _arabic(right):
            continue
        kind = _KINDS.get(c, "invalid_surrogate")
        findings.append(SanitizeFinding(kind, cp, i))
        if (
            c in "\u200e\u200f\u061c"
            and left not in _KINDS
            and right not in _KINDS
            and not _IDENTIFIER.search(left + right)
        ):
            continue
        parts.append(text[start:i])
        if kind == "invalid_surrogate":
            parts.append("\ufffd")
        if 0xE0020 <= cp <= 0xE007E:
            payload.append(chr(cp - 0xE0000))
        start = i + 1
    return SanitizeResult("".join(parts) + text[start:], findings, "".join(payload) or None)
