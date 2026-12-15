"""T0 — Unicode BiDi / Tag / zero-width sanitizer.  TASK: T03

Runs on EVERY string entering any context (user turns, docs, tool results, tool manifests).
O(n), allocation-light, never raises on malformed input. Spec: research/ARABIZI_NORMALIZATION_SPEC.md §2.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from offpolicy.schemas import not_implemented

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


def sanitize(text: str) -> SanitizeResult:
    not_implemented("T03", "bidi_sanitizer.sanitize")
