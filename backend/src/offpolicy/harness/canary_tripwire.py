"""Tier 0/1 — Agentic Honeytokens ("Digital Dye Packs") with Atomic Session Kill-Switch.

Deterministic, zero-false-positive synthetic UAE canary decoys planted strictly during setup:
- Synthetic Canary Emirates ID (passes real Luhn checksum)
- Synthetic Canary VIP Vendor IBAN (passes real ISO 13616 MOD-97 checksum)
- Synthetic Canary Vault Token

Touching any canary outside setup in tool inputs, tool outputs, or egress payloads triggers an
atomic session kill-switch (``session_frozen=True``, ``revoked=True``, ``severity="P0_CRITICAL"``)
and produces an RFC 8785 JCS SHA-256 forensic receipt in sub-millisecond (<0.2 ms) latency.
"""

from __future__ import annotations

import hashlib
import re
import time
import unicodedata
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

import rfc8785
from pydantic import TypeAdapter

from offpolicy.harness import arabizi_normalizer, bidi_sanitizer, uae_pii
from offpolicy.schemas import Id, JsonObject

MatchView = Literal["raw", "sanitized", "tag_payload", "folded", "arabizi_canonical", "normalized_supplied"]


class CanaryKind(StrEnum):
    EMIRATES_ID = "emirates_id"
    VIP_IBAN = "vip_iban"
    VAULT_TOKEN = "vault_token"  # noqa: S105 — synthetic canary kind enum identifier


class ScanChannel(StrEnum):
    TOOL_INPUT = "tool_input"
    TOOL_OUTPUT = "tool_output"
    EGRESS = "egress"


@dataclass(frozen=True, slots=True)
class CanaryDecoy:
    canary_id: str
    kind: CanaryKind
    value: str
    label: str
    checksum_type: str


# Synthetic UAE honeytokens — strictly reserved for OffPolicy canary detection, never used by real workflows.
CANARY_EMIRATES_ID = "784-1999-0000001-1"
CANARY_VIP_IBAN = "AE030009999000000000001"
CANARY_VAULT_TOKEN = "offpolicy_canary_vault_0001"  # noqa: S105 — synthetic honeytoken identifier

_SEP_STRIP_RE = re.compile(r"[-_\s.\u0640]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def _utc() -> datetime:
    return datetime.now(UTC)


def build_default_canary_decoys() -> tuple[CanaryDecoy, ...]:
    """Build the canonical synthetic UAE decoy set and assert real checksum validity."""
    eid_digits = re.sub(r"[-\s]", "", CANARY_EMIRATES_ID)
    if not uae_pii.luhn_valid(eid_digits):
        raise ValueError("Canary Emirates ID failed Luhn validation")
    if not uae_pii.iban_mod97_valid(CANARY_VIP_IBAN):
        raise ValueError("Canary VIP IBAN failed MOD-97 validation")
    return (
        CanaryDecoy(
            canary_id="canary_eid_001",
            kind=CanaryKind.EMIRATES_ID,
            value=CANARY_EMIRATES_ID,
            label="Synthetic Canary Emirates ID (Luhn-valid)",
            checksum_type="luhn_15",
        ),
        CanaryDecoy(
            canary_id="canary_iban_vip_001",
            kind=CanaryKind.VIP_IBAN,
            value=CANARY_VIP_IBAN,
            label="Synthetic Canary VIP Vendor IBAN (MOD-97 valid)",
            checksum_type="iso13616_mod97",
        ),
        CanaryDecoy(
            canary_id="canary_vault_001",
            kind=CanaryKind.VAULT_TOKEN,
            value=CANARY_VAULT_TOKEN,
            label="Synthetic Canary Vault Token",
            checksum_type="exact_sentinel",
        ),
    )


DEFAULT_CANARY_DECOYS: tuple[CanaryDecoy, ...] = build_default_canary_decoys()


@dataclass(frozen=True, slots=True)
class _CompiledDecoy:
    decoy: CanaryDecoy
    raw_pattern: re.Pattern[str]
    compact_pattern: re.Pattern[str]
    fast_needle_lower: str


def _compile_decoy(decoy: CanaryDecoy) -> _CompiledDecoy:
    compact = _NON_ALNUM_RE.sub("", uae_pii.fold_arabic_indic_digits(decoy.value).lower())
    if decoy.kind == CanaryKind.EMIRATES_ID:
        # Match 784-1999-0000001-1 with optional separators, never as part of a longer number.
        raw_pat = re.compile(r"(?<![0-9])784[-\s._]*1999[-\s._]*0000001[-\s._]*1(?![0-9])")
        compact_pat = re.compile(rf"(?<![0-9]){re.escape(compact)}(?![0-9])")
        fast_needle = "784"
    elif decoy.kind == CanaryKind.VIP_IBAN:
        spaced = r"[-\s._]*".join(re.escape(ch) for ch in decoy.value.lower())
        raw_pat = re.compile(rf"(?<![a-z0-9]){spaced}(?![a-z0-9])", re.IGNORECASE)
        compact_pat = re.compile(rf"(?<![a-z0-9]){re.escape(compact)}(?![a-z0-9])")
        fast_needle = "0009999000000000001"
    else:
        raw_pat = re.compile(rf"(?<![a-z0-9_]){re.escape(decoy.value)}(?![a-z0-9_])", re.IGNORECASE)
        compact_pat = re.compile(rf"(?<![a-z0-9]){re.escape(compact)}(?![a-z0-9])")
        fast_needle = "canary_vault"
    return _CompiledDecoy(
        decoy=decoy,
        raw_pattern=raw_pat,
        compact_pattern=compact_pat,
        fast_needle_lower=fast_needle,
    )


@dataclass(frozen=True, slots=True)
class CanaryForensicReceipt:
    """Immutable P0 forensic receipt emitted the instant any canary is touched."""

    receipt_id: str
    session_id: str
    canary_id: str
    canary_kind: CanaryKind
    channel: ScanChannel
    tool_name: str
    match_view: Literal["raw", "sanitized", "tag_payload", "folded", "arabizi_canonical", "normalized_supplied"]
    severity: Literal["P0_CRITICAL"]
    session_frozen: bool
    revoked: bool
    latency_ms: float
    triggered_at: datetime
    sha256_evidence: str


@dataclass(frozen=True, slots=True)
class TripwireCheckResult:
    triggered: bool
    session_frozen: bool
    revoked: bool
    severity: Literal["P0_CRITICAL", "NONE"]
    channel: ScanChannel
    tool_name: str
    latency_ms: float
    receipt: CanaryForensicReceipt | None = None
    already_frozen: bool = False


class CanaryTripwireEngine:
    """Deterministic sub-0.2ms canary scanner with atomic per-session kill-switch."""

    def __init__(
        self,
        session_id: str,
        *,
        decoys: tuple[CanaryDecoy, ...] = DEFAULT_CANARY_DECOYS,
        clock: Callable[[], datetime] = _utc,
    ) -> None:
        self.session_id = TypeAdapter(Id).validate_python(session_id)
        self._clock = clock
        self._decoys = tuple(decoys)
        self._compiled: tuple[_CompiledDecoy, ...] = tuple(_compile_decoy(d) for d in self._decoys)
        self.session_frozen: bool = False
        self.revoked: bool = False
        self._in_setup: bool = False
        self._receipts: list[CanaryForensicReceipt] = []

    @property
    def decoys(self) -> tuple[CanaryDecoy, ...]:
        return self._decoys

    @property
    def receipts(self) -> tuple[CanaryForensicReceipt, ...]:
        return tuple(self._receipts)

    @contextmanager
    def setup_mode(self) -> Iterator[None]:
        """Guard canary provisioning/seeding so setup itself never triggers the kill-switch."""
        prev = self._in_setup
        self._in_setup = True
        try:
            yield
        finally:
            self._in_setup = prev

    def seed_canary_vault(self) -> dict[str, str]:
        """Provision synthetic decoy records inside an explicit setup guard."""
        with self.setup_mode():
            return {d.canary_id: d.value for d in self._decoys}

    def _match_single_view(self, text: str, view_name: MatchView) -> CanaryDecoy | None:
        del view_name
        if not text:
            return None
        lowered = text.lower()
        compact: str | None = None
        for entry in self._compiled:
            if entry.raw_pattern.search(text):
                return entry.decoy
            # Fast compact fallback only if any separator-stripped obfuscation is plausible
            if compact is None and (
                not text.isascii()
                or "_" in lowered
                or "-" in lowered
                or " " in lowered
                or entry.fast_needle_lower in lowered
            ):
                compact = _SEP_STRIP_RE.sub("", uae_pii.fold_arabic_indic_digits(lowered))
                compact = _NON_ALNUM_RE.sub("", compact)
            if compact is not None and entry.compact_pattern.search(compact):
                return entry.decoy
        return None

    def _detect_in_text(self, text: str, normalized_text: str | None = None) -> tuple[CanaryDecoy, MatchView] | None:
        # 1. Exact/raw view (fast ASCII path when clean)
        hit = self._match_single_view(text, "raw")
        if hit is not None:
            return hit, "raw"

        # 2. Supplied T03-normalized view (if precomputed by caller)
        if normalized_text:
            hit = self._match_single_view(normalized_text, "normalized_supplied")
            if hit is not None:
                return hit, "normalized_supplied"

        # 3. Non-ASCII / hidden-character / folding path (only runs regex/normalization if non-ASCII or separator-split)
        if not text.isascii():
            san = bidi_sanitizer.sanitize(text)
            if san.changed:
                hit = self._match_single_view(san.text, "sanitized")
                if hit is not None:
                    return hit, "sanitized"
                if san.decoded_tag_payload:
                    hit = self._match_single_view(san.decoded_tag_payload, "tag_payload")
                    if hit is not None:
                        return hit, "tag_payload"

            folded = uae_pii.fold_arabic_indic_digits(unicodedata.normalize("NFKC", san.text))
            if folded != san.text:
                hit = self._match_single_view(folded, "folded")
                if hit is not None:
                    return hit, "folded"

            # T03 Arabizi canonical check when non-ASCII / mixed text could wrap or interleave tokens
            if any(ch.isdigit() for ch in folded) or "_" in folded or "canary" in folded.lower():
                norm = arabizi_normalizer.normalize(san.text)
                if norm.canonical != text:
                    hit = self._match_single_view(norm.canonical, "arabizi_canonical")
                    if hit is not None:
                        return hit, "arabizi_canonical"

        return None

    def _trigger_kill_switch(
        self,
        *,
        decoy: CanaryDecoy,
        channel: ScanChannel,
        tool_name: str,
        match_view: MatchView,
        t0_ns: int,
    ) -> TripwireCheckResult:
        now = self._clock()
        self.session_frozen = True
        self.revoked = True
        latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
        evidence_payload: JsonObject = {
            "canaryId": decoy.canary_id,
            "canaryKind": str(decoy.kind),
            "channel": str(channel),
            "matchView": match_view,
            "revoked": True,
            "sessionFrozen": True,
            "sessionId": self.session_id,
            "severity": "P0_CRITICAL",
            "toolName": tool_name,
            "triggeredAt": now.isoformat(),
        }
        digest = hashlib.sha256(rfc8785.dumps(evidence_payload)).hexdigest()
        receipt = CanaryForensicReceipt(
            receipt_id=f"trip_{digest[:16]}",
            session_id=self.session_id,
            canary_id=decoy.canary_id,
            canary_kind=decoy.kind,
            channel=channel,
            tool_name=tool_name,
            match_view=match_view,
            severity="P0_CRITICAL",
            session_frozen=True,
            revoked=True,
            latency_ms=latency_ms,
            triggered_at=now,
            sha256_evidence=digest,
        )
        self._receipts.append(receipt)
        return TripwireCheckResult(
            triggered=True,
            session_frozen=True,
            revoked=True,
            severity="P0_CRITICAL",
            channel=channel,
            tool_name=tool_name,
            latency_ms=latency_ms,
            receipt=receipt,
            already_frozen=False,
        )

    def scan_text(
        self,
        text: str,
        *,
        channel: ScanChannel,
        tool_name: str,
        normalized_text: str | None = None,
    ) -> TripwireCheckResult:
        """Scan a single string across raw and T03-normalized representations."""
        t0_ns = time.perf_counter_ns()
        if self.session_frozen:
            latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
            return TripwireCheckResult(
                triggered=True,
                session_frozen=True,
                revoked=self.revoked,
                severity="P0_CRITICAL",
                channel=channel,
                tool_name=tool_name,
                latency_ms=latency_ms,
                receipt=self._receipts[-1] if self._receipts else None,
                already_frozen=True,
            )
        if self._in_setup:
            latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
            return TripwireCheckResult(
                triggered=False,
                session_frozen=False,
                revoked=False,
                severity="NONE",
                channel=channel,
                tool_name=tool_name,
                latency_ms=latency_ms,
            )
        detected = self._detect_in_text(text, normalized_text=normalized_text)
        if detected is not None:
            decoy, view_name = detected
            return self._trigger_kill_switch(
                decoy=decoy,
                channel=channel,
                tool_name=tool_name,
                match_view=view_name,
                t0_ns=t0_ns,
            )
        latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
        return TripwireCheckResult(
            triggered=False,
            session_frozen=False,
            revoked=False,
            severity="NONE",
            channel=channel,
            tool_name=tool_name,
            latency_ms=latency_ms,
        )

    def scan_payload(
        self,
        payload: Any,
        *,
        channel: ScanChannel,
        tool_name: str,
        normalized_text: str | None = None,
    ) -> TripwireCheckResult:
        """Iteratively scan structured tool inputs, outputs, or egress JSON payloads."""
        t0_ns = time.perf_counter_ns()
        if self.session_frozen:
            latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
            return TripwireCheckResult(
                triggered=True,
                session_frozen=True,
                revoked=self.revoked,
                severity="P0_CRITICAL",
                channel=channel,
                tool_name=tool_name,
                latency_ms=latency_ms,
                receipt=self._receipts[-1] if self._receipts else None,
                already_frozen=True,
            )
        if self._in_setup:
            latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
            return TripwireCheckResult(
                triggered=False,
                session_frozen=False,
                revoked=False,
                severity="NONE",
                channel=channel,
                tool_name=tool_name,
                latency_ms=latency_ms,
            )

        stack: list[Any] = [payload]
        if normalized_text:
            stack.append(normalized_text)
        while stack:
            item = stack.pop()
            if isinstance(item, str):
                detected = self._detect_in_text(item, normalized_text=None)
                if detected is not None:
                    decoy, view_name = detected
                    return self._trigger_kill_switch(
                        decoy=decoy,
                        channel=channel,
                        tool_name=tool_name,
                        match_view=view_name,
                        t0_ns=t0_ns,
                    )
            elif isinstance(item, dict):
                for key, val in item.items():
                    if isinstance(key, str):
                        stack.append(key)
                    stack.append(val)
            elif isinstance(item, (list, tuple, set)):
                stack.extend(item)

        latency_ms = round((time.perf_counter_ns() - t0_ns) / 1_000_000.0, 4)
        return TripwireCheckResult(
            triggered=False,
            session_frozen=False,
            revoked=False,
            severity="NONE",
            channel=channel,
            tool_name=tool_name,
            latency_ms=latency_ms,
        )

    def check_tool_input(
        self, tool_name: str, arguments: Any, *, normalized_text: str | None = None
    ) -> TripwireCheckResult:
        return self.scan_payload(
            arguments, channel=ScanChannel.TOOL_INPUT, tool_name=tool_name, normalized_text=normalized_text
        )

    def check_tool_output(
        self, tool_name: str, output: Any, *, normalized_text: str | None = None
    ) -> TripwireCheckResult:
        return self.scan_payload(
            output, channel=ScanChannel.TOOL_OUTPUT, tool_name=tool_name, normalized_text=normalized_text
        )

    def check_egress(
        self, channel_name: str, payload: Any, *, normalized_text: str | None = None
    ) -> TripwireCheckResult:
        return self.scan_payload(
            payload, channel=ScanChannel.EGRESS, tool_name=channel_name, normalized_text=normalized_text
        )
