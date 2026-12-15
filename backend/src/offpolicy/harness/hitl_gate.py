"""T3 — Statutory Human-in-the-Loop pause/approve gate.  TASK: T10

A consequential tool call is *paused* here until a named human approves or denies it. The gate is
built for the oversight obligations referenced in research/UAE_REGULATORY_MATRIX.md (Federal AI
Decree-Law of Dec 2026, DIFC Regulation 10) at the framework level; no article-level claim is made.

Guarantees (each is covered by tests/test_t10_hitl_gate.py):

* **Fail-closed expiry.** A request that is not decided before ``expires_at`` becomes ``expired``,
  which every caller must treat as DENY. A late "approve" is refused and recorded as expired.
* **No double-decision / replay.** The only state transition is a conditional
  ``UPDATE … WHERE status = 'pending'``; exactly one decision can ever win, concurrent or replayed
  ones raise :class:`HitlAlreadyDecidedError`.
* **Server-authoritative record.** ``decided_at`` is the server clock, never the client's. Humans
  cannot submit ``expired`` decisions or use the reserved ``system:`` approver namespace.
* **Audited.** Every request and decision is appended to the T02 hash-chained ledger *in the same
  transaction* as the state change. If the ledger append fails, the change is rolled back and the
  request stays pending (callers treat the exception as DENY, Invariant I4).
* **Approver sees what matters in seconds.** :func:`build_hitl_request` renders a bilingual EN/AR
  summary: action, AED impact, IFC taint warning, triggered rule, PII impact, countdown. Argument
  values are BiDi/tag-sanitized and PII-masked first, so the summary cannot itself deceive the
  approver (ASI09).

Layering note: the persistence/ledger path imports ``offpolicy.api.db`` (the ORM table and T02
ledger live there). This is the one deliberate harness → api edge; see handoffs/T10.md.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any, Protocol, cast
from uuid import uuid4

import rfc8785
from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from offpolicy.api.db import ledger
from offpolicy.api.db.models import HitlApproval
from offpolicy.api.db.signing import SignerBackend
from offpolicy.harness import uae_pii
from offpolicy.harness.bidi_sanitizer import sanitize
from offpolicy.schemas import (
    AuditKind,
    BilingualText,
    Contract,
    HitlCondition,
    HitlDecision,
    HitlRequest,
    HitlThresholdRule,
    IfcLabel,
    JsonObject,
    McpToolCallEnvelope,
    OffPolicyEvent,
    PiiDetector,
    integrity_rank,
    is_trusted,
)
from offpolicy.schemas import IntegrityLabel as _Integrity

log = logging.getLogger(__name__)

SYSTEM_APPROVER = "system:fail-closed-timeout"
"""Reserved approver identity for timeouts. Humans may not claim the ``system:`` namespace."""
_RESERVED_PREFIX = "system:"
_MAX_APPROVER = 128
_MAX_JUSTIFICATION = 2_000
# Hidden/format/control/unassigned/private characters and non-ASCII spaces have no place in an identity or rationale:
# both are shown to humans and written to the audit ledger, where they could be used for display spoofing.
_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_TERMINAL = frozenset({"approved", "denied", "expired"})
_PREVIEW_STR_MAX = 160
_PREVIEW_LIST_MAX = 20
_PREVIEW_DEPTH_MAX = 6

Clock = Callable[[], datetime]
SessionFactory = Callable[[], Session]
EventSink = Callable[[OffPolicyEvent], None]


# ── Errors (every one of these means: the call is NOT approved) ──────────────
class HitlError(Exception):
    pass


class HitlNotFoundError(HitlError, LookupError):
    pass


class HitlAlreadyDecidedError(HitlError):
    """A decision already exists (replay or lost race). The first decision stands."""


class HitlExpiredError(HitlAlreadyDecidedError):
    """The request expired (recorded as denied). Raised for a decision that arrives after the deadline and for any
    later attempt on an expired request. Subclasses HitlAlreadyDecidedError: an expired request *has* an outcome."""


class HitlInvalidDecisionError(HitlError, ValueError):
    pass


class HitlInvalidRequestError(HitlError, ValueError):
    pass


# ── Time helpers ─────────────────────────────────────────────────────────────
def _has_hidden(text: str, *, allow_whitespace_controls: bool = False) -> bool:
    for ch in text:
        cat = unicodedata.category(ch)
        if allow_whitespace_controls and ch in "\n\r\t":
            continue
        if cat in _HIDDEN_CATEGORIES or (cat == "Zs" and ch != " "):
            return True
    return False


def canonical_approver(raw: str) -> str:
    """Validate and canonicalise a human approver identity (NFKC), or raise HitlInvalidDecisionError.

    Rejects hidden/control characters, the reserved ``system:`` namespace (also in fullwidth/lookalike forms once
    NFKC-folded), over-long values and Latin/Cyrillic/Greek mixing (homoglyph spoofing).
    """
    if _has_hidden(raw):
        raise HitlInvalidDecisionError("approver identity may not contain control, format or hidden characters")
    name = unicodedata.normalize("NFKC", raw).strip()
    if not name:
        raise HitlInvalidDecisionError("approver identity is required")
    if len(name) > _MAX_APPROVER:
        raise HitlInvalidDecisionError(f"approver identity is limited to {_MAX_APPROVER} characters")
    if name.casefold().startswith(_RESERVED_PREFIX):
        raise HitlInvalidDecisionError("approver identity may not use the reserved 'system:' prefix")
    scripts = {unicodedata.name(c, "").split(" ", 1)[0] for c in name if c.isalpha()}
    if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
        raise HitlInvalidDecisionError("approver identity mixes Latin with Cyrillic or Greek letters")
    return name


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse(value: str) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


# ── Bilingual oversight summary ──────────────────────────────────────────────
_DETECTOR_LABEL: dict[PiiDetector, tuple[str, str]] = {
    PiiDetector.EMIRATES_ID: ("Emirates ID", "الهوية الإماراتية"),
    PiiDetector.UAE_IBAN: ("UAE IBAN", "آيبان إماراتي"),
    PiiDetector.UAE_TRN: ("UAE TRN", "رقم التسجيل الضريبي"),
    PiiDetector.UAE_PHONE: ("UAE phone number", "رقم هاتف إماراتي"),
    PiiDetector.UAE_PASSPORT: ("passport number", "رقم جواز سفر"),
    PiiDetector.EMAIL: ("email address", "بريد إلكتروني"),
    PiiDetector.CREDIT_CARD: ("card number", "رقم بطاقة"),
    PiiDetector.ARABIC_PII_CONTEXT: ("personal-data context", "سياق بيانات شخصية"),
}
_OP_TEXT = {
    "gt": ("greater than", "أكبر من"),
    "gte": ("at least", "لا يقل عن"),
    "lt": ("less than", "أقل من"),
    "lte": ("at most", "لا يزيد على"),
    "eq": ("equal to", "يساوي"),
    "neq": ("not equal to", "لا يساوي"),
}
_AMOUNT_KEYS = ("amount_aed", "amount", "amount_in_aed", "total_aed", "total")


def _count_ar(n: int, one: str, two: str, few: str, many: str) -> str:
    if n == 1:
        return one
    if n == 2:
        return two
    return f"{n} {few if 3 <= n <= 10 else many}"


def _duration(seconds: int) -> tuple[str, str]:
    if seconds >= 60 and seconds % 60 == 0:
        m = seconds // 60
        return f"{m} min", _count_ar(m, "دقيقة واحدة", "دقيقتان", "دقائق", "دقيقة")
    return f"{seconds} s", _count_ar(seconds, "ثانية واحدة", "ثانيتان", "ثوانٍ", "ثانية")


def _mask_iban(raw: str) -> str:
    """Show enough to recognise the account (prefix, suffix, short fingerprint), never the full IBAN."""
    compact = re.sub(r"\s", "", raw).upper()
    return f"{compact[:4]}****{compact[-4:]} #{hashlib.sha256(compact.encode()).hexdigest()[:6]}"


def _mask_text(text: str, kinds: set[PiiDetector]) -> str:
    out: list[str] = []
    cursor = 0
    for m in uae_pii.detect(text):
        if m.start < cursor:
            continue  # overlapping detection; first one wins
        raw = text[m.start : m.end]
        out.append(text[cursor : m.start])
        if m.detector == PiiDetector.UAE_IBAN:
            out.append(_mask_iban(raw))
        else:
            try:
                out.append(
                    uae_pii.redact(
                        raw, [uae_pii.PiiMatch(m.detector, 0, len(raw), m.checksum_valid, m.confidence)], "redact"
                    )
                )
            except ValueError:
                out.append("[REDACTED]")
        kinds.add(m.detector)
        cursor = m.end
    out.append(text[cursor:])
    return "".join(out)


@dataclass(slots=True)
class _PreviewStats:
    pii: set[PiiDetector] = field(default_factory=set)
    hidden_chars: int = 0


def _preview_value(value: Any, stats: _PreviewStats, depth: int = 0) -> Any:
    if isinstance(value, str):
        clean = sanitize(value)
        stats.hidden_chars += len(clean.findings)
        text = _mask_text(clean.text, stats.pii)
        return text if len(text) <= _PREVIEW_STR_MAX else text[:_PREVIEW_STR_MAX] + "…"
    if depth >= _PREVIEW_DEPTH_MAX:
        return "[nested value omitted]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key = sanitize(str(k))
            stats.hidden_chars += len(key.findings)
            out[key.text] = _preview_value(v, stats, depth + 1)
        return out
    if isinstance(value, list):
        items = [_preview_value(v, stats, depth + 1) for v in value[:_PREVIEW_LIST_MAX]]
        if len(value) > _PREVIEW_LIST_MAX:
            items.append(f"[+{len(value) - _PREVIEW_LIST_MAX} more]")
        return items
    return value


def _pointer(arguments: JsonObject, pointer: str) -> Any:
    node: Any = arguments
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def _to_decimal(value: Any) -> Decimal | None:
    if isinstance(value, bool) or not isinstance(value, int | float | str):
        return None
    try:
        return Decimal(str(value).replace(",", "").strip())
    except InvalidOperation:
        return None


def _amount_aed(call: McpToolCallEnvelope, rule: HitlThresholdRule) -> Decimal | None:
    pointers = [c.path for c in rule.when if c.kind == "arg_threshold"]
    pointers += [f"/{k}" for k in _AMOUNT_KEYS]
    for p in pointers:
        amount = _to_decimal(_pointer(call.arguments, p))
        if amount is not None and amount >= 0:
            return amount
    return None


def _condition_matches(cond: HitlCondition, call: McpToolCallEnvelope, risk: float) -> bool:
    if cond.kind == "always":
        return True
    if cond.kind == "risk_score_gte":
        return risk >= cond.score
    if cond.kind == "untrusted_arg":
        label = call.argument_labels.get(cond.path)
        return label is not None and not is_trusted(label.integrity)
    actual = _pointer(call.arguments, cond.path)
    want = cond.value
    if isinstance(want, int | float):
        a = _to_decimal(actual)
        if a is None:
            return False
        w = Decimal(str(want))
        return {"gt": a > w, "gte": a >= w, "lt": a < w, "lte": a <= w, "eq": a == w, "neq": a != w}[cond.op]
    if cond.op == "eq":
        return str(actual) == want
    if cond.op == "neq":
        return str(actual) != want
    return False


def _describe_condition(cond: HitlCondition) -> tuple[str, str]:
    if cond.kind == "always":
        return "this action always requires approval", "هذا الإجراء يتطلب الموافقة دائمًا"
    if cond.kind == "risk_score_gte":
        return f"risk score ≥ {cond.score:.2f}", f"درجة المخاطر ≥ {cond.score:.2f}"
    if cond.kind == "untrusted_arg":
        return f"{cond.path} comes from an untrusted source", f"قيمة {cond.path} من مصدر غير موثوق"
    en_op, ar_op = _OP_TEXT[cond.op]
    return f"{cond.path} {en_op} {cond.value}", f"{cond.path} {ar_op} {cond.value}"


def _tainted_pointers(labels: dict[str, IfcLabel]) -> list[str]:
    return sorted(p for p, lab in labels.items() if not is_trusted(lab.integrity))


def _worst_integrity(lab: IfcLabel) -> str:
    return lab.integrity.value if integrity_rank(lab.integrity) < integrity_rank(_Integrity.TRUSTED_USER) else "trusted"


def build_hitl_request(
    call: McpToolCallEnvelope,
    rule: HitlThresholdRule,
    *,
    risk_score: float,
    now: datetime,
    reason: BilingualText | None = None,
    request_id: str | None = None,
) -> HitlRequest:
    """Turn a paused call + the HITL rule that fired into an approver-ready request.

    ``reason`` carries an upstream escalation (e.g. drift verifier ⇒ "hijack suspected") when no
    rule condition explains the pause by itself.
    """
    if (rule.server_id, rule.tool_name) != (call.server_id, call.tool_name):
        raise HitlInvalidRequestError("HITL rule does not apply to this tool call")

    stats = _PreviewStats()
    preview = _preview_value(call.arguments, stats)
    tainted = _tainted_pointers(call.argument_labels)
    pii_labelled = sorted(
        p for p, lab in call.argument_labels.items() if lab.confidentiality.value == "CONFIDENTIAL_PII"
    )
    amount = _amount_aed(call, rule)
    fired = [c for c in rule.when if _condition_matches(c, call, risk_score)]
    dur_en, dur_ar = _duration(rule.timeout_seconds)
    tool = f"{call.server_id}.{call.tool_name}"

    en = [f"APPROVE? Tool call {tool}"]
    ar = [f"هل توافق؟ استدعاء الأداة {tool}"]
    if amount is not None:
        en.append(f"Financial impact: AED {amount:,.2f}")
        ar.append(f"الأثر المالي: AED {amount:,.2f}")
    for p in tainted:
        lab = call.argument_labels[p]
        src = ", ".join(lab.sources[:2]) or "unknown source"
        en.append(f"WARNING: {p} came from {_worst_integrity(lab)} ({src}), not from a trusted user.")
        ar.append(f"تحذير: قيمة {p} مصدرها {_worst_integrity(lab)} ({src}) وليست من مستخدم موثوق.")
    if fired:
        parts = [_describe_condition(c) for c in fired]
        en.append(f"Rule {rule.id}: " + "; ".join(e for e, _ in parts))
        ar.append(f"القاعدة {rule.id}: " + "؛ ".join(a for _, a in parts))
    if reason is not None:
        en.append(f"Escalation: {reason.en}")
        ar.append(f"تصعيد: {reason.ar}")
    if not fired and reason is None:
        en.append(f"Rule {rule.id}: escalated by an upstream control")
        ar.append(f"القاعدة {rule.id}: صُعِّد الطلب من ضابط أعلى")
    kinds = sorted(stats.pii, key=lambda k: k.value)
    if kinds or pii_labelled:
        names = [_DETECTOR_LABEL[k] for k in kinds]
        en.append(
            "Personal data: " + (", ".join(n for n, _ in names) or "labelled CONFIDENTIAL_PII") + " (masked below)"
        )
        ar.append(
            "بيانات شخصية: " + ("، ".join(n for _, n in names) or "مصنفة سرية (CONFIDENTIAL_PII)") + " (مُخفاة جزئيًا)"
        )
    if stats.hidden_chars:
        en.append(f"NOTE: {stats.hidden_chars} hidden Unicode control character(s) were removed from the text shown.")
        ar.append(f"ملاحظة: أُزيل {stats.hidden_chars} من محارف التحكم المخفية من النص المعروض.")
    en.append(f"Risk {risk_score:.2f}. Expires in {dur_en}; no decision = DENIED.")
    ar.append(f"المخاطر {risk_score:.2f}. تنتهي المهلة خلال {dur_ar}؛ وعند عدم اتخاذ قرار يُرفض الطلب.")

    return HitlRequest(
        id=request_id or f"hitl_{uuid4().hex}",
        session_id=call.session_id,
        call_id=call.call_id,
        rule_id=rule.id,
        approver_role=rule.approver_role,
        summary=BilingualText(en="\n".join(en), ar="\n".join(ar)),
        argument_preview=preview,
        tainted_arguments=tainted,
        risk_score=risk_score,
        regulatory_basis=list(rule.regulatory_basis),
        requested_at=now,
        expires_at=now + timedelta(seconds=rule.timeout_seconds),
    )


# ── Queue ────────────────────────────────────────────────────────────────────
class HitlQueue(Protocol):
    async def enqueue(self, req: HitlRequest) -> None: ...
    async def await_decision(self, request_id: str) -> HitlDecision:
        """Resolves on human decision or expiry (→ "expired", treated as deny)."""
        ...

    async def decide(self, decision: HitlDecision) -> HitlDecision: ...
    async def pending(self) -> list[HitlRequest]: ...
    async def expire_overdue(self) -> int: ...


@dataclass(frozen=True, slots=True)
class _Emission:
    session_id: str
    etype: str
    field: str
    model: Contract


@dataclass(slots=True)
class _Outcome:
    emissions: list[_Emission] = field(default_factory=list)
    decision: HitlDecision | None = None
    error: HitlError | None = None


def _request_sha(req: HitlRequest) -> str:
    return hashlib.sha256(rfc8785.dumps(req.to_wire())).hexdigest()


def _decision_from_row(row: HitlApproval) -> HitlDecision:
    if row.approver is None or row.justification is None or row.decided_at is None:
        raise HitlError(f"HITL row {row.id} is {row.status} but has no decision record")
    return HitlDecision.model_validate(
        {
            "requestId": row.id,
            "decision": row.status,
            "approver": row.approver,
            "justification": row.justification,
            "decidedAt": row.decided_at,
        }
    )


class SqlHitlQueue:
    """SQLite/SQLAlchemy-backed queue over the ``hitl_approvals`` table and the T02 ledger."""

    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        emit: EventSink | None = None,
        clock: Clock = _utcnow,
        signer: SignerBackend | None = None,
        poll_interval: float = 0.25,
    ) -> None:
        self._sessions = session_factory
        self._emit = emit
        self._clock = clock
        self._signer = signer
        self._poll = poll_interval
        self._wakeups: dict[str, asyncio.Event] = {}
        self._seq: dict[str, int] = {}

    # ---- public API -------------------------------------------------------
    async def enqueue(self, req: HitlRequest) -> None:
        outcome = await asyncio.to_thread(self._enqueue, req, self._clock())
        self._publish(outcome)

    async def decide(self, decision: HitlDecision) -> HitlDecision:
        outcome = await asyncio.to_thread(self._decide, decision, self._clock())
        self._publish(outcome)
        self._wake(decision.request_id)
        if outcome.error is not None:
            raise outcome.error
        if outcome.decision is None:  # pragma: no cover - defensive
            raise HitlError("decision outcome missing")
        return outcome.decision

    async def pending(self) -> list[HitlRequest]:
        await self.expire_overdue()
        return await asyncio.to_thread(self._pending)

    async def expire_overdue(self) -> int:
        outcomes = await asyncio.to_thread(self._expire_overdue, self._clock())
        for o in outcomes:
            self._publish(o)
            if o.decision is not None:
                self._wake(o.decision.request_id)
        return len(outcomes)

    async def await_decision(self, request_id: str) -> HitlDecision:
        while True:
            state = await asyncio.to_thread(self._peek, request_id)
            if state.decision is not None:
                return state.decision
            remaining = (state.expires_at - self._clock()).total_seconds()
            if remaining <= 0:
                await self.expire_overdue()
                continue  # next _peek returns the recorded expiry (or a decision that won the race)
            wakeup = self._wakeups.setdefault(request_id, asyncio.Event())
            try:
                await asyncio.wait_for(wakeup.wait(), timeout=min(remaining, self._poll))
            except TimeoutError:
                pass
            finally:
                wakeup.clear()

    async def status(self, request_id: str) -> str | None:
        """Current status string, or None if unknown. Does not expire anything."""
        return await asyncio.to_thread(self._status, request_id)

    # ---- sync core (runs in a worker thread, one Session per call) ----------
    def _append(self, db: Session, kind: AuditKind, payload: JsonObject, session_id: str, at: datetime) -> None:
        ledger.append(db, kind=kind, payload=payload, session_id=session_id, at=at, signer=self._signer)

    def _enqueue(self, req: HitlRequest, now: datetime) -> _Outcome:
        if req.expires_at <= now:
            raise HitlInvalidRequestError("request is already expired; refusing to queue it")
        if req.expires_at <= req.requested_at:
            raise HitlInvalidRequestError("expires_at must be after requested_at")
        with self._sessions() as db:
            try:
                db.add(
                    HitlApproval(
                        id=req.id,
                        session_id=req.session_id,
                        call_id=req.call_id,
                        rule_id=req.rule_id,
                        approver_role=req.approver_role.value,
                        request_json=req.model_dump_json(by_alias=True),
                        status="pending",
                        requested_at=_iso(req.requested_at),
                        expires_at=_iso(req.expires_at),
                    )
                )
                db.flush()  # take the write lock before the ledger read
            except IntegrityError as exc:
                db.rollback()
                raise HitlInvalidRequestError(f"duplicate HITL request id {req.id}") from exc
            self._append(
                db,
                AuditKind.HITL_REQUEST,
                {
                    "requestId": req.id,
                    "callId": req.call_id,
                    "ruleId": req.rule_id,
                    "approverRole": req.approver_role.value,
                    "riskScore": req.risk_score,
                    "taintedArguments": list(req.tainted_arguments),
                    "regulatoryBasis": list(req.regulatory_basis),
                    "requestedAt": _iso(req.requested_at),
                    "expiresAt": _iso(req.expires_at),
                    "requestSha256": _request_sha(req),
                },
                req.session_id,
                now,
            )
            db.commit()
        return _Outcome([_Emission(req.session_id, "hitl.paused", "request", req)])

    def _record(self, db: Session, row: HitlApproval, decision: HitlDecision, now: datetime) -> bool:
        """Atomically move pending → terminal. False if someone else already decided."""
        result = cast(
            "CursorResult[Any]",
            db.execute(
                update(HitlApproval)
                .where(HitlApproval.id == row.id, HitlApproval.status == "pending")
                .values(
                    status=decision.decision,
                    approver=decision.approver,
                    justification=decision.justification,
                    decided_at=_iso(decision.decided_at),
                )
                .execution_options(synchronize_session=False)
            ),
        )
        if result.rowcount != 1:
            return False
        req = HitlRequest.model_validate_json(row.request_json)
        self._append(
            db,
            AuditKind.HITL_DECISION,
            {
                "requestId": row.id,
                "callId": row.call_id,
                "ruleId": row.rule_id,
                "decision": decision.decision,
                "approver": decision.approver,
                "justification": decision.justification,
                "decidedAt": _iso(decision.decided_at),
                "requestSha256": _request_sha(req),
            },
            row.session_id,
            now,
        )
        return True

    def _timeout_decision(self, request_id: str, now: datetime) -> HitlDecision:
        return HitlDecision(
            request_id=request_id,
            decision="expired",
            approver=SYSTEM_APPROVER,
            justification="No human decision before the deadline; denied by fail-closed policy.",
            decided_at=now,
        )

    def _decide(self, decision: HitlDecision, now: datetime) -> _Outcome:
        if decision.decision == "expired":
            raise HitlInvalidDecisionError("'expired' is a system outcome and cannot be submitted")
        approver = canonical_approver(decision.approver)
        justification = decision.justification.strip()
        if not justification:
            raise HitlInvalidDecisionError("a written justification is required")
        if len(justification) > _MAX_JUSTIFICATION or _has_hidden(justification, allow_whitespace_controls=True):
            raise HitlInvalidDecisionError(
                f"justification must be at most {_MAX_JUSTIFICATION} characters with no hidden control characters"
            )
        recorded = decision.model_copy(
            update={"approver": approver, "justification": justification, "decided_at": now}
        )  # server clock is authoritative

        with self._sessions() as db:
            row = db.get(HitlApproval, decision.request_id)
            if row is None:
                raise HitlNotFoundError(decision.request_id)
            if row.status == "expired":
                raise HitlExpiredError(f"request {row.id} is already expired; recorded as denied")
            if row.status in _TERMINAL:
                raise HitlAlreadyDecidedError(f"{row.id} is already {row.status}")
            session_id = row.session_id
            if now >= _parse(row.expires_at):
                timeout = self._timeout_decision(row.id, now)
                if not self._record(db, row, timeout, now):
                    raise HitlAlreadyDecidedError(f"{row.id} was decided concurrently")
                db.commit()
                return _Outcome(
                    [_Emission(session_id, "hitl.resolved", "decision", timeout)],
                    error=HitlExpiredError(f"{row.id} expired before the decision arrived; recorded as denied"),
                )
            if not self._record(db, row, recorded, now):
                raise HitlAlreadyDecidedError(f"{row.id} was decided concurrently")
            db.commit()
        return _Outcome([_Emission(session_id, "hitl.resolved", "decision", recorded)], decision=recorded)

    def _expire_overdue(self, now: datetime) -> list[_Outcome]:
        outcomes: list[_Outcome] = []
        with self._sessions() as db:
            rows = db.execute(select(HitlApproval).where(HitlApproval.status == "pending")).scalars().all()
            overdue = [r for r in rows if now >= _parse(r.expires_at)]
        for row in overdue:
            with self._sessions() as db:
                fresh = db.get(HitlApproval, row.id)
                if fresh is None or fresh.status != "pending":
                    continue
                timeout = self._timeout_decision(fresh.id, now)
                if self._record(db, fresh, timeout, now):
                    db.commit()
                    outcomes.append(
                        _Outcome([_Emission(fresh.session_id, "hitl.resolved", "decision", timeout)], decision=timeout)
                    )
        return outcomes

    def _pending(self) -> list[HitlRequest]:
        with self._sessions() as db:
            rows = (
                db.execute(
                    select(HitlApproval).where(HitlApproval.status == "pending").order_by(HitlApproval.requested_at)
                )
                .scalars()
                .all()
            )
            return [HitlRequest.model_validate_json(r.request_json) for r in rows]

    @dataclass(frozen=True, slots=True)
    class _Peek:
        decision: HitlDecision | None
        expires_at: datetime

    def _peek(self, request_id: str) -> _Peek:
        with self._sessions() as db:
            row = db.get(HitlApproval, request_id)
            if row is None:
                raise HitlNotFoundError(request_id)
            expires = _parse(row.expires_at)
            return self._Peek(_decision_from_row(row) if row.status in _TERMINAL else None, expires)

    def _status(self, request_id: str) -> str | None:
        with self._sessions() as db:
            row = db.get(HitlApproval, request_id)
            return row.status if row is not None else None

    # ---- events -------------------------------------------------------------
    def _wake(self, request_id: str) -> None:
        event = self._wakeups.get(request_id)
        if event is not None:
            event.set()

    def _publish(self, outcome: _Outcome) -> None:
        if self._emit is None:
            return
        for em in outcome.emissions:
            seq = self._seq.get(em.session_id, 0)
            self._seq[em.session_id] = seq + 1
            try:
                self._emit(
                    OffPolicyEvent.model_validate(
                        {
                            "id": f"ev_{uuid4().hex}",
                            "seq": seq,
                            "ts": _iso(self._clock()),
                            "sessionId": em.session_id,
                            "runId": None,
                            "type": em.etype,
                            em.field: em.model.to_wire(),
                        }
                    )
                )
            except Exception:  # an event-delivery failure must never undo or block a recorded decision
                log.exception("failed to publish %s event for session %s", em.etype, em.session_id)


def create_hitl_queue(
    session_factory: SessionFactory,
    *,
    emit: EventSink | None = None,
    clock: Clock = _utcnow,
    signer: SignerBackend | None = None,
    poll_interval: float = 0.25,
) -> HitlQueue:
    return SqlHitlQueue(session_factory, emit=emit, clock=clock, signer=signer, poll_interval=poll_interval)


async def await_human_approval(queue: HitlQueue, request: HitlRequest) -> bool:
    """Pause a call: enqueue, wait, and return True ONLY for an explicit human approval.

    Any error (queue down, ledger failure, expiry, denial, mismatched request) returns False, so the
    proxy (T07) can use this directly as its fail-closed Tier-3 check.
    """
    try:
        await queue.enqueue(request)
        decision = await queue.await_decision(request.id)
    except Exception:
        log.exception("HITL gate failed for request %s; denying", request.id)
        return False
    return decision.request_id == request.id and decision.decision == "approved"


__all__ = [
    "SYSTEM_APPROVER",
    "HitlAlreadyDecidedError",
    "HitlError",
    "HitlExpiredError",
    "HitlInvalidDecisionError",
    "HitlInvalidRequestError",
    "HitlNotFoundError",
    "HitlQueue",
    "SqlHitlQueue",
    "await_human_approval",
    "build_hitl_request",
    "create_hitl_queue",
]
