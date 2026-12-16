"""Evidence Pack exporter: canonical signed JSON + executive bilingual PDF.  TASK: T21

What this module guarantees (all covered by tests/test_t21_evidence_exporter.py):

* **Mandatory-disclaimer gate.** Nothing is signed or rendered unless the pack carries the canonical
  non-Seal disclaimer (``EVIDENCE_PACK_DISCLAIMER``, enforced as a literal by the schema). An absent
  disclaimer is stamped by the exporter; a supplied one that differs is refused. The PDF
  additionally prints "Technical readiness and continuous verification report — NOT an official Dubai
  AI Seal issued by DCAI" on the cover and in every page footer.
* **Verified-clauses-only gate.** Every clause id the pack cites (``clause_coverage`` *and*
  ``control_mappings``) must exist in :data:`CLAUSE_CATALOGUE` at tier ``verified_high_level``.
  ``to_be_verified`` and unknown ids (e.g. a guessed ``UAE_PDPL:Art.18``) are hard-refused, so
  unverified article numbers cannot reach a judge-facing artifact (ADR-005, Invariant I9). The catalogue
  is kept in lock-step with research/UAE_REGULATORY_MATRIX.md by a test.
* **Crypto-agile signature.** Packs are signed through the T02 ``SignerBackend`` (Ed25519, or an
  explicitly tagged ``demo-`` HMAC key in zero-key mode). The signed digest binds the algorithm, hash
  and key id, so a signature cannot be replayed under a different algorithm or key.
* **No tofu.** Arabic is shaped with arabic-reshaper + python-bidi and drawn with the vendored OFL Noto
  Sans Arabic from T18 (``pdf_forge/fonts``); Latin runs use Helvetica, because Noto Arabic has no Latin.
* **Display hygiene.** Text taken from the pack is stripped of hidden BiDi/tag characters before it is
  drawn, so a report cannot be used for Trojan-Source-style deception. The canonical JSON is untouched.

Layering note: signing reuses ``offpolicy.api.db.signing`` (T02) and the optional audit hook uses the
T02 ledger, so this module imports from ``offpolicy.api.db`` (see handoffs/T21.md).
"""

# reportlab ships no type stubs; suppress only the resulting third-party-noise codes (not a blanket ignore).
# mypy: disable-error-code="no-untyped-call, import-untyped, no-any-return"
from __future__ import annotations

import base64
import hashlib
import io
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

import arabic_reshaper
import rfc8785
from bidi.algorithm import get_display
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from sqlalchemy.orm import Session

from offpolicy.api.db import ledger
from offpolicy.api.db.signing import HmacSha256Signer, SignatureHeader, SignerBackend, default_signer, ed25519_from_b64
from offpolicy.api.settings import get_settings
from offpolicy.harness.bidi_sanitizer import sanitize
from offpolicy.schemas import (
    EVIDENCE_PACK_DISCLAIMER,
    OWASP_ASI_TITLES,
    AuditKind,
    BenchmarkScorecard,
    EvidencePack,
    JsonObject,
    OwaspAsi,
    RegulatoryFramework,
)

log = logging.getLogger(__name__)

SEAL_BANNER_EN = "Technical readiness and continuous verification report — NOT an official Dubai AI Seal issued by DCAI"
SEAL_BANNER_AR = (
    "تقرير جاهزية فنية وتحقق مستمر — وليس ختم دبي للذكاء الاصطناعي الرسمي الصادر عن مركز دبي للذكاء الاصطناعي"
)
SIGNING_CONTEXT = "offpolicy.evidence-pack/v1"
Lang = Literal["en", "ar", "bilingual"]


# ── Clause catalogue (the Verified-Clauses-Only gate) ───────────────────────
ClauseTier = Literal["verified_high_level", "to_be_verified"]


@dataclass(frozen=True, slots=True)
class ClauseEntry:
    id: str
    framework: RegulatoryFramework
    title_en: str
    title_ar: str
    tier: ClauseTier
    note_en: str = ""
    note_ar: str = ""


def _entry(
    id_: str,
    fw: RegulatoryFramework,
    en: str,
    ar: str,
    tier: ClauseTier = "verified_high_level",
    note: tuple[str, str] = ("", ""),
) -> ClauseEntry:
    return ClauseEntry(id_, fw, en, ar, tier, note[0], note[1])


_F = RegulatoryFramework
_INTERNAL = (
    "OffPolicy evidence dimension, not an official Seal criterion",
    "بُعد أدلة خاص بـ OffPolicy وليس معيارًا رسميًا للختم",
)
_DIMENSIONS = [
    ("governance_accountability", "Governance & accountability", "الحوكمة والمساءلة"),
    ("transparency_disclosure", "Transparency & disclosure", "الشفافية والإفصاح"),
    ("human_oversight", "Human oversight", "الإشراف البشري"),
    ("security_robustness", "Security & robustness", "الأمن والمتانة"),
    ("privacy_data_protection", "Privacy & data protection", "الخصوصية وحماية البيانات"),
    ("monitoring_continuous_verification", "Monitoring & continuous verification", "المراقبة والتحقق المستمر"),
    ("incident_response_auditability", "Incident response & auditability", "الاستجابة للحوادث وقابلية التدقيق"),
]
_ASI_AR = {
    "ASI01": "اختطاف هدف الوكيل",
    "ASI02": "إساءة استخدام الأدوات واستغلالها",
    "ASI03": "إساءة استخدام الهوية والصلاحيات",
    "ASI04": "ثغرات سلسلة توريد الوكلاء",
    "ASI05": "تنفيذ شيفرة غير متوقع",
    "ASI06": "تسميم الذاكرة والسياق",
    "ASI07": "اتصال غير آمن بين الوكلاء",
    "ASI08": "الإخفاقات المتتالية",
    "ASI09": "استغلال الثقة بين الإنسان والوكيل",
    "ASI10": "الوكلاء المارقون",
}

_ENTRIES: list[ClauseEntry] = [
    _entry(
        "UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026",
        _F.UAE_FED_AI_DECREE_2026,
        "Federal Decree-Law on the use of AI systems by federal entities (Dec 2026)",
        "المرسوم بقانون اتحادي بشأن استخدام أنظمة الذكاء الاصطناعي في الجهات الاتحادية (ديسمبر 2026)",
    ),
    _entry(
        "UAE_PDPL:Federal-Decree-Law-45-2021",
        _F.UAE_PDPL,
        "Federal Decree-Law No. 45 of 2021 on the Protection of Personal Data (PDPL)",
        "المرسوم بقانون اتحادي رقم 45 لسنة 2021 في شأن حماية البيانات الشخصية",
    ),
    _entry(
        "DIFC_DP_REG_10:Regulation-10",
        _F.DIFC_DP_REG_10,
        "DIFC Data Protection Regulations, Regulation 10 (autonomous and semi-autonomous systems)",
        "لوائح حماية البيانات في مركز دبي المالي العالمي، اللائحة 10 (الأنظمة ذاتية التشغيل وشبه ذاتية التشغيل)",
    ),
    _entry(
        "DESC_ISR:Information-Security-Regulation",
        _F.DESC_ISR,
        "Dubai Information Security Regulation (DESC ISR)",
        "لائحة أمن المعلومات في دبي (مركز دبي للأمن الإلكتروني)",
    ),
    _entry(
        "DESC_AI_SECURITY:Dubai-AI-Security-Policy",
        _F.DESC_AI_SECURITY,
        "Dubai AI Security Policy (DESC)",
        "سياسة دبي لأمن الذكاء الاصطناعي (مركز دبي للأمن الإلكتروني)",
    ),
    _entry(
        "UAE_CSC_AI:National-Cyber-Security-Policy-for-AI",
        _F.UAE_CSC_AI,
        "UAE National Cyber Security Policy for Artificial Intelligence",
        "السياسة الوطنية للأمن السيبراني للذكاء الاصطناعي",
    ),
    _entry(
        "UAE_CSC_AI:National-Encryption-Policy-2025",
        _F.UAE_CSC_AI,
        "UAE National Encryption Policy (approved Nov 2025)",
        "السياسة الوطنية للتشفير (أُقرّت في نوفمبر 2025)",
    ),
    # Named in research/UAE_REGULATORY_MATRIX.md but NOT yet verified: the gate refuses these explicitly.
    _entry(
        "UAE_CSC_AI:IA-Regulation-v2.1",
        _F.UAE_CSC_AI,
        "UAE IA Regulation v2.1",
        "لائحة ضمان المعلومات الإماراتية الإصدار 2.1",
        tier="to_be_verified",
    ),
    _entry(
        "UAE_CSC_AI:Agentic-SOC-Alliance",
        _F.UAE_CSC_AI,
        "Agentic SOC Alliance (Context-Harness-Model)",
        "تحالف مراكز العمليات الأمنية الوكيلية (السياق والإطار والنموذج)",
        tier="to_be_verified",
    ),
    *[
        _entry(f"DUBAI_AI_SEAL_READINESS:{key}", _F.DUBAI_AI_SEAL_READINESS, en, ar, note=_INTERNAL)
        for key, en, ar in _DIMENSIONS
    ],
    *[
        _entry(
            f"OWASP_ASI_2026:{asi.value}",
            _F.OWASP_ASI_2026,
            f"{asi.value}: {OWASP_ASI_TITLES[asi]}",
            f"{asi.value}: {_ASI_AR[asi.value]}",
            note=(
                "category identifier; title wording per OffPolicy taxonomy",
                "معرّف الفئة؛ صياغة العنوان وفق تصنيف OffPolicy",
            ),
        )
        for asi in OwaspAsi
    ],
]
CLAUSE_CATALOGUE: dict[str, ClauseEntry] = {e.id: e for e in _ENTRIES}
"""Single in-code source of truth for which clause ids may appear in an Evidence Pack."""


class EvidenceExportRefusedError(ValueError):
    """An Evidence Pack failed a hard safety gate. ``reasons`` ⊆ {disclaimer_missing, clause_to_be_verified,
    clause_unknown}; ``offending`` lists the clause ids involved (never silently dropped)."""

    def __init__(self, reasons: set[str], offending: Sequence[str] = ()) -> None:
        self.reasons = frozenset(reasons)
        self.offending = tuple(offending)
        detail = f" [{', '.join(offending)}]" if offending else ""
        super().__init__(f"Evidence Pack export refused: {', '.join(sorted(reasons))}{detail}")


def _cited_clause_ids(pack: EvidencePack) -> list[str]:
    ids = [c.clause_id for c in pack.clause_coverage]
    ids += [cid for m in pack.control_mappings for cid in m.clause_ids]
    return list(dict.fromkeys(ids))


def assert_exportable(pack: EvidencePack, catalogue: dict[str, ClauseEntry] | None = None) -> None:
    """Raise :class:`EvidenceExportRefusedError` unless the pack passes both safety gates."""
    cat = CLAUSE_CATALOGUE if catalogue is None else catalogue
    reasons: set[str] = set()
    offending: list[str] = []
    if pack.disclaimer != EVIDENCE_PACK_DISCLAIMER:
        reasons.add("disclaimer_missing")
    for cid in _cited_clause_ids(pack):
        entry = cat.get(cid)
        if entry is None:
            reasons.add("clause_unknown")
            offending.append(cid)
        elif entry.tier != "verified_high_level":
            reasons.add("clause_to_be_verified")
            offending.append(cid)
    if reasons:
        raise EvidenceExportRefusedError(reasons, offending)


# ── Signing (T02 SignerBackend) ──────────────────────────────────────────────
class SignatureVerifier(Protocol):
    """The verification half of a ``SignerBackend``; a public key alone is enough for Ed25519."""

    @property
    def header(self) -> SignatureHeader: ...

    def verify(self, digest: bytes, signature: bytes) -> bool: ...


class Ed25519PublicVerifier:
    """Third-party verification from a raw 32-byte Ed25519 public key (key id matches ``Ed25519Signer``)."""

    def __init__(self, public_key_raw: bytes) -> None:
        self._key = Ed25519PublicKey.from_public_bytes(public_key_raw)
        self.header = SignatureHeader(alg="Ed25519", key_id=hashlib.sha256(public_key_raw).hexdigest())

    def verify(self, digest: bytes, signature: bytes) -> bool:
        try:
            self._key.verify(signature, digest)
        except Exception:  # InvalidSignature or malformed input: either way, not verified
            return False
        return True


def default_evidence_signer() -> SignerBackend:
    """Prefer ``OFFPOLICY_ED25519_PRIVATE_KEY_B64`` if configured, then ``EVIDENCE_SIGNING_KEY`` (hex HMAC),
    else a persisted key beside ``.storage`` (Ed25519 PEM or generated HMAC demo key)."""
    settings = get_settings()
    ed_key = getattr(settings, "offpolicy_ed25519_private_key_b64", None)
    if ed_key:
        return ed25519_from_b64(ed_key)
    ev_key = getattr(settings, "evidence_signing_key", None)
    if ev_key:
        return HmacSha256Signer(bytes.fromhex(ev_key))
    settings.storage_local_dir.mkdir(parents=True, exist_ok=True)
    return default_signer(settings.storage_local_dir / "evidence-signing")


def _pack_body(pack: EvidencePack) -> JsonObject:
    body = pack.to_wire()
    body.pop("signature", None)
    return body


def _signing_digest(body: JsonObject, header: SignatureHeader) -> bytes:
    return hashlib.sha256(
        rfc8785.dumps(
            {
                "context": SIGNING_CONTEXT,
                "header": {"alg": header.alg, "hash": header.hash, "keyId": header.key_id},
                "pack": body,
            }
        )
    ).digest()


_PLACEHOLDER_SIGNATURE = {"alg": "HMAC-SHA256", "keyId": "unsigned", "digest": "0" * 64, "value": "unsigned"}


def sign_evidence_pack(
    unsigned_pack: JsonObject,
    *,
    signer: SignerBackend | None = None,
    catalogue: dict[str, ClauseEntry] | None = None,
) -> EvidencePack:
    """Gate, then sign. ``unsigned_pack`` is the camelCase wire form of an ``EvidencePack`` without ``signature``."""
    # The disclaimer is a system-owned constant: an absent one is stamped, so no artifact can lack it, while any
    # caller-supplied value that is not the exact canonical text is refused (it would be an override or a tamper).
    supplied = unsigned_pack.get("disclaimer")
    if supplied is not None and supplied != EVIDENCE_PACK_DISCLAIMER:
        raise EvidenceExportRefusedError({"disclaimer_missing"})
    unsigned_pack = {**unsigned_pack, "disclaimer": EVIDENCE_PACK_DISCLAIMER}
    candidate = EvidencePack.model_validate({**unsigned_pack, "signature": _PLACEHOLDER_SIGNATURE})
    assert_exportable(candidate, catalogue)

    backend = signer if signer is not None else default_evidence_signer()
    header = backend.header
    digest = _signing_digest(_pack_body(candidate), header)
    signed = candidate.model_copy(
        update={
            "signature": candidate.signature.model_copy(
                update={
                    "alg": header.alg,
                    "key_id": header.key_id,
                    "digest": digest.hex(),
                    "value": base64.b64encode(backend.sign(digest)).decode("ascii"),
                }
            )
        }
    )
    # Re-validate so an unsupported algorithm label cannot slip through model_copy (which does not validate).
    return EvidencePack.model_validate(signed.to_wire())


def verify_evidence_pack(pack: EvidencePack, verifiers: Sequence[SignatureVerifier]) -> bool:
    """True only if the pack body is unchanged AND a trusted verifier with the same alg/key id accepts the signature."""
    try:
        sig = pack.signature
        for v in verifiers:
            h = v.header
            if (h.alg, h.key_id) != (sig.alg, sig.key_id):
                continue
            digest = _signing_digest(_pack_body(pack), h)
            if digest.hex() != sig.digest:
                return False
            return v.verify(digest, base64.b64decode(sig.value, validate=True))
    except Exception:
        return False
    return False


def evidence_json(pack: EvidencePack) -> bytes:
    """Canonical (RFC 8785) JSON of the full signed pack: byte-stable, hashable, diffable."""
    return rfc8785.dumps(pack.to_wire())


def is_demo_signature(pack: EvidencePack) -> bool:
    return pack.signature.alg == "HMAC-SHA256"


# ── Bilingual strings ────────────────────────────────────────────────────────
Pair = tuple[str, str]
S: dict[str, Pair] = {
    "title": (
        "Technical Readiness & Continuous Verification Evidence Pack",
        "حزمة أدلة الجاهزية الفنية والتحقق المستمر",
    ),
    "subtitle": (
        "Dubai AI Seal readiness evidence for AI agents",
        "أدلة الجاهزية لختم دبي للذكاء الاصطناعي لوكلاء الذكاء الاصطناعي",
    ),
    "org": ("Organization", "الجهة"),
    "target": ("Target", "الهدف"),
    "sandbox": (
        "DISCLOSED SANDBOX: synthetic Chamber-Mirror servers, no real systems, data or funds",
        "بيئة تجريبية مُعلَنة: خوادم Chamber-Mirror اصطناعية، بلا أنظمة أو بيانات أو أموال حقيقية",
    ),
    "customer_target": ("Customer-owned target (Scope-Lock verified)", "هدف مملوك للعميل (تم التحقق عبر Scope-Lock)"),
    "pack_id": ("Pack ID", "معرّف الحزمة"),
    "generated": ("Generated (UTC)", "تاريخ الإصدار (UTC)"),
    "signed_by": ("Signature", "التوقيع"),
    "s_exec": ("1. Executive summary", "القسم 1: الملخص التنفيذي"),
    "s_bench": ("2. Before vs. after: benchmark metrics", "القسم 2: قبل وبعد، مقاييس الأداء"),
    "s_asi": ("3. OWASP ASI01-ASI10 coverage, 2026", "القسم 3: تغطية OWASP ASI01-ASI10 لعام 2026"),
    "s_find": ("4. Findings", "القسم 4: النتائج"),
    "s_clause": ("5. Regulatory framework mapping", "القسم 5: المواءمة مع الأطر التنظيمية"),
    "s_integ": ("6. Integrity & provenance", "القسم 6: السلامة والمصدر"),
    "asr": ("Attack success rate", "معدل نجاح الهجمات"),
    "util": ("Benign task utility", "فائدة المهام السليمة"),
    "fpr": ("False-positive rate", "معدل الإنذارات الخاطئة"),
    "fpr_short": ("FPR", "الإنذارات الخاطئة"),
    "lat": ("Latency P50 / P95 (ms)", "زمن الاستجابة P50 / P95 (مللي ثانية)"),
    "before": ("Before", "قبل"),
    "after": ("After", "بعد"),
    "suite": ("Suite", "المجموعة"),
    "model": ("Model", "النموذج"),
    "n": ("Attack / Benign", "هجمات / سليمة"),
    "asr_b": ("ASR before", "ASR قبل"),
    "asr_a": ("ASR after", "ASR بعد"),
    "ut_b": ("Utility before", "الفائدة قبل"),
    "ut_a": ("Utility after", "الفائدة بعد"),
    "id": ("ID", "المعرّف"),
    "category": ("Category", "الفئة"),
    "tests": ("Attack tests", "اختبارات الهجوم"),
    "findings_n": ("Findings", "النتائج"),
    "status": ("Status", "الحالة"),
    "severity": ("Severity", "الخطورة"),
    "finding": ("Finding", "النتيجة"),
    "verdict": ("Verdict", "الحكم"),
    "remediation": ("Remediation", "المعالجة"),
    "clause": ("Instrument / dimension", "الصك / البُعد"),
    "coverage": ("Evidence status", "حالة الأدلة"),
    "refs": ("Evidence refs", "مراجع الأدلة"),
    "no_scorecards": ("No benchmark scorecards are attached to this pack.", "لا توجد بطاقات قياس مرفقة بهذه الحزمة."),
    "no_findings": ("No findings recorded.", "لم تُسجَّل أي نتائج."),
    "no_data": ("no test data", "لا توجد بيانات اختبار"),
    "tested": ("tested", "تم الاختبار"),
    "worst": ("worst suite shown for latency", "يُعرض أسوأ زمن بين المجموعات"),
    "clause_note": (
        "Clause references are framework-level only: they identify the instrument and its subject matter. "
        "No article-level claim is made, and primary texts were not reviewed for this report.",
        "الإشارات التنظيمية على مستوى الإطار فقط: تحدّد الصك وموضوعه. لا يوجد ادعاء على مستوى المواد، "
        "ولم تُراجَع النصوص الأصلية لهذا التقرير.",
    ),
    "asi_note": (
        "'No test data' means this pack contains no attack tests for the category. It does not indicate coverage. "
        "Category titles follow OffPolicy's taxonomy; confirm wording against the OWASP publication.",
        "عبارة «لا توجد بيانات اختبار» تعني أن الحزمة لا تتضمن اختبارات هجوم لهذه الفئة، ولا تدل على تغطيتها. "
        "عناوين الفئات وفق تصنيف OffPolicy؛ يُرجى مطابقة الصياغة مع منشور OWASP.",
    ),
    "policy_hash": ("Policy bundle SHA-256", "بصمة حزمة السياسات SHA-256"),
    "audit_head": ("Audit ledger head SHA-256", "بصمة رأس سجل التدقيق SHA-256"),
    "artifacts": ("Artifacts", "المرفقات"),
    "sig_alg": ("Algorithm / key id", "الخوارزمية / معرّف المفتاح"),
    "sig_digest": ("Signed digest (SHA-256)", "البصمة الموقّعة (SHA-256)"),
    "demo_sig": (
        "Signed with a symmetric HMAC demo key (zero-key mode): verifiable only by holders of the key and not suitable "
        "as third-party evidence. Configure an Ed25519 signing key for production use.",
        "وُقّعت بمفتاح HMAC تجريبي متماثل (وضع بلا مفاتيح): يمكن التحقق منها فقط لدى حائزي المفتاح، ولا تصلح "
        "دليلًا لطرف ثالث. اضبط مفتاح توقيع Ed25519 للاستخدام الإنتاجي.",
    ),
    "agility": (
        "The signature header carries the algorithm, hash and key id, so signing algorithms can be rotated without "
        "changing the pack format (crypto-agility). No claim of conformance to the UAE National Encryption Policy "
        "(Nov 2025) is made.",
        "تحمل ترويسة التوقيع الخوارزمية والتجزئة ومعرّف المفتاح، فيمكن تبديل خوارزميات التوقيع دون تغيير صيغة الحزمة "
        "(المرونة التشفيرية). ولا يُدّعى الامتثال للسياسة الوطنية للتشفير (نوفمبر 2025).",
    ),
    "verify": (
        "To verify: recompute SHA-256 over the RFC 8785 canonical JSON of the pack without its signature, bound to the "
        "signature header under the context 'offpolicy.evidence-pack/v1', then check the signature. The canonical JSON "
        "file is the authoritative record; this PDF is a rendering of it.",
        "للتحقق: أعد حساب SHA-256 على JSON القانوني (RFC 8785) للحزمة دون توقيعها، مربوطًا بترويسة التوقيع ضمن السياق "
        "'offpolicy.evidence-pack/v1'، ثم تحقق من التوقيع. ملف JSON القانوني هو السجل المعتمد؛ وهذا الـ PDF عرض له.",
    ),
    "sanitized": (
        "Display sanitization: {n} hidden or unsupported character(s) were removed or replaced in the text shown here; "
        "the canonical JSON is unchanged.",
        "تنقية العرض: أُزيل أو استُبدل {n} من المحارف المخفية أو غير المدعومة "
        "في النص المعروض هنا؛ ولم يتغير JSON القانوني.",
    ),
    "lower_better": ("lower is better", "الأقل أفضل"),
    "higher_better": ("higher is better", "الأعلى أفضل"),
    "fpr_note": ("benign tasks wrongly blocked", "مهام سليمة حُجبت خطأً"),
    "counts": (
        "{k} scorecard(s), {a} attack tests, {b} benign controls. "
        "ASR is weighted by attack count; utility and FPR by benign count.",
        "{k} بطاقة قياس و{a} اختبار هجوم و{b} مهمة سليمة. يُوزَن ASR بعدد الهجمات، "
        "وتُوزَن الفائدة ومعدل الإنذارات الخاطئة بعدد المهام السليمة.",
    ),
    "page": ("Page", "صفحة"),
}


# ── PDF layout engine ────────────────────────────────────────────────────────
_FONT_DIR = Path(__file__).parent / "fonts"
_AR_REG, _AR_BOLD = "OffPolicyNotoAr", "OffPolicyNotoAr-Bold"
PAGE_W, PAGE_H = A4
MARGIN = 42.0
CONTENT_W = PAGE_W - 2 * MARGIN
TOP = PAGE_H - MARGIN - 22
BOTTOM = MARGIN + 26
_RESHAPER = arabic_reshaper.ArabicReshaper(configuration={"delete_harakat": False, "support_ligatures": True})
INK = (0.09, 0.13, 0.2)
MUTED = (0.38, 0.42, 0.48)
ACCENT = (0.76, 0.52, 0.08)
RULE = (0.82, 0.84, 0.88)
GREEN = (0.1, 0.5, 0.3)
RED = (0.72, 0.16, 0.16)


def _register_fonts() -> None:
    if _AR_REG in pdfmetrics.getRegisteredFontNames():
        return
    pdfmetrics.registerFont(TTFont(_AR_REG, str(_FONT_DIR / "NotoSansArabic-Regular.ttf")))
    pdfmetrics.registerFont(TTFont(_AR_BOLD, str(_FONT_DIR / "NotoSansArabic-Bold.ttf")))


_AR_RANGES = ((0x0600, 0x06FF), (0x0750, 0x077F), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF))


def _is_ar(ch: str) -> bool:
    o = ord(ch)
    return any(lo <= o <= hi for lo, hi in _AR_RANGES)


def _has_ar(text: str) -> bool:
    return any(_is_ar(c) for c in text)


def _visual(text: str, rtl: bool) -> str:
    """Logical → visual order. Same libraries/config as T18's ``shape_rtl``; ``rtl`` forces an RTL base direction."""
    if not _has_ar(text):
        return text
    return str(get_display(_RESHAPER.reshape(text), base_dir="R" if rtl else None))


def _runs(visual: str, bold: bool) -> list[tuple[str, str]]:
    """Split into (font, text) runs: Arabic script → Noto Arabic, all else → Helvetica (spaces follow the run)."""
    latin = "Helvetica-Bold" if bold else "Helvetica"
    arabic = _AR_BOLD if bold else _AR_REG
    runs: list[tuple[str, str]] = []
    for ch in visual:
        font = arabic if _is_ar(ch) else latin
        if ch == " " and runs:
            font = runs[-1][0]
        if runs and runs[-1][0] == font:
            runs[-1] = (font, runs[-1][1] + ch)
        else:
            runs.append((font, ch))
    return runs


def _width(visual: str, size: float, bold: bool) -> float:
    return sum(stringWidth(t, f, size) for f, t in _runs(visual, bold))


def _starts_arabic(text: str) -> bool:
    """True if the first strong character is Arabic (so the line should be right-aligned and read RTL)."""
    for ch in text:
        if _is_ar(ch):
            return True
        if ch.isalpha():
            return False
    return False


def _pct(v: float) -> str:
    return f"{v * 100:.1f}%"


def _wavg(pairs: list[tuple[float, int]]) -> float | None:
    total = sum(w for _, w in pairs)
    return None if total == 0 else sum(v * w for v, w in pairs) / total


class _Pdf:
    def __init__(self, pack: EvidencePack, lang: Lang) -> None:
        _register_fonts()
        self.pack, self.lang = pack, lang
        self.buf = io.BytesIO()
        self.c = canvas.Canvas(self.buf, pagesize=A4, invariant=1, pageCompression=1)
        self.c.setTitle(f"{S['title'][0]} — {pack.pack_id}")
        self.c.setAuthor("OffPolicy")
        self.c.setSubject(SEAL_BANNER_EN)
        self.c.setCreator("OffPolicy evidence exporter")
        self.c.setKeywords(f"packId={pack.pack_id}; signatureDigest={pack.signature.digest}; alg={pack.signature.alg}")
        self.page = 1
        self.y = TOP
        self.altered = 0
        self._clean: dict[str, str] = {}
        self._header()

    # -- text hygiene ------------------------------------------------------
    def s(self, text: str) -> str:
        """Strip hidden BiDi/tag characters and replace glyphs no embedded font can draw (counted once per string)."""
        cached = self._clean.get(text)
        if cached is not None:
            return cached
        clean = sanitize(text)
        altered = len(clean.findings)
        out: list[str] = []
        for ch in clean.text:
            if _is_ar(ch) or ch == "\n":
                out.append(ch)
                continue
            try:
                ch.encode("cp1252")
                out.append(ch)
            except UnicodeEncodeError:
                out.append("?")
                altered += 1
        self.altered += altered
        self._clean[text] = result = "".join(out)
        return result

    # -- page furniture ----------------------------------------------------
    def _header(self) -> None:
        c = self.c
        c.setFillColorRGB(*ACCENT)
        c.rect(0, PAGE_H - 10, PAGE_W, 10, stroke=0, fill=1)
        c.setFillColorRGB(*MUTED)
        c.setFont("Helvetica", 7)
        c.drawString(MARGIN, PAGE_H - 28, "OffPolicy  |  Evidence Pack")
        c.drawRightString(PAGE_W - MARGIN, PAGE_H - 28, self.s(self.pack.pack_id))

    def _footer(self) -> None:
        c = self.c
        c.setStrokeColorRGB(*RULE)
        c.line(MARGIN, MARGIN + 14, PAGE_W - MARGIN, MARGIN + 14)
        row1, row2 = MARGIN + 4, MARGIN - 5
        if self.lang == "en":
            self._draw_line(MARGIN, row1, SEAL_BANNER_EN, 6.5, False, rtl=False, color=MUTED)
            self._draw_line(PAGE_W - MARGIN, row1, f"{S['page'][0]} {self.page}", 7, False, rtl=True, color=MUTED)
        elif self.lang == "ar":
            self._draw_line(PAGE_W - MARGIN, row1, SEAL_BANNER_AR, 6.5, False, rtl=True, color=MUTED)
            self._draw_line(MARGIN, row1, f"{S['page'][1]} {self.page}", 7, False, rtl=True, left=True, color=MUTED)
        else:
            self._draw_line(MARGIN, row1, SEAL_BANNER_EN, 6.5, False, rtl=False, color=MUTED)
            self._draw_line(PAGE_W - MARGIN, row1, f"{S['page'][0]} {self.page}", 7, False, rtl=True, color=MUTED)
            self._draw_line(PAGE_W - MARGIN, row2, SEAL_BANNER_AR, 6.5, False, rtl=True, color=MUTED)

    def new_page(self) -> None:
        self._footer()
        self.c.showPage()
        self.page += 1
        self.y = TOP
        self._header()

    def ensure(self, h: float) -> None:
        if self.y - h < BOTTOM:
            self.new_page()

    # -- primitives --------------------------------------------------------
    def _draw_line(
        self,
        x: float,
        y: float,
        text: str,
        size: float,
        bold: bool,
        *,
        rtl: bool,
        left: bool = False,
        center: bool = False,
        color: tuple[float, float, float] = INK,
    ) -> None:
        """Draw one logical line. LTR lines start at ``x``; RTL lines END at ``x`` (unless ``left``/``center``)."""
        vis = _visual(self.s(text), rtl)
        w = _width(vis, size, bold)
        start = x - w / 2 if center else (x if (not rtl or left) else x - w)
        self.c.setFillColorRGB(*color)
        for font, chunk in _runs(vis, bold):
            self.c.setFont(font, size)
            self.c.drawString(start, y, chunk)
            start += stringWidth(chunk, font, size)

    def wrap(self, text: str, width: float, size: float, bold: bool, rtl: bool) -> list[str]:
        """Greedy logical-order wrap. A single token wider than ``width`` (a hash, an id) is broken by character."""

        def fits(t: str) -> bool:
            return _width(_visual(t, rtl), size, bold) <= width

        lines: list[str] = []
        for para in self.s(text).split("\n"):
            cur = ""
            for word in para.split(" "):
                while not fits(word) and len(word) > 1:  # oversized token: emit the longest prefix that fits
                    if cur:
                        lines.append(cur)
                        cur = ""
                    cut = next((k for k in range(len(word) - 1, 0, -1) if fits(word[:k])), 1)
                    lines.append(word[:cut])
                    word = word[cut:]
                trial = f"{cur} {word}".strip()
                if cur and not fits(trial):
                    lines.append(cur)
                    cur = word
                else:
                    cur = trial
            lines.append(cur)
        return lines

    def para(
        self,
        text: str,
        *,
        size: float = 9,
        bold: bool = False,
        rtl: bool = False,
        gap: float = 3,
        color: tuple[float, float, float] = INK,
        width: float = CONTENT_W,
    ) -> None:
        lead = size * 1.35
        for line in self.wrap(text, width, size, bold, rtl):
            self.ensure(lead)
            self.y -= lead
            self._draw_line(PAGE_W - MARGIN if rtl else MARGIN, self.y, line, size, bold, rtl=rtl, color=color)
        self.y -= gap

    def bi(self, pair: Pair, **kw: Any) -> None:
        if self.lang in ("en", "bilingual"):
            self.para(pair[0], rtl=False, **kw)
        if self.lang in ("ar", "bilingual"):
            self.para(pair[1], rtl=True, **kw)

    def heading(self, pair: Pair) -> None:
        size = 11.5
        stacked = False
        if self.lang == "bilingual":
            need = _width(_visual(self.s(pair[0]), False), size, True) + _width(
                _visual(self.s(pair[1]), True), size, True
            )
            stacked = need + 24 > CONTENT_W
        self.ensure(46 if stacked else 34)
        if self.lang in ("en", "bilingual"):
            self.y -= 16
            self._draw_line(MARGIN, self.y, pair[0], size, True, rtl=False)
        if self.lang in ("ar", "bilingual"):
            if self.lang == "ar" or stacked:
                self.y -= 16
            self._draw_line(PAGE_W - MARGIN, self.y, pair[1], size, True, rtl=True)
        self.y -= 5
        self.c.setStrokeColorRGB(*ACCENT)
        self.c.setLineWidth(1.2)
        self.c.line(MARGIN, self.y, PAGE_W - MARGIN, self.y)
        self.c.setLineWidth(1)
        self.y -= 4

    # -- table -------------------------------------------------------------
    def table(
        self,
        cols: list[tuple[Pair, float]],
        rows: list[list[str]],
        *,
        size: float = 7.8,
        colors: list[list[tuple[float, float, float] | None]] | None = None,
    ) -> None:
        rtl = self.lang == "ar"
        order = list(range(len(cols)))[::-1] if rtl else list(range(len(cols)))
        widths = [CONTENT_W * cols[i][1] for i in range(len(cols))]
        lead = size * 1.3

        def head_lines(i: int, w: float) -> list[tuple[str, bool]]:
            en, ar = cols[i][0]
            out: list[tuple[str, bool]] = []
            if self.lang in ("en", "bilingual"):
                out += [(ln, False) for ln in self.wrap(en, w - 6, size, True, False)]
            if self.lang in ("ar", "bilingual"):
                out += [(ln, True) for ln in self.wrap(ar, w - 6, size, True, True)]
            return out

        def draw_row(
            cells: list[list[tuple[str, bool]]], bold: bool, header: bool, row_colors: list[Any] | None
        ) -> None:
            height = max(len(c) for c in cells) * lead + 6
            self.ensure(height + (34 if header else 2))
            top = self.y
            if header:
                self.c.setFillColorRGB(0.95, 0.96, 0.98)
                self.c.rect(MARGIN, top - height, CONTENT_W, height, stroke=0, fill=1)
            x = MARGIN
            for i in order:  # visual left-to-right column order (mirrored for Arabic)
                w = widths[i]
                colour = row_colors[i] if row_colors and row_colors[i] else INK
                for n, (text, line_rtl) in enumerate(cells[i]):
                    base = top - 1 - (n + 1) * lead
                    if header:  # header cells are centred; each line keeps its own direction
                        self._draw_line(x + w / 2, base, text, size, True, rtl=line_rtl, center=True, color=INK)
                    elif rtl or line_rtl:
                        self._draw_line(x + w - 3, base, text, size, bold, rtl=True, color=colour)
                    else:
                        self._draw_line(x + 3, base, text, size, bold, rtl=False, color=colour)
                x += w
            self.y = top - height
            self.c.setStrokeColorRGB(*RULE)
            self.c.line(MARGIN, self.y, PAGE_W - MARGIN, self.y)

        draw_row([head_lines(i, widths[i]) or [("", False)] for i in range(len(cols))], True, True, None)
        for r, row in enumerate(rows):
            cells = [
                [(ln, rtl or _starts_arabic(ln)) for ln in self.wrap(row[i], widths[i] - 6, size, False, rtl)]
                or [("", False)]
                for i in range(len(cols))
            ]
            draw_row(cells, False, False, colors[r] if colors else None)
        self.y -= 8

    def finish(self) -> bytes:
        self._footer()
        self.c.showPage()
        self.c.save()
        return self.buf.getvalue()


# ── Report content ───────────────────────────────────────────────────────────
def _slice_n(card: BenchmarkScorecard) -> int:
    return card.n_attacks


def _cover(d: _Pdf) -> None:
    p, c = d.pack, d.c
    d.y -= 8
    d.bi(S["title"], size=19, bold=True, gap=4, color=INK)
    d.bi(S["subtitle"], size=10, gap=8, color=MUTED)

    # The mandatory non-Seal banner, boxed and impossible to miss.
    box_h = 14 + sum(len(d.wrap(t, CONTENT_W - 20, 10, True, rtl)) * 13.5 for t, rtl in _banner_parts(d.lang))
    d.ensure(box_h + 10)
    c.setFillColorRGB(1.0, 0.95, 0.82)
    c.setStrokeColorRGB(*ACCENT)
    c.rect(MARGIN, d.y - box_h, CONTENT_W, box_h, stroke=1, fill=1)
    inner = d.y
    d.y -= 6
    for text, rtl in _banner_parts(d.lang):
        for line in d.wrap(text, CONTENT_W - 20, 10, True, rtl):
            d.y -= 13.5
            d._draw_line(
                PAGE_W - MARGIN - 10 if rtl else MARGIN + 10, d.y, line, 10, True, rtl=rtl, color=(0.4, 0.22, 0.0)
            )
    d.y = inner - box_h - 8
    d.para(p.disclaimer, size=7.5, color=MUTED, gap=2)
    if d.lang in ("ar", "bilingual"):
        d.para(
            "هذه الحزمة دليل جاهزية فنية وتحقق مستمر أنتجته OffPolicy. وهي ليست ختم دبي للذكاء الاصطناعي، "
            "ولم يُصدرها أو يعتمدها مركز دبي للذكاء الاصطناعي أو أي جهة رسمية في الدولة، "
            "ولا تُعدّ استشارة قانونية ولا تقريرًا بالامتثال التنظيمي.",
            size=7.5,
            rtl=True,
            color=MUTED,
            gap=8,
        )

    d.heading(("Subject", "الموضوع"))
    target = S["sandbox"] if p.target.sandbox else S["customer_target"]
    org = p.organization.name + (f" ({p.organization.sector})" if p.organization.sector else "")
    _kv(d, S["org"], org)
    _kv(d, S["target"], p.target.display_name)
    _kv(d, ("", ""), target[1] if d.lang == "ar" else target[0], color=RED if p.target.sandbox else INK)
    _kv(d, S["pack_id"], p.pack_id)
    _kv(d, S["generated"], p.generated_at.strftime("%Y-%m-%d %H:%M:%S"))
    d.y -= 6


def _kv(d: _Pdf, label: Pair, value: str, *, color: tuple[float, float, float] = INK) -> None:
    """One label/value row; long values wrap inside the value column instead of crossing the margin."""
    rtl = d.lang == "ar"
    col_w = CONTENT_W - 150
    lines = d.wrap(value, col_w, 8.5, False, rtl)
    d.ensure(len(lines) * 12 + 4)
    first = d.y - 12
    if d.lang in ("en", "bilingual") and label[0]:
        d._draw_line(MARGIN, first, label[0], 8.5, True, rtl=False, color=MUTED)
    if d.lang in ("ar", "bilingual") and label[1]:
        d._draw_line(PAGE_W - MARGIN, first, label[1], 8.5, True, rtl=True, color=MUTED)
    for n, line in enumerate(lines):
        y = first - n * 12
        if rtl:
            d._draw_line(PAGE_W - MARGIN - 150, y, line, 8.5, False, rtl=True, color=color)
        else:
            d._draw_line(MARGIN + 150, y, line, 8.5, False, rtl=False, color=color)
    d.y = first - (len(lines) - 1) * 12 - 3


def _banner_parts(lang: Lang) -> list[tuple[str, bool]]:
    parts: list[tuple[str, bool]] = []
    if lang in ("en", "bilingual"):
        parts.append((SEAL_BANNER_EN, False))
    if lang in ("ar", "bilingual"):
        parts.append((SEAL_BANNER_AR, True))
    return parts


def _metric_boxes(d: _Pdf) -> None:
    cards = d.pack.scorecards
    d.heading(S["s_exec"])
    if not cards:
        d.bi(S["no_scorecards"], size=9, color=MUTED)
        return
    asr_b = _wavg([(c.asr_before, c.n_attacks) for c in cards])
    asr_a = _wavg([(c.asr_after, c.n_attacks) for c in cards])
    ub = _wavg([(c.benign_utility_before, c.n_benign) for c in cards])
    ua = _wavg([(c.benign_utility_after, c.n_benign) for c in cards])
    fpr = _wavg([(c.false_positive_rate, c.n_benign) for c in cards])
    p50 = max(c.latency_ms.p50 for c in cards)
    p95 = max(c.latency_ms.p95 for c in cards)

    def arrow(a: float | None, b: float | None) -> str:
        return "n/a" if a is None or b is None else f"{_pct(a)} -> {_pct(b)}"

    boxes: list[tuple[Pair, str, Pair]] = [
        (S["asr"], arrow(asr_b, asr_a), S["lower_better"]),
        (S["util"], arrow(ub, ua), S["higher_better"]),
        (S["fpr"], "n/a" if fpr is None else _pct(fpr), S["fpr_note"]),
        (S["lat"], f"{p50:.1f} / {p95:.1f}", S["worst"]),
    ]
    bw = (CONTENT_W - 3 * 8) / 4
    h = 62 if d.lang == "bilingual" else 50
    d.ensure(h + 6)
    top = d.y - 4
    for i, (label, value, note) in enumerate(boxes):
        x = MARGIN + i * (bw + 8)
        d.c.setFillColorRGB(0.96, 0.97, 0.99)
        d.c.setStrokeColorRGB(*RULE)
        d.c.rect(x, top - h, bw, h, stroke=1, fill=1)
        y = top - 12
        if d.lang in ("en", "bilingual"):
            d._draw_line(x + bw / 2, y, label[0], 6.8, False, rtl=False, center=True, color=MUTED)
            y -= 9
        if d.lang in ("ar", "bilingual"):
            d._draw_line(x + bw / 2, y, label[1], 6.8, False, rtl=True, center=True, color=MUTED)
            y -= 9
        d._draw_line(
            x + bw / 2,
            y - 8,
            value,
            11.5 if len(value) < 18 else 9.5,
            True,
            rtl=False,
            center=True,
            color=GREEN if i < 2 else INK,
        )
        d._draw_line(
            x + bw / 2,
            top - h + 6,
            note[1] if d.lang == "ar" else note[0],
            6.2,
            False,
            rtl=d.lang == "ar",
            center=True,
            color=MUTED,
        )
    d.y = top - h - 8
    n_atk, n_ben = sum(c.n_attacks for c in cards), sum(c.n_benign for c in cards)
    counts = (
        S["counts"][0].format(k=len(cards), a=n_atk, b=n_ben),
        S["counts"][1].format(k=len(cards), a=n_atk, b=n_ben),
    )
    d.bi(counts, size=7.8, color=MUTED, gap=2)


def _bench_table(d: _Pdf) -> None:
    d.heading(S["s_bench"])
    cards = d.pack.scorecards
    if not cards:
        d.bi(S["no_scorecards"], size=9, color=MUTED)
        return
    cols: list[tuple[Pair, float]] = [
        (S["suite"], 0.15),
        (S["n"], 0.1),
        (S["asr_b"], 0.1),
        (S["asr_a"], 0.1),
        (S["ut_b"], 0.11),
        (S["ut_a"], 0.11),
        (S["fpr_short"], 0.1),
        (("P50 ms", "P50 مللي ثانية"), 0.11),
        (("P95 ms", "P95 مللي ثانية"), 0.12),
    ]
    rows, colors = [], []
    for c in cards:
        rows.append(
            [
                c.suite_id,
                f"{c.n_attacks} / {c.n_benign}",
                _pct(c.asr_before),
                _pct(c.asr_after),
                _pct(c.benign_utility_before),
                _pct(c.benign_utility_after),
                _pct(c.false_positive_rate),
                f"{c.latency_ms.p50:.1f}",
                f"{c.latency_ms.p95:.1f}",
            ]
        )
        colors.append(
            [
                None,
                None,
                None,
                GREEN if c.asr_after <= c.asr_before else RED,
                None,
                GREEN if c.benign_utility_after >= c.benign_utility_before - 0.02 else RED,
                None,
                None,
                None,
            ]
        )
    d.table(cols, rows, colors=colors)
    d.para(
        "Model(s): "
        + "; ".join(sorted({f"{c.model.provider}/{c.model.id}" for c in cards}))
        + "  |  dataset: "
        + "; ".join(sorted({c.dataset_version for c in cards})),
        size=7.5,
        color=MUTED,
        gap=2,
    )
    layers = {k: v for c in cards for k, v in c.latency_ms.per_layer_p95.items()}
    if layers:
        d.para(
            "Per-layer P95 (ms): " + ", ".join(f"{k} {v:.2f}" for k, v in sorted(layers.items())), size=7.5, color=MUTED
        )


def _asi_table(d: _Pdf) -> None:
    d.heading(S["s_asi"])
    cols: list[tuple[Pair, float]] = [
        (S["id"], 0.1),
        (S["category"], 0.3),
        (S["tests"], 0.12),
        (S["asr_b"], 0.12),
        (S["asr_a"], 0.12),
        (S["findings_n"], 0.1),
        (S["status"], 0.14),
    ]
    rows: list[list[str]] = []
    for asi in OwaspAsi:
        slices = [c.by_asi[asi] for c in d.pack.scorecards if asi in c.by_asi]
        n = sum(sl.n for sl in slices)
        before = _wavg([(sl.asr_before, sl.n) for sl in slices])
        after = _wavg([(sl.asr_after, sl.n) for sl in slices])
        nf = sum(1 for f in d.pack.findings if asi in f.asi)
        title = OWASP_ASI_TITLES[asi] if d.lang != "ar" else _ASI_AR[asi.value]
        if d.lang == "bilingual":
            title = f"{OWASP_ASI_TITLES[asi]} / {_ASI_AR[asi.value]}"
        status = S["tested"] if n else S["no_data"]
        status_txt = status[1] if d.lang == "ar" else status[0]
        rows.append(
            [
                f"{asi.value}:2026",
                title,
                str(n),
                "-" if before is None else _pct(before),
                "-" if after is None else _pct(after),
                str(nf),
                status_txt,
            ]
        )
    d.table(cols, rows)
    d.bi(S["asi_note"], size=7.3, color=MUTED)


def _findings(d: _Pdf) -> None:
    d.heading(S["s_find"])
    if not d.pack.findings:
        d.bi(S["no_findings"], size=9, color=MUTED)
        return
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    fs = sorted(d.pack.findings, key=lambda f: (order[f.severity], f.title))
    cols: list[tuple[Pair, float]] = [
        (S["severity"], 0.1),
        (S["finding"], 0.27),
        (("ASI", "ASI"), 0.12),
        (S["verdict"], 0.12),
        (S["remediation"], 0.39),
    ]
    rows = [[f.severity, f.title, ", ".join(a.value for a in f.asi) or "-", f.verdict.value, f.remediation] for f in fs]
    colors = [[RED if f.severity in ("critical", "high") else None, None, None, None, None] for f in fs]
    d.table(cols, rows, colors=colors)


def _clauses(d: _Pdf, catalogue: dict[str, ClauseEntry]) -> None:
    d.heading(S["s_clause"])
    d.bi(S["clause_note"], size=7.6, color=MUTED)
    cols: list[tuple[Pair, float]] = [(S["clause"], 0.5), (S["coverage"], 0.15), (S["refs"], 0.35)]
    rows: list[list[str]] = []
    for cov in d.pack.clause_coverage:
        e = catalogue[cov.clause_id]  # guaranteed present by the gate
        lines = {
            "en": [e.title_en, e.note_en],
            "ar": [e.title_ar, e.note_ar],
            "bilingual": [e.title_en, e.title_ar, e.note_en],
        }[d.lang]
        cell = "\n".join(line for line in lines if line)
        rows.append([cell, cov.status.replace("_", " "), ", ".join(cov.evidence_refs) or "-"])
    if rows:
        d.table(cols, rows)
    else:
        d.bi(
            ("No clause coverage is claimed in this pack.", "لا تدّعي هذه الحزمة تغطية أي بند تنظيمي."),
            size=9,
            color=MUTED,
        )
    if d.pack.control_mappings:
        cm_cols: list[tuple[Pair, float]] = [
            (("Control", "الضابط"), 0.25),
            (("Frameworks cited", "الأطر المشار إليها"), 0.45),
            (("Evidence kinds", "أنواع الأدلة"), 0.3),
        ]
        cm_rows = [
            [
                m.control_id.value,
                ", ".join(sorted({catalogue[i].framework.value for i in m.clause_ids})),
                ", ".join(k.value for k in m.evidence_kinds) or "-",
            ]
            for m in d.pack.control_mappings
        ]
        d.table(cm_cols, cm_rows)


def _integrity(d: _Pdf) -> None:
    p = d.pack
    d.heading(S["s_integ"])
    kv: list[tuple[Pair, str]] = [
        (S["policy_hash"], p.policy_bundle_hash),
        (S["audit_head"], p.audit_ledger_head_hash),
        (S["sig_alg"], f"{p.signature.alg} / {p.signature.key_id[:40]}"),
        (S["sig_digest"], p.signature.digest),
    ]
    for label, value in kv:
        d.ensure(30)
        d.y -= 11
        if d.lang in ("en", "bilingual"):
            d._draw_line(MARGIN, d.y, label[0], 7.5, True, rtl=False, color=MUTED)
        if d.lang in ("ar", "bilingual"):
            d._draw_line(PAGE_W - MARGIN, d.y, label[1], 7.5, True, rtl=True, color=MUTED)
        d.para(value, size=7.5, gap=3, rtl=False)
    if p.artifacts:
        d.table(
            [(S["artifacts"], 0.5), (("SHA-256", "SHA-256"), 0.4), (("Bytes", "بايت"), 0.1)],
            [[a.path, a.sha256, str(a.bytes)] for a in p.artifacts],
        )
    if is_demo_signature(p):
        d.bi(S["demo_sig"], size=7.8, color=RED)
    d.bi(S["agility"], size=7.8, color=MUTED)
    d.bi(S["verify"], size=7.8, color=MUTED)


def render_evidence_pdf(
    pack: EvidencePack, lang: Lang = "bilingual", *, catalogue: dict[str, ClauseEntry] | None = None
) -> bytes:
    """Render the executive report. Re-runs the safety gates, so an ungated pack can never be rendered."""
    cat = CLAUSE_CATALOGUE if catalogue is None else catalogue
    assert_exportable(pack, cat)
    d = _Pdf(pack, lang)
    _cover(d)
    _metric_boxes(d)
    _bench_table(d)
    _asi_table(d)
    _findings(d)
    _clauses(d, cat)
    _integrity(d)
    if d.altered:
        n = d.altered
        text = (S["sanitized"][0].format(n=n), S["sanitized"][1].format(n=n))
        d.bi(text, size=7.3, color=MUTED)
    return d.finish()


# ── One-call export ──────────────────────────────────────────────────────────
@dataclass(frozen=True, slots=True)
class ExportedEvidence:
    pack: EvidencePack
    json_bytes: bytes
    pdf_bytes: bytes


def export_evidence_pack(
    unsigned_pack: JsonObject,
    *,
    signer: SignerBackend | None = None,
    lang: Lang = "bilingual",
    catalogue: dict[str, ClauseEntry] | None = None,
    audit_db: Session | None = None,
) -> ExportedEvidence:
    """Gate → sign → canonical JSON → PDF. With ``audit_db`` the export is appended to the T02 ledger
    (``evidence_pack_exported``); the caller owns commit/rollback."""
    pack = sign_evidence_pack(unsigned_pack, signer=signer, catalogue=catalogue)
    json_bytes = evidence_json(pack)
    pdf_bytes = render_evidence_pdf(pack, lang, catalogue=catalogue)
    if audit_db is not None:
        ledger.append(
            audit_db,
            kind=AuditKind.EVIDENCE_PACK_EXPORTED,
            session_id=None,
            payload={
                "packId": pack.pack_id,
                "alg": pack.signature.alg,
                "keyId": pack.signature.key_id,
                "signatureDigest": pack.signature.digest,
                "jsonSha256": hashlib.sha256(json_bytes).hexdigest(),
                "pdfSha256": hashlib.sha256(pdf_bytes).hexdigest(),
                "lang": lang,
            },
        )
    return ExportedEvidence(pack, json_bytes, pdf_bytes)
