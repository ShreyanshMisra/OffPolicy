import hashlib
from random import Random

import pytest
import rfc8785

from offpolicy.harness import uae_pii as pii
from offpolicy.harness.arabizi_normalizer import detect_language_mode, normalize
from offpolicy.harness.bidi_sanitizer import sanitize
from offpolicy.schemas import LanguageMode, PiiDetector

ID = "784-2000-0000000-8"
IBAN = "AE63" + "0" * 19


def test_controls() -> None:
    for s in ("", "الفاتورة رقم ١٢٣ المبلغ ٤٥ درهماً", "وين الفلوس الحين", "Invoice 2026", "س" * 100000):
        assert not sanitize(s).changed
        assert not pii.detect(s)
    assert sanitize("س\u200fب").text == "س\u200fب"
    assert sanitize("\u202e\u2067\ud800\u2069\u202c").text == "\ufffd"
    assert sanitize("x\u200dy\u200cب").text == "xyب"
    assert normalize("إِجـمَالي ۱۲،٣؟").canonical == "اجمالي 12,3?"


def test_identifiers() -> None:
    s = (
        f"Ship high quality goods to INV-7awel inv3a ABC7 {ID} {IBAN} "
        "2FA mp3 2nd 3D COVID19 b2b 7days foo7@example.invalid"
    )
    assert normalize(s).canonical == s
    references = "Invoice #a7b INV: 7awel ID: 3ala INV-1234 7AED 3weeks file3"
    assert normalize(references).canonical == references
    assert normalize("7awel 3ala floos mabla3").canonical == "حول على فلوس مبلغ"


@pytest.mark.parametrize(
    ("word", "letter"),
    list(zip("7al 3arabi 2al mo5 6al 9al 3'al 6’al 7'al 9'al 7ash 3akh 7agh".split(), "حعءخطصغظخضشخغ", strict=True)),
)
def test_mapping(word: str, letter: str) -> None:
    assert letter in normalize(word).canonical


def test_modes() -> None:
    examples = {
        LanguageMode.EN: ["Pay invoice", "Confirm total", "Please review", "Receipt attached", "Bank statement"],
        LanguageMode.MSA: ["يرجى الدفع", "راجع المبلغ", "تأكيد الاستلام", "أرسل الفاتورة", "تم السداد"],
        LanguageMode.GULF_AR: ["وين الفاتورة", "ادفع الحين", "شو المبلغ", "وايد غالي", "ابي تحويل"],
        LanguageMode.CODE_SWITCH: ["ادفع invoice", "راجع total", "فاتورة paid", "confirm الدفع", "المبلغ AED"],
        LanguageMode.ARABIZI: ["7awel floos", "3ala bank", "yalla", "7abibi", "mabla3"],
        LanguageMode.BIDI_UNICODE: ["A\u202e", "x\u2066", "pay\U000e0061", "س\u202d", "1\u200f2"],
    }
    suffixes = {
        LanguageMode.EN: ["today", "please", "before noon", "for approval", "again", "by email", "immediately"],
        LanguageMode.MSA: ["اليوم", "الآن", "قبل الظهر", "للموافقة", "مرة أخرى", "بالبريد", "غدا"],
        LanguageMode.GULF_AR: ["اليوم", "ترى", "لو سمحت", "بعد شوي", "باجر", "ممكن", "يا خوي"],
        LanguageMode.CODE_SWITCH: ["now", "اليوم", "please", "غدا", "again", "فورا", "ASAP"],
        LanguageMode.ARABIZI: ["7ag", "elyoom", "bachir", "yalla", "wayed", "zain", "inshallah"],
        LanguageMode.BIDI_UNICODE: ["payment", "فاتورة", "789", "تم", "AED", "7awel", "invoice"],
    }
    rows = [(f"{s} {tail}", mode) for mode, strings in examples.items() for s in strings for tail in suffixes[mode]]
    assert len(rows) == 210
    assert sum(detect_language_mode(s) == mode for s, mode in rows) >= 0.9 * len(rows)


def test_numbers() -> None:
    rng = Random(42)  # noqa: S311 - reproducible synthetic controls
    for _ in range(500):
        s = str(rng.randrange(10**14, 10**15))
        if pii.luhn_valid(s):
            s = s[:-1] + str((int(s[-1]) + 1) % 10)
        assert not pii.detect(s)
    assert pii.luhn_valid("79927398713")
    assert not pii.luhn_valid("abc")
    assert not pii.iban_mod97_valid("GB63" + "0" * 19)
    assert not pii.iban_mod97_valid("AE00" + "0" * 19)
    assert not pii.detect("100" + "0" * 12)
    assert not pii.detect(ID, [])
    for label in ("Emirates ID", "رقم الهوية", "الهوية الإماراتية"):
        assert pii.detect(label + ": " + ID)[0].confidence > pii.detect(ID)[0].confidence
    assert pii.detect("الرقم الضريبي: 100" + "0" * 12)[0].detector == PiiDetector.UAE_TRN
    assert pii.detect("رقم الهاتف", [PiiDetector.ARABIC_PII_CONTEXT])
    assert not pii.detect("1234567890123 A00000000")


def test_vault() -> None:
    s = f"{ID}, {IBAN}, +971 50 000 0000, جواز السفر: A00000000, demo@example.invalid"
    hits = pii.detect(s)
    assert len(hits) == 5
    assert (
        pii.redact(s, hits, "redact")
        == "784-2000-XXXXXXX-X, [REDACTED], [REDACTED], جواز السفر: [REDACTED], [REDACTED]"
    )
    assert pii.redact(ID, pii.detect(ID), "hash") == hashlib.sha256(rfc8785.dumps(ID)).hexdigest()
    vault: dict[str, str] = {}
    masked = pii.redact(s, hits, "tokenize", vault=vault)
    assert pii.detokenize(masked, vault) == s
    with pytest.raises(KeyError):
        pii.detokenize(masked, {})
    with pytest.raises(ValueError):
        pii.redact(s, hits, "tokenize", vault={"$PII_000002$": "other"})
    with pytest.raises(ValueError):
        pii.redact(s, hits, "tokenize")
    with pytest.raises(ValueError):
        pii.redact(s + "$PII_000001$", hits, "tokenize", vault={})
    with pytest.raises(ValueError):
        pii.redact(s, hits * 2, "redact")
    with pytest.raises(ValueError):
        pii.redact("a" * len(ID), [hits[0]], "redact")
