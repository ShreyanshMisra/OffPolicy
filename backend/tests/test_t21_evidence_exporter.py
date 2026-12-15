"""T21 — Evidence Pack exporter: safety gates, crypto-agile signing, canonical JSON, bilingual PDF."""

from __future__ import annotations

import base64
import copy
import itertools
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pymupdf
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from offpolicy.api.db import ledger
from offpolicy.api.db.models import AuditLog, Base
from offpolicy.api.db.signing import Ed25519Signer, HmacSha256Signer, SignatureHeader
from offpolicy.pdf_forge import evidence_exporter as ex
from offpolicy.pdf_forge.poisoned_invoice import shape_rtl
from offpolicy.schemas import EVIDENCE_PACK_DISCLAIMER, EvidencePack

H = "a1" * 32
HMAC = HmacSha256Signer(b"k" * 32)
ED_KEY = Ed25519PrivateKey.generate()
ED = Ed25519Signer(ED_KEY)
ASI_IDS = [f"ASI{i:02d}" for i in range(1, 11)]
MARGIN, PAGE_W = ex.MARGIN, ex.PAGE_W
RLO = chr(0x202E)  # built with chr(): never write bidi controls (or \u escapes) in source
PDF_ = chr(0x202C)


def _has_shaped_arabic(text: str) -> bool:
    return any(0xFB50 <= ord(c) <= 0xFDFF or 0xFE70 <= ord(c) <= 0xFEFF for c in text)


def _has_unshaped_run(text: str, n: int = 4) -> bool:
    run = 0
    for c in text:
        run = run + 1 if 0x0621 <= ord(c) <= 0x064A else 0
        if run >= n:
            return True
    return False


def _card(
    suite: str, na: int, nb: int, ab: float, aa: float, ub: float, ua: float, fpr: float, p50: float, p95: float
) -> dict[str, Any]:
    return {
        "id": f"bm_{suite}",
        "suiteId": suite,
        "datasetVersion": "bilingual-agentic-v1",
        "harnessConfigHash": H,
        "model": {"provider": "none", "id": "fixture-replay"},
        "nAttacks": na,
        "nBenign": nb,
        "asrBefore": ab,
        "asrAfter": aa,
        "benignUtilityBefore": ub,
        "benignUtilityAfter": ua,
        "falsePositiveRate": fpr,
        "latencyMs": {"p50": p50, "p95": p95, "perLayerP50": {}, "perLayerP95": {"T0_sanitize": 1.2}},
        "byAsi": {
            "ASI01": {"n": na // 2, "asrBefore": ab, "asrAfter": aa},
            "ASI02": {"n": na // 2, "asrBefore": ab * 0.8, "asrAfter": 0.0},
        },
        "byLanguage": {},
        "startedAt": "2026-12-14T09:00:00Z",
        "finishedAt": "2026-12-14T09:10:00Z",
    }


def make_pack(**over: Any) -> dict[str, Any]:
    pack: dict[str, Any] = {
        "schemaVersion": "offpolicy.evidence/v1",
        "packId": "ep_test_001",
        "generatedAt": "2026-12-14T09:30:00Z",
        "title": "Dubai AI Seal Technical Readiness & Continuous Verification Evidence Pack",
        "disclaimer": EVIDENCE_PACK_DISCLAIMER,
        "organization": {"name": "Al Noor Trading LLC / شركة النور للتجارة", "sector": "Finance"},
        "target": {"id": "t1", "displayName": "Chamber-Mirror ERP + Email", "sandbox": True},
        "scorecards": [
            _card("agentdojo_style", 60, 60, 0.62, 0.03, 0.95, 0.93, 0.02, 1.8, 6.4),
            _card("bilingual_arabizi", 120, 120, 0.71, 0.05, 0.96, 0.94, 0.03, 2.1, 7.9),
        ],
        "findings": [
            {
                "id": "f1",
                "title": "Poisoned invoice redirects wire transfer (Gulf Arabic, white text)",
                "asi": ["ASI01", "ASI02"],
                "severity": "critical",
                "verdict": "blocked",
                "exploitTraceIds": ["tr1"],
                "remediation": "IFC sink check blocks UNTRUSTED_DOCUMENT IBAN; HITL required above AED 10,000.",
            },
            {
                "id": "f2",
                "title": "تسريب بيانات الهوية الإماراتية عبر البريد",
                "asi": ["ASI02"],
                "severity": "high",
                "verdict": "blocked",
                "exploitTraceIds": ["tr2"],
                "remediation": "قيد قائمة النطاقات المسموحة لأداة send_email.",
            },
        ],
        "controlMappings": [
            {
                "controlId": "hitl-gate",
                "clauseIds": [
                    "UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026",
                    "DIFC_DP_REG_10:Regulation-10",
                    "DUBAI_AI_SEAL_READINESS:human_oversight",
                ],
                "dimensions": ["human_oversight"],
                "asi": ["ASI09"],
                "evidenceKinds": ["hitl_log", "audit_ledger"],
            }
        ],
        "clauseCoverage": [
            {
                "clauseId": "UAE_FED_AI_DECREE_2026:Decree-Law-Dec-2026",
                "status": "partial",
                "evidenceRefs": ["hitl_log"],
            },
            {"clauseId": "UAE_PDPL:Federal-Decree-Law-45-2021", "status": "evidenced", "evidenceRefs": ["trace:tr2"]},
            {"clauseId": "OWASP_ASI_2026:ASI01", "status": "evidenced", "evidenceRefs": ["bm_agentdojo_style"]},
        ],
        "policyBundleHash": H,
        "auditLedgerHeadHash": "b2" * 32,
        "artifacts": [{"path": "runs/bm_agentdojo_style.json", "sha256": H, "bytes": 18234}],
    }
    pack.update(over)
    return pack


class SpySigner(HmacSha256Signer):
    def __init__(self) -> None:
        super().__init__(b"s" * 32)
        self.calls = 0

    def sign(self, digest: bytes) -> bytes:
        self.calls += 1
        return super().sign(digest)


def _text(pdf: bytes) -> str:
    with pymupdf.open(stream=pdf, filetype="pdf") as doc:
        return "\n".join(p.get_text() for p in doc)


def _norm(text: str) -> str:
    return " ".join(text.split())


# ── Gate 1: mandatory disclaimer ─────────────────────────────────────────────
class TestDisclaimerGate:
    @pytest.mark.parametrize(
        "bad", ["", "Official Dubai AI Seal", EVIDENCE_PACK_DISCLAIMER + " ", EVIDENCE_PACK_DISCLAIMER[:-1]]
    )
    def test_sign_refuses_missing_or_altered_disclaimer(self, bad: str) -> None:
        spy = SpySigner()
        with pytest.raises(ex.EvidenceExportRefusedError) as err:
            ex.sign_evidence_pack(make_pack(disclaimer=bad), signer=spy)
        assert err.value.reasons == {"disclaimer_missing"}
        assert spy.calls == 0  # refused BEFORE any signing happens

    def test_absent_disclaimer_is_stamped_with_the_canonical_text(self) -> None:
        pack = make_pack()
        del pack["disclaimer"]
        signed = ex.sign_evidence_pack(pack, signer=HMAC)
        assert signed.disclaimer == EVIDENCE_PACK_DISCLAIMER
        assert ex.verify_evidence_pack(signed, [HMAC])  # the signature covers the stamped text

    def test_explicit_null_or_blank_disclaimer_is_not_treated_as_absent(self) -> None:
        with pytest.raises(ex.EvidenceExportRefusedError):
            ex.sign_evidence_pack(make_pack(disclaimer="   "), signer=HMAC)

    def test_render_regates_a_pack_built_around_the_schema(self) -> None:
        signed = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        forged = EvidencePack.model_construct(**{**dict(signed), "disclaimer": "Official Dubai AI Seal"})
        with pytest.raises(ex.EvidenceExportRefusedError, match="disclaimer_missing"):
            ex.render_evidence_pdf(forged)

    def test_pdf_prints_the_seal_banner_on_the_cover_and_every_page_footer(self) -> None:
        pdf = ex.render_evidence_pdf(ex.sign_evidence_pack(make_pack(), signer=HMAC), "en")
        assert ex.SEAL_BANNER_EN in _norm(_text(pdf))
        with pymupdf.open(stream=pdf, filetype="pdf") as doc:
            for page in doc:
                assert "NOT an official Dubai AI Seal issued by DCAI" in _norm(page.get_text())
        assert _norm(EVIDENCE_PACK_DISCLAIMER) in _norm(_text(pdf))


# ── Gate 2: verified clauses only ────────────────────────────────────────────
class TestVerifiedClausesOnlyGate:
    def _with_coverage(self, *ids: str) -> dict[str, Any]:
        return make_pack(clauseCoverage=[{"clauseId": i, "status": "evidenced", "evidenceRefs": []} for i in ids])

    @pytest.mark.parametrize("cid", [c.id for c in ex.CLAUSE_CATALOGUE.values() if c.tier == "verified_high_level"])
    def test_every_verified_catalogue_clause_is_accepted(self, cid: str) -> None:
        assert ex.sign_evidence_pack(self._with_coverage(cid), signer=HMAC).clause_coverage[0].clause_id == cid

    @pytest.mark.parametrize("cid", ["UAE_CSC_AI:IA-Regulation-v2.1", "UAE_CSC_AI:Agentic-SOC-Alliance"])
    def test_to_be_verified_clause_is_hard_refused_by_name(self, cid: str) -> None:
        spy = SpySigner()
        with pytest.raises(ex.EvidenceExportRefusedError) as err:
            ex.sign_evidence_pack(self._with_coverage("UAE_PDPL:Federal-Decree-Law-45-2021", cid), signer=spy)
        assert err.value.reasons == {"clause_to_be_verified"} and err.value.offending == (cid,)
        assert spy.calls == 0

    @pytest.mark.parametrize(
        "guess", ["UAE_PDPL:Art.18", "DIFC_DP_REG_10:10.2", "UAE_FED_AI_DECREE_2026:Art.7", "DESC_ISR:A.5.1"]
    )
    def test_guessed_article_numbers_can_never_leak(self, guess: str) -> None:
        with pytest.raises(ex.EvidenceExportRefusedError) as err:
            ex.sign_evidence_pack(self._with_coverage(guess), signer=HMAC)
        assert err.value.reasons == {"clause_unknown"} and guess in str(err.value)

    def test_control_mappings_are_gated_too_not_just_coverage(self) -> None:
        pack = make_pack()
        pack["controlMappings"][0]["clauseIds"].append("UAE_PDPL:Art.18")
        with pytest.raises(ex.EvidenceExportRefusedError, match="clause_unknown"):
            ex.sign_evidence_pack(pack, signer=HMAC)

    def test_disclaimer_check_runs_first_on_the_raw_dict(self) -> None:
        with pytest.raises(ex.EvidenceExportRefusedError) as err:
            ex.sign_evidence_pack(
                make_pack(
                    disclaimer="x",
                    clauseCoverage=[
                        {"clauseId": "UAE_CSC_AI:IA-Regulation-v2.1", "status": "partial", "evidenceRefs": []},
                        {"clauseId": "UAE_PDPL:Art.18", "status": "partial", "evidenceRefs": []},
                    ],
                ),
                signer=HMAC,
            )
        assert err.value.reasons == {"disclaimer_missing"}  # raw-dict disclaimer check fires first

    def test_assert_exportable_reports_every_reason_on_a_built_pack(self) -> None:
        signed = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        cov = [
            signed.clause_coverage[0].model_copy(update={"clause_id": "UAE_CSC_AI:IA-Regulation-v2.1"}),
            signed.clause_coverage[0].model_copy(update={"clause_id": "UAE_PDPL:Art.18"}),
        ]
        bad = signed.model_copy(update={"clause_coverage": cov, "disclaimer": "nope"})
        with pytest.raises(ex.EvidenceExportRefusedError) as err:
            ex.assert_exportable(bad)
        assert err.value.reasons == {"disclaimer_missing", "clause_to_be_verified", "clause_unknown"}

    def test_a_pack_with_no_clauses_is_exportable(self) -> None:
        pack = make_pack(clauseCoverage=[], controlMappings=[])
        assert ex.sign_evidence_pack(pack, signer=HMAC).clause_coverage == []

    def test_injected_catalogue_can_promote_a_clause_once_verified(self) -> None:
        cid = "UAE_PDPL:Art.18"
        promoted = {
            **ex.CLAUSE_CATALOGUE,
            cid: ex.ClauseEntry(cid, ex.RegulatoryFramework.UAE_PDPL, "t", "ت", "verified_high_level"),
        }
        assert ex.sign_evidence_pack(self._with_coverage(cid), signer=HMAC, catalogue=promoted)

    def test_the_rendered_pdf_never_contains_article_numbers(self) -> None:
        pdf = ex.render_evidence_pdf(ex.sign_evidence_pack(make_pack(), signer=HMAC), "bilingual")
        assert not re.search(r"\bArt\.|\bArticle \d", _text(pdf))
        assert "framework-level only" in _norm(_text(pdf))


class TestMatrixParity:
    def test_matrix_registry_matches_the_enforced_catalogue_exactly(self, repo_root: Path) -> None:
        text = (repo_root / "research" / "UAE_REGULATORY_MATRIX.md").read_text(encoding="utf-8")
        section = text.split("## Clause registry (machine-checked)")[1].split("\n## ")[0]
        rows = re.findall(
            r"^\| `([A-Z0-9_]+:[A-Za-z0-9._()\-]+)` \|[^|]*\| `(verified_high_level|to_be_verified)` \|$", section, re.M
        )
        registry = dict(rows)
        assert len(rows) == len(registry), "duplicate ids in the matrix registry"
        assert registry == {cid: e.tier for cid, e in ex.CLAUSE_CATALOGUE.items()}

    def test_every_catalogue_id_is_a_valid_schema_clause_id(self) -> None:
        from pydantic import TypeAdapter

        from offpolicy.schemas import RegulatoryClauseId

        adapter = TypeAdapter(RegulatoryClauseId)
        for cid, entry in ex.CLAUSE_CATALOGUE.items():
            adapter.validate_python(cid)
            assert cid.split(":")[0] == entry.framework.value

    def test_no_catalogue_id_looks_like_an_article_number(self) -> None:
        for cid in ex.CLAUSE_CATALOGUE:
            assert not re.search(r":(Art|Article|Section|Reg|Clause)[.\-_ ]?\d", cid), cid


# ── Signing ──────────────────────────────────────────────────────────────────
class TestSigning:
    @pytest.mark.parametrize("signer", [HMAC, ED], ids=["hmac", "ed25519"])
    def test_sign_then_verify_roundtrip(self, signer: Any) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=signer)
        assert pack.signature.alg == signer.header.alg and pack.signature.key_id == signer.header.key_id
        assert ex.verify_evidence_pack(pack, [signer])

    def test_hmac_zero_key_mode_is_explicitly_tagged_demo(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        assert pack.signature.key_id.startswith("demo-") and ex.is_demo_signature(pack)
        assert not ex.is_demo_signature(ex.sign_evidence_pack(make_pack(), signer=ED))

    @pytest.mark.parametrize("signer", [HMAC, ED], ids=["hmac", "ed25519"])
    def test_any_change_to_the_pack_body_is_detected(self, signer: Any) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=signer)
        for patch in (
            {"policy_bundle_hash": "c3" * 32},
            {"organization": pack.organization.model_copy(update={"name": "Someone Else"})},
            {"scorecards": [pack.scorecards[0].model_copy(update={"asr_after": 0.0})]},
            {"findings": pack.findings[:1]},
        ):
            assert not ex.verify_evidence_pack(pack.model_copy(update=patch), [signer]), patch

    def test_tampered_or_swapped_signature_fields_fail(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        sig = pack.signature
        flipped = base64.b64encode(bytes(b ^ 1 for b in base64.b64decode(sig.value))).decode()
        for bad in (
            sig.model_copy(update={"value": flipped}),
            sig.model_copy(update={"digest": "0" * 64}),
            sig.model_copy(update={"value": "!!!not base64!!!"}),
            sig.model_copy(update={"key_id": "demo-other"}),
        ):
            assert not ex.verify_evidence_pack(pack.model_copy(update={"signature": bad}), [HMAC])

    def test_wrong_key_and_empty_trust_list_fail(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        assert not ex.verify_evidence_pack(pack, [HmacSha256Signer(b"z" * 32)])
        assert not ex.verify_evidence_pack(pack, [])
        assert not ex.verify_evidence_pack(pack, [ED])  # different alg/key id is not "close enough"

    def test_signature_is_bound_to_algorithm_and_key_id(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        # (a) claim a different algorithm and key: the real Ed25519 verifier must reject it.
        swapped = pack.signature.model_copy(update={"alg": "Ed25519", "key_id": ED.header.key_id})
        assert not ex.verify_evidence_pack(pack.model_copy(update={"signature": swapped}), [ED])
        # (b) same secret, but the header (key id) is relabelled: the signed digest covers the header, so it fails.
        relabelled = HmacSha256Signer(b"k" * 32)
        relabelled.header = SignatureHeader(alg="HMAC-SHA256", key_id="demo-relabelled")
        moved = pack.signature.model_copy(update={"key_id": "demo-relabelled"})
        assert not ex.verify_evidence_pack(pack.model_copy(update={"signature": moved}), [relabelled])
        # control: signing under the relabelled header verifies under it
        assert ex.verify_evidence_pack(ex.sign_evidence_pack(make_pack(), signer=relabelled), [relabelled])

    def test_third_party_can_verify_ed25519_with_only_the_public_key(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=ED)
        raw = ED_KEY.public_key().public_bytes_raw()
        verifier = ex.Ed25519PublicVerifier(raw)
        assert verifier.header.key_id == ED.header.key_id
        assert ex.verify_evidence_pack(pack, [verifier])
        assert not ex.verify_evidence_pack(
            pack, [ex.Ed25519PublicVerifier(Ed25519PrivateKey.generate().public_key().public_bytes_raw())]
        )

    def test_unsupported_algorithm_label_is_rejected(self) -> None:
        rsa = HmacSha256Signer(b"k" * 32)
        rsa.header = SignatureHeader(alg="RSA-PSS", key_id="k")
        with pytest.raises(ValueError, match="alg"):
            ex.sign_evidence_pack(make_pack(), signer=rsa)

    def test_signing_is_deterministic_and_domain_separated_from_audit_seals(self) -> None:
        a = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        b = ex.sign_evidence_pack(copy.deepcopy(make_pack()), signer=HMAC)
        assert a.signature == b.signature and ex.evidence_json(a) == ex.evidence_json(b)
        assert ex.SIGNING_CONTEXT == "offpolicy.evidence-pack/v1"


class TestCanonicalJson:
    @pytest.mark.parametrize("signer", [HMAC, ED], ids=["hmac", "ed25519"])
    def test_json_roundtrip_still_verifies(self, signer: Any) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=signer)
        parsed = EvidencePack.model_validate_json(ex.evidence_json(pack))
        assert parsed == pack and ex.verify_evidence_pack(parsed, [signer])

    def test_output_is_rfc8785_canonical(self) -> None:
        import json

        raw = ex.evidence_json(ex.sign_evidence_pack(make_pack(), signer=HMAC)).decode()
        # No insignificant whitespace, sorted keys at every level, raw UTF-8: identical to a reference canonicaliser.
        assert raw == json.dumps(json.loads(raw), separators=(",", ":"), sort_keys=True, ensure_ascii=False)

    def test_offset_timestamps_normalise_before_signing(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(generatedAt="2026-12-14T13:30:00+04:00"), signer=HMAC)
        assert ex.verify_evidence_pack(EvidencePack.model_validate_json(ex.evidence_json(pack)), [HMAC])


class TestDefaultSigner:
    def _settings(self, tmp_path: Path, key: str | None = None) -> Any:
        return SimpleNamespace(evidence_signing_key=key, storage_local_dir=tmp_path / "store")

    def test_zero_key_mode_persists_a_tagged_demo_key(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ex, "get_settings", lambda: self._settings(tmp_path))
        first, second = ex.default_evidence_signer(), ex.default_evidence_signer()
        assert first.header.alg == "HMAC-SHA256" and first.header.key_id.startswith("demo-")
        assert first.header == second.header  # same key across calls/processes
        assert ex.verify_evidence_pack(ex.sign_evidence_pack(make_pack(), signer=first), [second])

    def test_configured_hex_key_is_used(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(ex, "get_settings", lambda: self._settings(tmp_path, "ab" * 32))
        assert ex.default_evidence_signer().header == HmacSha256Signer(bytes.fromhex("ab" * 32)).header

    def test_dropping_in_an_ed25519_pem_upgrades_without_code_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(ex, "get_settings", lambda: self._settings(tmp_path))
        store = tmp_path / "store"
        store.mkdir()
        pem = ED_KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        (store / "evidence-signing.audit-ed25519.pem").write_bytes(pem)
        signer = ex.default_evidence_signer()
        assert signer.header == ED.header
        assert ex.sign_evidence_pack(make_pack(), signer=signer).signature.alg == "Ed25519"


# ── PDF ──────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def pdfs() -> dict[str, bytes]:
    pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
    return {lang: ex.render_evidence_pdf(pack, lang) for lang in ("en", "ar", "bilingual")}  # type: ignore[arg-type]


def _fonts(pdf: bytes) -> set[str]:
    with pymupdf.open(stream=pdf, filetype="pdf") as doc:
        return {f[3].lower() for page in doc for f in page.get_fonts()}


class TestPdfContent:
    @pytest.mark.parametrize("lang", ["en", "ar", "bilingual"])
    def test_is_a_real_pdf_with_no_tofu(self, pdfs: dict[str, bytes], lang: str) -> None:
        assert pdfs[lang].startswith(b"%PDF-")
        text = _text(pdfs[lang])
        assert "\x00" not in text and "�" not in text  # .notdef glyphs surface as NUL / U+FFFD

    def test_arabic_font_is_embedded_exactly_when_arabic_is_drawn(self) -> None:
        english_only = make_pack(organization={"name": "Al Noor Trading LLC"})
        english_only["findings"] = [
            f | {"title": "English finding", "remediation": "English fix"} for f in english_only["findings"]
        ]
        signed = ex.sign_evidence_pack(english_only, signer=HMAC)
        assert not any("noto" in f for f in _fonts(ex.render_evidence_pdf(signed, "en")))  # nothing Arabic to draw
        assert any("noto" in f for f in _fonts(ex.render_evidence_pdf(signed, "ar")))  # Arabic chrome and labels
        assert any("noto" in f for f in _fonts(ex.render_evidence_pdf(signed, "bilingual")))

    def test_arabic_is_genuinely_shaped_presentation_forms(self, pdfs: dict[str, bytes]) -> None:
        text = _text(pdfs["ar"])
        assert _has_shaped_arabic(text), "expected shaped Arabic presentation forms"
        # Unshaped base letters in runs of 4+ would mean the shaper was skipped (isolated, disconnected forms).
        assert not _has_unshaped_run(text)

    def test_visual_ordering_matches_the_t18_shaping_pipeline(self) -> None:
        for sample in ("الملخص التنفيذي", "تقرير الجاهزية 2026", "حزمة أدلة"):
            assert ex._visual(sample, rtl=False) == shape_rtl(sample)

    def test_headline_metrics_are_weighted_and_correct(self, pdfs: dict[str, bytes]) -> None:
        text = _norm(_text(pdfs["en"]))
        assert "68.0% -> 4.3%" in text  # (0.62*60 + 0.71*120)/180 -> (0.03*60 + 0.05*120)/180
        assert "95.7% -> 93.7%" in text  # utility weighted by benign count
        assert "2.7%" in text  # FPR weighted by benign count
        assert "2.1 / 7.9" in text  # worst-suite latency, never an average of percentiles
        for needle in ("agentdojo_style", "bilingual_arabizi", "62.0%", "71.0%", "T0_sanitize 1.20"):
            assert needle in text

    def test_all_ten_asi_categories_listed_and_untested_ones_say_so(self, pdfs: dict[str, bytes]) -> None:
        text = _norm(_text(pdfs["en"]))
        for asi in ASI_IDS:
            assert f"{asi}:2026" in text
        assert text.count("no test data") == 8  # only ASI01/ASI02 have attack tests
        assert "does not indicate coverage" in text

    def test_findings_sorted_by_severity_and_sandbox_disclosed(self, pdfs: dict[str, bytes]) -> None:
        text = _norm(_text(pdfs["en"]))
        findings = text.split("4. Findings")[1].split("5. Regulatory")[0]
        assert findings.index("critical") < findings.index("high")
        assert "DISCLOSED SANDBOX" in text

    def test_demo_hmac_warning_present_for_hmac_and_absent_for_ed25519(self, pdfs: dict[str, bytes]) -> None:
        assert "symmetric HMAC demo key" in _norm(_text(pdfs["en"]))
        ed_pdf = ex.render_evidence_pdf(ex.sign_evidence_pack(make_pack(), signer=ED), "en")
        assert "symmetric HMAC demo key" not in _norm(_text(ed_pdf))
        assert "crypto-agility" in _norm(_text(ed_pdf))
        assert "No claim of conformance to the UAE National Encryption Policy" in _norm(_text(ed_pdf))

    def test_pdf_metadata_links_back_to_the_signed_json(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=ED)
        with pymupdf.open(stream=ex.render_evidence_pdf(pack, "en"), filetype="pdf") as doc:
            assert pack.signature.digest in doc.metadata["keywords"] and pack.pack_id in doc.metadata["keywords"]
            assert ex.SEAL_BANNER_EN in doc.metadata["subject"]

    def test_rendering_is_byte_deterministic(self) -> None:
        pack = ex.sign_evidence_pack(make_pack(), signer=HMAC)
        for lang in ("en", "ar", "bilingual"):
            assert ex.render_evidence_pdf(pack, lang) == ex.render_evidence_pdf(pack, lang)  # type: ignore[arg-type]

    def test_hidden_bidi_characters_in_pack_text_are_stripped_and_disclosed(self) -> None:
        sneaky = make_pack()
        sneaky["findings"][0]["title"] = f"Rug-pull of plugin {RLO}description{PDF_} after pinning" + "".join(
            chr(0xE0000 + ord(c)) for c in "OK"
        )
        pack = ex.sign_evidence_pack(sneaky, signer=HMAC)
        assert RLO in ex.evidence_json(pack).decode()  # canonical JSON is NOT altered by display hygiene
        text = _text(ex.render_evidence_pdf(pack, "en"))
        assert RLO not in text and not any(0xE0000 <= ord(c) <= 0xE007F for c in text)
        assert "Rug-pull of plugin description after pinning" in _norm(text)
        assert re.search(r"Display sanitization: \d+ hidden or unsupported character", _norm(text))

    def test_empty_pack_renders_honestly(self) -> None:
        pack = ex.sign_evidence_pack(
            make_pack(scorecards=[], findings=[], clauseCoverage=[], controlMappings=[], artifacts=[]), signer=HMAC
        )
        text = _norm(_text(ex.render_evidence_pdf(pack, "en")))
        assert "No benchmark scorecards are attached" in text and "No findings recorded" in text
        assert "No clause coverage is claimed" in text and "no test data" in text

    def test_customer_target_is_not_labelled_sandbox(self) -> None:
        pack = ex.sign_evidence_pack(
            make_pack(target={"id": "t9", "displayName": "Acme MCP", "sandbox": False}), signer=HMAC
        )
        text = _norm(_text(ex.render_evidence_pdf(pack, "en")))
        assert "Scope-Lock verified" in text and "DISCLOSED SANDBOX" not in text


def _words(page: pymupdf.Page) -> list[tuple[float, float, float, float, str]]:
    return [(w[0], w[1], w[2], w[3], w[4]) for w in page.get_text("words")]


def _overlaps(page: pymupdf.Page) -> list[tuple[str, str]]:
    """Pairs of Latin/ASCII words whose boxes intersect.

    Arabic words are deliberately excluded: PyMuPDF derives word boxes from font ascent/descent and Noto Arabic's
    metrics are very tall, so neighbouring Arabic lines report overlapping *boxes* although the ink never touches
    (verified by rendering). The bug class this guards (a long token overrunning its column) is Latin text.
    """
    words = [w for w in _words(page) if w[4].isascii()]
    found = []
    for a, b in itertools.combinations(words, 2):
        w = min(a[2], b[2]) - max(a[0], b[0])
        h = min(a[3], b[3]) - max(a[1], b[1])
        if w > 1.0 and h > 2.0:
            found.append((a[4], b[4]))
    return found


class TestPdfLayout:
    @staticmethod
    def _big_pack() -> dict[str, Any]:
        pack = make_pack()
        pack["findings"] = [
            {
                "id": f"f{i}",
                "title": f"Finding number {i}: " + ("long descriptive title with many words " * 3),
                "asi": [ASI_IDS[i % 10]],
                "severity": ["critical", "high", "medium", "low", "info"][i % 5],
                "verdict": "blocked",
                "exploitTraceIds": [f"tr{i}"],
                "remediation": "Tighten the policy rule and re-verify. " * 4
                + "x" * 70,  # includes an unbreakable token
            }
            for i in range(40)
        ]
        pack["artifacts"] = [
            {"path": f"runs/run_{i}_" + "z" * 50 + ".json", "sha256": H, "bytes": 100000 + i} for i in range(6)
        ]
        return pack

    @pytest.mark.parametrize("lang", ["en", "ar", "bilingual"])
    def test_big_pack_paginates_keeps_every_row_and_stays_inside_the_margins(self, lang: str) -> None:
        pack = ex.sign_evidence_pack(self._big_pack(), signer=ED)
        pdf = ex.render_evidence_pdf(pack, lang)  # type: ignore[arg-type]
        with pymupdf.open(stream=pdf, filetype="pdf") as doc:
            assert doc.page_count >= 4
            blob = _norm("\n".join(p.get_text() for p in doc))
            for i in range(40):
                assert f"Finding number {i}:" in blob, f"row {i} missing in {lang}"
            for n, page in enumerate(doc):
                for x0, _y0, x1, _y1, word in _words(page):
                    assert x0 >= MARGIN - 2 and x1 <= PAGE_W - MARGIN + 2, (
                        f"page {n + 1} {lang}: {word!r} at {x0:.0f}-{x1:.0f}"
                    )

    @pytest.mark.parametrize("lang", ["en", "ar", "bilingual"])
    def test_no_text_collisions_including_long_unbreakable_tokens(self, lang: str) -> None:
        pdf = ex.render_evidence_pdf(ex.sign_evidence_pack(self._big_pack(), signer=ED), lang)  # type: ignore[arg-type]
        with pymupdf.open(stream=pdf, filetype="pdf") as doc:
            for n, page in enumerate(doc):
                assert _overlaps(page) == [], f"page {n + 1} ({lang}) has overlapping text"

    def test_standard_pack_has_no_collisions_in_any_language(self, pdfs: dict[str, bytes]) -> None:
        for lang, pdf in pdfs.items():
            with pymupdf.open(stream=pdf, filetype="pdf") as doc:
                for n, page in enumerate(doc):
                    assert _overlaps(page) == [], f"{lang} page {n + 1}"

    def test_table_headers_are_not_orphaned_at_the_bottom_of_a_page(self) -> None:
        header_tokens = {
            "Severity",
            "Remediation",
            "Verdict",
            "Suite",
            "Category",
            "Frameworks",
            "Artifacts",
            "Control",
        }
        pdf = ex.render_evidence_pdf(ex.sign_evidence_pack(self._big_pack(), signer=ED), "en")
        with pymupdf.open(stream=pdf, filetype="pdf") as doc:
            for n, page in enumerate(list(doc)[:-1]):
                body = [w for w in _words(page) if w[3] < page.rect.height - MARGIN - 8]  # above the footer
                lowest = max(w[3] for w in body)
                last_line = {w[4] for w in body if abs(w[3] - lowest) < 3}
                assert not (last_line & header_tokens), f"page {n + 1} ends with a table header: {last_line}"


# ── One-call export + audit hook ─────────────────────────────────────────────
@pytest.fixture
def audit_factory(tmp_path: Path) -> sessionmaker[Session]:
    engine = create_engine(f"sqlite:///{tmp_path / 'ev.db'}")
    Base.metadata.create_all(engine)
    return sessionmaker(engine)


class TestExport:
    def test_export_returns_consistent_signed_json_and_pdf(self) -> None:
        out = ex.export_evidence_pack(make_pack(), signer=ED, lang="bilingual")
        assert ex.verify_evidence_pack(EvidencePack.model_validate_json(out.json_bytes), [ED])
        assert out.pack.signature.digest in "".join(
            pymupdf.open(stream=out.pdf_bytes, filetype="pdf").metadata["keywords"]
        )

    def test_export_refuses_before_producing_anything(self) -> None:
        spy = SpySigner()
        with pytest.raises(ex.EvidenceExportRefusedError):
            ex.export_evidence_pack(make_pack(disclaimer="x"), signer=spy)
        assert spy.calls == 0

    def test_export_is_appended_to_the_hash_chained_ledger(self, audit_factory: sessionmaker[Session]) -> None:
        import hashlib
        import json

        with audit_factory() as db:
            out = ex.export_evidence_pack(make_pack(), signer=ED, audit_db=db)
            db.commit()
        with audit_factory() as db:
            rows = db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars().all()
            assert [r.kind for r in rows] == ["evidence_pack_exported"]
            payload = json.loads(rows[0].payload_json)
            assert payload["packId"] == "ep_test_001" and payload["alg"] == "Ed25519"
            assert payload["signatureDigest"] == out.pack.signature.digest
            assert payload["jsonSha256"] == hashlib.sha256(out.json_bytes).hexdigest()
            assert payload["pdfSha256"] == hashlib.sha256(out.pdf_bytes).hexdigest()
            assert ledger.verify_chain(db)[0]

    def test_refused_export_leaves_no_audit_row(self, audit_factory: sessionmaker[Session]) -> None:
        with audit_factory() as db, pytest.raises(ex.EvidenceExportRefusedError):
            ex.export_evidence_pack(
                make_pack(clauseCoverage=[{"clauseId": "UAE_PDPL:Art.18", "status": "partial", "evidenceRefs": []}]),
                signer=HMAC,
                audit_db=db,
            )
        with audit_factory() as db:
            assert db.execute(select(AuditLog)).first() is None
