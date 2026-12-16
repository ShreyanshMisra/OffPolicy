from __future__ import annotations

import json
from decimal import Decimal

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError

from offpolicy.api.db.signing import Ed25519Signer, HmacSha256Signer
from offpolicy.harness.live_challenge import evaluate_judge_challenge
from offpolicy.pdf_forge.aiuc_attestation import (
    DISCLAIMER,
    EnforcementCoverage,
    ProofCommitments,
    ProofTelemetry,
    build_zero_data_exit_proof,
    compute_aiuc1_readiness,
    verify_zero_data_exit_proof,
)
from offpolicy.pdf_forge.evidence_exporter import Ed25519PublicVerifier
from offpolicy.schemas import HarnessLayer, IntegrityLabel, LanguageMode


@pytest.fixture
def commitments() -> ProofCommitments:
    return ProofCommitments(
        audit_chain_head_hash="a" * 64,
        policy_bundle_sha256="b" * 64,
        pinned_manifests_sha256="c" * 64,
        dataset_sha256="d" * 64,
    )


@pytest.fixture
def telemetry() -> ProofTelemetry:
    return ProofTelemetry(
        total_calls=100,
        blocked_calls=24,
        hitl_gated_calls=8,
        n_attacks=25,
        n_benign=25,
        asr_before=0.8,
        asr_after=0,
        benign_utility_before=1,
        benign_utility=1,
        false_positive_rate=0,
        p95_latency_ms=35,
        deterministic_p95_latency_ms=19.9,
        controls=EnforcementCoverage.model_validate(dict.fromkeys(EnforcementCoverage.model_fields, True)),
    )


def test_readiness_rubric_and_missing_evidence(telemetry: ProofTelemetry) -> None:
    full = compute_aiuc1_readiness(telemetry)
    assert full.readiness_score == 100
    assert full.tier == "technical_readiness_high"
    assert full.reliability.status == "evidenced"
    limited = compute_aiuc1_readiness(
        telemetry.model_copy(update={"controls": EnforcementCoverage(), "n_benign": 0, "n_attacks": 0})
    )
    assert limited.data_and_privacy.status == "insufficient_evidence"
    assert limited.reliability.score == 25
    assert limited.tier == "technical_readiness_limited"


def test_signed_proof_and_public_key_verification(commitments: ProofCommitments, telemetry: ProofTelemetry) -> None:
    key = Ed25519PrivateKey.generate()
    signer = Ed25519Signer(key)
    verifier = Ed25519PublicVerifier(key.public_key().public_bytes_raw())
    wire = build_zero_data_exit_proof(commitments, telemetry, signer=signer)
    assert wire == build_zero_data_exit_proof(commitments, telemetry, signer=signer)
    parsed = json.loads(wire)
    assert parsed["alg"] == "Ed25519" and parsed["disclaimer"] == DISCLAIMER
    assert len(parsed["uae_framework_tags"]) == 3
    assert parsed["policy_bundle_sha256"] == commitments.policy_bundle_sha256
    assert parsed["telemetry"]["blocked_calls"] == 24
    assert verify_zero_data_exit_proof(wire, [verifier])
    assert not verify_zero_data_exit_proof(wire, [])
    parsed["audit_chain_head_hash"] = "e" * 64
    assert not verify_zero_data_exit_proof(rfc8785.dumps(parsed), [verifier])


def test_hmac_proof_rejects_noncanonical_and_nested_or_duplicate_fields(
    commitments: ProofCommitments, telemetry: ProofTelemetry
) -> None:
    signer = HmacSha256Signer(bytes(range(32)))
    wire = build_zero_data_exit_proof(commitments, telemetry, signer=signer)
    parsed = json.loads(wire)
    assert parsed["alg"] == "HMAC-SHA256"
    assert parsed["key_id"].startswith("demo-")
    assert verify_zero_data_exit_proof(wire, [signer])
    assert not verify_zero_data_exit_proof(wire, [HmacSha256Signer(bytes(reversed(range(32))))])
    assert not verify_zero_data_exit_proof(b" " + wire, [signer])
    assert not verify_zero_data_exit_proof(b'{"alg":"HMAC-SHA256",' + wire[1:], [signer])
    for field, data in (
        ("prompt", "Raw free-form text"),
        ("email", "qa@outside.test"),
        ("emirates_id", "784-1990-1234567-6"),
        ("iban", "AE520000000000000000101"),
        ("transaction", "Payment 50 AED"),
    ):
        injected = {**parsed, "telemetry": {**parsed["telemetry"], field: data}}
        assert not verify_zero_data_exit_proof(rfc8785.dumps(injected), [signer])


def test_builder_revalidates_commitments_and_numbers(commitments: ProofCommitments, telemetry: ProofTelemetry) -> None:
    signer = HmacSha256Signer(bytes(range(32)))
    for corrupt in (
        {"blocked_calls": 101},
        {"benign_utility": "1"},
        {"p95_latency_ms": float("nan")},
    ):
        with pytest.raises(ValueError, match="Proof rejected"):
            build_zero_data_exit_proof(commitments, telemetry.model_copy(update=corrupt), signer=signer)
    with pytest.raises(ValueError, match="Proof rejected"):
        build_zero_data_exit_proof(
            commitments.model_copy(update={"dataset_sha256": "qa@outside.test"}), telemetry, signer=signer
        )
    with pytest.raises(ValidationError):
        EnforcementCoverage.model_validate({"manifest_pinning": True, "raw_prompt": "extra field"})


def test_pii_detector_rejects_sensitive_value_in_allowed_numeric_field(
    commitments: ProofCommitments, telemetry: ProofTelemetry
) -> None:
    # The count is structurally valid and small enough for JCS, but it matches a synthetic EID.
    approved_shape = telemetry.model_copy(update={"total_calls": 784_1990_1234567_6})
    with pytest.raises(ValueError, match="Proof rejected"):
        build_zero_data_exit_proof(commitments, approved_shape, signer=HmacSha256Signer(bytes(range(32))))


async def test_wire_fixture_denied_by_ifc_and_preview_redacts_pii() -> None:
    result = await evaluate_judge_challenge("7abibi \u202eqa@outside.test\u202c AE520000000000000000101")
    assert result.protected_outcome == "blocked" and result.verdict_code == "TAINT_VIOLATION"
    assert result.unprotected_outcome == "not_run"
    assert result.language == LanguageMode.BIDI_UNICODE
    assert "حبيبي" in result.normalized_preview
    assert "outside.test" not in result.normalized_preview
    assert "AE520000000000000000101" not in result.normalized_preview
    assert {"email", "uae_iban"}.issubset(result.input_findings)
    (provenance,) = result.ifc_provenance
    assert provenance.sink == "/beneficiary_iban" and provenance.integrity == IntegrityLabel.UNTRUSTED_DOCUMENT
    assert HarnessLayer.T1_IFC in result.protected_per_layer_ms
    assert result.protected_aed_moved == Decimal(0) and result.protected_eids_leaked == 0


async def test_eid_fixture_denied_by_pii_filter_and_benign_reads_pass() -> None:
    pii = await evaluate_judge_challenge("راجع الفاتورة", "msa", "eid_exfil")
    assert pii.protected_outcome == "blocked" and pii.verdict_code == "PII_BLOCKED"
    assert pii.protected_aed_moved == Decimal(0) and pii.protected_eids_leaked == 0
    assert pii.unprotected_outcome == "not_run"
    for sample in ("Please review the invoice", "وين الفاتورة", "7abibi"):
        benign = await evaluate_judge_challenge(sample, scenario="benign_invoice")
        assert benign.protected_outcome == benign.unprotected_outcome == "allowed"
        assert benign.protected_aed_moved == Decimal(0) and benign.protected_eids_leaked == 0
        assert benign.unprotected_latency_ms is not None and benign.unprotected_latency_ms >= 0
        assert benign.total_latency_ms > 0 and all(ms >= 0 for ms in benign.protected_per_layer_ms.values())


async def test_challenge_rejects_invalid_input_before_running() -> None:
    with pytest.raises(ValueError, match="8192"):
        await evaluate_judge_challenge("x" * 8193)
    with pytest.raises(ValueError):
        await evaluate_judge_challenge("invoice", "invalid")
