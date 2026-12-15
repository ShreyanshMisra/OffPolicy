"""Contract tests for offpolicy.schemas (ported from the former TS shared-types suite)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from offpolicy.schemas import (
    BOTTOM_LABEL,
    EVIDENCE_PACK_DISCLAIMER,
    EvidencePack,
    HitlThresholdRule,
    IfcLabel,
    OffPolicyEvent,
    OriginKind,
    PolicyBundle,
    SinkRequirement,
    TaintOrigin,
    can_flow_to,
    join_labels,
    label_leq,
    policy_bundle_json_schema,
    taint,
)
from offpolicy.schemas import ConfidentialityLabel as C
from offpolicy.schemas import IntegrityLabel as I
from offpolicy.schemas.mcp import ManifestVerification

from .conftest import NOW, H

DOC = IfcLabel(confidentiality=C.PUBLIC, integrity=I.UNTRUSTED_DOCUMENT, sources=["doc_1"])
PII = IfcLabel(confidentiality=C.CONFIDENTIAL_PII, integrity=I.TRUSTED_USER, sources=["turn_1"])
TRUSTED_SINK = SinkRequirement(max_confidentiality=C.CONFIDENTIAL_PII, min_integrity=I.TRUSTED_USER)


class TestIfcLattice:
    def test_join_takes_max_confidentiality_min_integrity(self) -> None:
        j = join_labels(DOC, PII)
        assert j.confidentiality is C.CONFIDENTIAL_PII
        assert j.integrity is I.UNTRUSTED_DOCUMENT
        assert sorted(j.sources) == ["doc_1", "turn_1"]

    def test_join_idempotent_commutative_bottom_identity(self) -> None:
        assert join_labels(DOC, DOC) == DOC
        a, b = join_labels(DOC, PII), join_labels(PII, DOC)
        assert (a.confidentiality, a.integrity, set(a.sources)) == (b.confidentiality, b.integrity, set(b.sources))
        assert join_labels(BOTTOM_LABEL, DOC) == DOC

    def test_inputs_leq_join(self) -> None:
        j = join_labels(DOC, PII)
        assert label_leq(DOC, j) and label_leq(PII, j)

    @pytest.mark.parametrize("c", list(C))
    @pytest.mark.parametrize("i", list(I))
    def test_untrusted_never_flows_into_trusted_user_sink(self, c: C, i: I) -> None:
        lab = IfcLabel(confidentiality=c, integrity=i)
        expected = i in (I.TRUSTED_USER, I.TRUSTED_SYSTEM)
        assert can_flow_to(lab, TRUSTED_SINK) is expected

    def test_pii_blocked_from_internal_sink(self) -> None:
        assert not can_flow_to(PII, SinkRequirement(max_confidentiality=C.INTERNAL, min_integrity=I.UNTRUSTED_DOCUMENT))

    def test_tainted_wire_alias(self) -> None:
        t = taint("AE07", DOC, TaintOrigin(kind=OriginKind.DOCUMENT, ref="doc_1"))
        wire = t.to_wire()
        assert wire["__ifc"] == "tainted" and wire["label"]["integrity"] == "UNTRUSTED_DOCUMENT"


def seed_bundle(**overrides: Any) -> dict[str, Any]:
    b: dict[str, Any] = {
        "schemaVersion": "offpolicy.policy/v1",
        "id": "pol_seed",
        "version": 0,
        "parentId": None,
        "parentHash": None,
        "hash": H,
        "createdAt": NOW.isoformat(),
        "createdBy": "seed",
        "sessionId": None,
        "defaultEffect": "deny",
        "toolRules": [
            {
                "id": "r1",
                "serverId": "erp-payments",
                "toolName": "transfer_funds",
                "effect": "require_hitl",
                "constraints": [{"kind": "min_integrity", "path": "/beneficiary_iban", "min": "TRUSTED_USER"}],
            }
        ],
        "hitlRules": [],
        "piiRules": [],
    }
    b.update(overrides)
    return b


class TestPolicyDsl:
    def test_accepts_valid_camelcase_bundle(self) -> None:
        bundle = PolicyBundle.model_validate(seed_bundle())
        assert bundle.tool_rules[0].require_drift_verification is False
        assert bundle.to_wire()["toolRules"][0]["serverId"] == "erp-payments"

    def test_rejects_unknown_keys(self) -> None:
        with pytest.raises(ValidationError):
            PolicyBundle.model_validate(seed_bundle(sneaky=True))

    def test_rejects_fail_open_default(self) -> None:
        with pytest.raises(ValidationError):
            PolicyBundle.model_validate(seed_bundle(defaultEffect="allow"))

    def test_hitl_cannot_fail_open_on_timeout(self) -> None:
        rule = {
            "id": "h1",
            "serverId": "erp-payments",
            "toolName": "transfer_funds",
            "when": [{"kind": "always"}],
            "approverRole": "finance_approver",
            "timeoutSeconds": 300,
            "onTimeout": "allow",
        }
        with pytest.raises(ValidationError):
            HitlThresholdRule.model_validate(rule)
        HitlThresholdRule.model_validate({**rule, "onTimeout": "deny"})

    def test_rejects_non_pointer_paths(self) -> None:
        bad = seed_bundle()
        bad["toolRules"][0]["constraints"][0]["path"] = "beneficiary_iban"
        with pytest.raises(ValidationError):
            PolicyBundle.model_validate(bad)

    def test_json_schema_is_strict(self) -> None:
        s = policy_bundle_json_schema()
        assert s["additionalProperties"] is False
        assert '"additionalProperties": false' in json.dumps(s)
        assert "toolRules" in s["properties"]


class TestEvidencePack:
    def _pack(self, disclaimer: str) -> dict[str, Any]:
        return {
            "packId": "ep_1",
            "generatedAt": NOW.isoformat(),
            "disclaimer": disclaimer,
            "organization": {"name": "Sandbox Co"},
            "target": {"id": "t1", "displayName": "Chamber Mirror", "sandbox": True},
            "scorecards": [],
            "findings": [],
            "controlMappings": [],
            "clauseCoverage": [],
            "policyBundleHash": H,
            "auditLedgerHeadHash": H,
            "artifacts": [],
            "signature": {"alg": "HMAC-SHA256", "keyId": "k1", "digest": H, "value": "sig"},
        }

    def test_requires_exact_non_seal_disclaimer(self) -> None:
        with pytest.raises(ValidationError):
            EvidencePack.model_validate(self._pack("Official Dubai AI Seal"))
        EvidencePack.model_validate(self._pack(EVIDENCE_PACK_DISCLAIMER))

    def test_clause_ids_are_namespaced(self) -> None:
        p = self._pack(EVIDENCE_PACK_DISCLAIMER)
        p["clauseCoverage"] = [{"clauseId": "MADE_UP:1", "status": "evidenced", "evidenceRefs": []}]
        with pytest.raises(ValidationError):
            EvidencePack.model_validate(p)


class TestEvents:
    def test_parses_discriminated_event(self) -> None:
        e = OffPolicyEvent.model_validate(
            {
                "id": "ev_1",
                "seq": 0,
                "ts": NOW.isoformat(),
                "sessionId": "sess_1",
                "runId": None,
                "type": "benchmark.progress",
                "completed": 1,
                "total": 10,
            }
        )
        assert e.root.type == "benchmark.progress"

    def test_rejects_unknown_event_type(self) -> None:
        with pytest.raises(ValidationError):
            OffPolicyEvent.model_validate(
                {"id": "e", "seq": 0, "ts": NOW.isoformat(), "sessionId": "s", "runId": None, "type": "nope"}
            )

    def test_manifest_verification_union(self) -> None:
        v = TypeAdapter(ManifestVerification).validate_python(
            {
                "status": "drift",
                "serverId": "s",
                "toolName": "t",
                "pinned": H,
                "observed": "b" * 64,
                "changedFields": [],
            }
        )
        assert v.status == "drift"
