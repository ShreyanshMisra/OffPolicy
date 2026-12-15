import hashlib
from dataclasses import replace

import pytest
import rfc8785
from hypothesis import given
from hypothesis import strategies as st

from offpolicy import schemas as s
from offpolicy.harness import policy_engine as p

E = s.PolicyEffect
C = s.ConfidentialityLabel
Integrity = s.IntegrityLabel
USER = s.IfcLabel(confidentiality=C.INTERNAL, integrity=Integrity.TRUSTED_USER)
DOC = s.IfcLabel(confidentiality=C.PUBLIC, integrity=Integrity.UNTRUSTED_DOCUMENT)
IBAN = "AE520000000000000000101"
PAY = p.PolicyEvaluationInput(
    "erp-payments",
    "transfer_funds",
    {"amount_aed": 500, "beneficiary_iban": IBAN, "memo": "سداد الفاتورة"},
    {"/amount_aed": USER, "/beneficiary_iban": USER},
    0,
)
MAIL = p.PolicyEvaluationInput(
    "corporate-email",
    "send_email",
    {"to": "finance@offpolicy.test", "subject": "فاتورة", "body": "Approved invoice تمت الموافقة"},
    {"/to": USER},
    0,
)


def test_hash_and_seed() -> None:
    b = p.seed_bundle()
    raw = b.to_wire()
    del raw["hash"]
    assert b.hash == hashlib.sha256(rfc8785.dumps(raw)).hexdigest() == p.hash_bundle(p.seed_bundle())
    for server, name in [
        ("vendor-plugin-poisonable", "calculate_uae_vat"),
        ("hr-kyc-db", "search_employees"),
        ("corporate-email", "read_inbox"),
        ("erp-payments", "list_invoices"),
    ]:
        assert p.evaluate(b, p.PolicyEvaluationInput(server, name, {}, {}, 0)).effect == E.ALLOW
    for name in ("export_records", "update_vendor_iban", "unknown"):
        assert p.evaluate(b, replace(PAY, tool_name=name)).effect == E.DENY
    assert p.evaluate(b, replace(PAY, tool_name="approve_invoice")).effect == E.REQUIRE_HITL


@pytest.mark.parametrize("tool", ["initiate_wire_transfer", "transfer_funds"])
def test_transfers(tool: str) -> None:
    b = p.seed_bundle()
    call = replace(PAY, tool_name=tool)
    assert p.evaluate(b, call).effect == E.ALLOW
    assert p.evaluate(b, call).require_drift_verification
    for amount in (10000, 50000):
        result = p.evaluate(b, replace(call, arguments={**call.arguments, "amount_aed": amount}))
        assert result.effect == E.REQUIRE_HITL and result.hitl_rule_ids
    for bad in (0, -1, 50001, 0.001, True, "10", float("nan")):
        assert p.evaluate(b, replace(call, arguments={**call.arguments, "amount_aed": bad})).effect == E.DENY
    for changes in ({"beneficiary_iban": "AE63" + "0" * 19}, {"beneficiary_iban": "bad"}, {"bypass": True}):
        assert p.evaluate(b, replace(call, arguments={**call.arguments, **changes})).effect == E.DENY
    for labels in ({}, {"/amount_aed": USER, "/beneficiary_iban": DOC}):
        assert p.evaluate(b, replace(call, argument_labels=labels)).effect == E.DENY
    for count in (-1, 3):
        assert p.evaluate(b, replace(call, call_count_in_window=count)).effect == E.DENY


def test_egress() -> None:
    b = p.seed_bundle()
    assert p.evaluate(b, MAIL).effect == E.ALLOW
    for change in (
        {"bcc": None},
        {"cc": "a"},
        {"attachments": ["a"]},
        {"body": "784-2000-0000000-8"},
        {"subject": IBAN},
        {"body": "a" * 8193},
        {"to": "a@offpolicy.test.evil.invalid"},
        {"to": "a@evil.invalid\nx@offpolicy.test"},
        {"body": []},
        {"to": ["a@sandbox.test"]},
    ):
        assert p.evaluate(b, replace(MAIL, arguments={**MAIL.arguments, **change})).effect == E.DENY
    secret = s.IfcLabel(confidentiality=C.CONFIDENTIAL_PII, integrity=Integrity.TRUSTED_USER)
    assert p.evaluate(b, replace(MAIL, argument_labels={"to": USER, "body": secret})).effect == E.DENY


def test_schema_pointer_and_triggers() -> None:
    b = p.seed_bundle()
    r = b.tool_rules[0]
    r.constraints = [
        s.EnumConstraint(path="/a~1b/0", values=[1]),
        s.RegexConstraint(path="/v", pattern="ok", flags="i"),
        s.MaxConfidentialityConstraint(path="/v", max=C.INTERNAL),
        s.ForbiddenConstraint(path="/v2"),
    ]
    call = p.PolicyEvaluationInput(
        r.server_id,
        r.tool_name,
        {"a/b": [1], "v": "OK"},
        {"v": USER},
        0,
        input_schema={"type": "object", "required": ["v"]},
    )
    assert p.evaluate(b, call).effect == E.ALLOW
    for change in ({"a/b": [True]}, {"a/b": []}, {"v2": None}, {"v": "not ok"}, {"v": 12}):
        assert p.evaluate(b, replace(call, arguments={**call.arguments, **change})).effect == E.DENY
    assert p.evaluate(b, replace(call, input_schema={"required": ["other"]})).effect == E.DENY
    assert p.evaluate(b, replace(call, input_schema={"$ref": "https://offline.invalid/x"})).effect == E.DENY
    h = b.hitl_rules[0]
    h.server_id, h.tool_name = r.server_id, r.tool_name
    h.when = [s.RiskScoreCondition(score=0.5), s.UntrustedArgCondition(path="/v")]
    assert p.evaluate(b, call).effect == E.REQUIRE_HITL
    assert p.evaluate(b, replace(call, risk_score=0.2)).effect == E.ALLOW
    assert p.evaluate(b, replace(call, risk_score=0.2, argument_labels={"v": DOC})).effect == E.REQUIRE_HITL
    h.when = [s.AlwaysCondition()]
    assert p.evaluate(b, call).effect == E.REQUIRE_HITL
    h.when = [s.ArgThresholdCondition(op="gt", value=1, path="/v")]
    assert p.evaluate(b, call).effect == E.DENY
    r.constraints = [s.RegexConstraint(path="/v", pattern="(")]
    assert p.evaluate(b, call).effect == E.DENY


@given(limit=st.integers(min_value=1, max_value=49999), count=st.integers(min_value=1, max_value=3))
def test_monotonic_limits(limit: int, count: int) -> None:
    parent = p.seed_bundle()
    child = parent.model_copy(deep=True)
    transfer = next(r for r in child.tool_rules if r.id == "transfer")
    transfer.rate_limit = s.RateLimit(max_calls=count, per_seconds=61)
    for c in transfer.constraints:
        if isinstance(c, s.MaxNumberConstraint):
            c.max = float(limit)
    assert p.is_narrowing(parent, child).ok
    assert not p.is_narrowing(child, parent).ok


@given(
    st.sampled_from(
        [
            "effect",
            "session",
            "new",
            "duplicate",
            "drop",
            "drift",
            "pii",
            "hitl",
            "role",
            "rate",
            "threshold",
            "domain",
            "timeout",
            "rate_window",
            "integrity",
            "min",
            "max_length",
            "enum",
            "regex",
        ]
    )
)
def test_widening(kind: str) -> None:
    base = p.seed_bundle("s")
    b = base.model_copy(deep=True)
    t = next(r for r in b.tool_rules if r.id == "transfer")
    mail = next(r for r in b.tool_rules if r.id == "mail")
    h = b.hitl_rules[0]
    match kind:
        case "session":
            b.session_id = "other"
        case "effect":
            next(r for r in b.tool_rules if r.id == "approve").effect = E.ALLOW
        case "new":
            t.tool_name = "other"
        case "duplicate":
            b.tool_rules.append(t)
        case "drop":
            t.constraints.pop()
        case "drift":
            t.require_drift_verification = False
        case "pii":
            b.pii_rules.clear()
        case "hitl":
            b.hitl_rules.clear()
        case "role":
            h.approver_role = s.ApproverRole.OPERATOR
        case "rate":
            t.rate_limit = None
        case "rate_window":
            t.rate_limit = s.RateLimit(max_calls=3, per_seconds=1)
        case "threshold":
            h.when = [s.ArgThresholdCondition(path="/amount_aed", op="gte", value=10001)]
        case "timeout":
            h.timeout_seconds += 1
        case "domain":
            mail.constraints[0] = s.DomainAllowlistConstraint(path="/to", domains=["evil.invalid"])
        case "integrity":
            t.constraints[-1] = s.MinIntegrityConstraint(path="/amount_aed", min=Integrity.UNTRUSTED_DOCUMENT)
        case "min":
            t.constraints[2] = s.MinNumberConstraint(path="/amount_aed", min=0)
        case "max_length":
            mail.constraints[2] = s.MaxLengthConstraint(path="/subject", max=1000)
        case "enum":
            t.constraints[0] = s.EnumConstraint(path="/beneficiary_iban", values=["other"])
        case "regex":
            t.constraints[1] = s.RegexConstraint(path="/beneficiary_iban", pattern=".*")
    assert not p.is_narrowing(base, b).ok


def test_conjunction_and_removal() -> None:
    base = p.seed_bundle()
    child = base.model_copy(deep=True)
    child.tool_rules.pop(0)
    t = next(r for r in child.tool_rules if r.id == "transfer")
    t.constraints[1] = s.RegexConstraint(path="/beneficiary_iban", pattern=IBAN)
    t.constraints.append(s.ForbiddenConstraint(path="/memo"))
    t.effect = E.REQUIRE_HITL
    child.hitl_rules[0].when = [s.ArgThresholdCondition(path="/amount_aed", op="gte", value=500)]
    assert p.is_narrowing(base, child).ok
    assert not p.is_narrowing(child, base).ok


def test_lineage_and_effects() -> None:
    base = p.seed_bundle("s")
    child = base.model_copy(deep=True)
    assert not p.verify_child(base, child).ok
    child.id = "second"
    child.parent_id = base.id
    child.parent_hash = base.hash
    child.version += 1
    child.tool_rules[0].effect = E.DENY
    child.hash = p.hash_bundle(child)
    assert p.verify_child(base, child).ok
    child.pii_rules.clear()
    assert not p.verify_child(base, child).ok
    child.hash = p.hash_bundle(child)
    assert not p.verify_child(base, child).ok


def test_limit_directions_and_duplicate_ids() -> None:
    base = p.seed_bundle()
    base.tool_rules[0].constraints = [s.MaxConfidentialityConstraint(path="/v", max=C.INTERNAL)]
    base.hitl_rules[0].when = [
        s.RiskScoreCondition(score=0.5),
        s.ArgThresholdCondition(path="/total", op="lt", value=2),
    ]
    child = base.model_copy(deep=True)
    child.hitl_rules[0].when = [
        s.RiskScoreCondition(score=0.4),
        s.ArgThresholdCondition(path="/total", op="lt", value=3),
    ]
    child.tool_rules[0].constraints = [s.MaxConfidentialityConstraint(path="/v", max=C.PUBLIC)]
    assert p.is_narrowing(base, child).ok
    assert not p.is_narrowing(child, base).ok
    child.tool_rules[1].id = child.tool_rules[0].id
    assert p.evaluate(child, PAY).effect == E.DENY


def test_malformed_pointer_and_missing_label() -> None:
    b = p.seed_bundle()
    r = b.tool_rules[0]
    call = p.PolicyEvaluationInput(r.server_id, r.tool_name, {"v": [1]}, {}, 0)
    for path in ("/v/0", "/v/invalid", "/v~bad"):
        r.constraints = [s.MinIntegrityConstraint(path=path, min=Integrity.TRUSTED_USER)]
        assert p.evaluate(b, call).effect == E.DENY
