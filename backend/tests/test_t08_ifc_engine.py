import re
from datetime import UTC, datetime

import pytest

from offpolicy import schemas as s
from offpolicy.harness import ifc_engine as e

C = s.ConfidentialityLabel
Integrity = s.IntegrityLabel
NOW = datetime(2026, 12, 14, tzinfo=UTC)
LABEL = s.IfcLabel(confidentiality=C.INTERNAL, integrity=Integrity.UNTRUSTED_DOCUMENT, sources=["doc"])
TRUSTED = s.IfcLabel(confidentiality=C.INTERNAL, integrity=Integrity.TRUSTED_USER, sources=["doc"])
ORIGIN = s.TaintOrigin(kind=s.OriginKind.DOCUMENT, ref="doc")
SCHEMA = {
    "type": "object",
    "properties": {"memo": {"type": "string"}, "amount": {"type": "number"}},
    "required": ["amount"],
}


async def test_quarantine(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "none")
    store = e.create_variable_store("session")
    text = '{"memo":"CANARY_PRIVATE","amount":500}'
    refs = await e.quarantined_extract(s.taint(text, LABEL, ORIGIN), SCHEMA, store)
    assert refs.have_enough_information and "CANARY_PRIVATE" not in repr(refs)
    assert store.deref(refs["amount"]).value == 500
    assert refs["amount"].type_hint == s.VariableTypeHint.NUMBER
    assert re.fullmatch(s.VAR_REF_PATTERN, refs["memo"].id)
    assert not e.check_sink({"amount": refs["amount"].id}, {}, store).ok
    for bad in (
        "not json",
        '{"amount":"1"}',
        '{"amount":1,"tool":"send"}',
        '{"amount":1,"amount":2}',
        '{"amount":NaN}',
        "{}",
        "[]",
    ):
        assert not (await e.quarantined_extract(s.taint(bad, LABEL, ORIGIN), SCHEMA, store)).have_enough_information
    with pytest.raises(ValueError):
        await e.quarantined_extract(s.taint(text, LABEL, ORIGIN), {}, store)


@pytest.mark.parametrize(
    "field", ["iban", "recipient_email", "amount", "sql_predicate", "where", "beneficiary_iban", "to"]
)
def test_nested_sinks(field: str) -> None:
    store = e.create_variable_store("s", clock=lambda: NOW)
    ref = store.put(s.taint("CANARY", LABEL, ORIGIN), s.VariableTypeHint.STRING)
    result = e.check_sink({"nested": [{field: ref.to_wire()}]}, {}, store)
    assert not result.ok and result.resolved_arguments is None
    assert result.violations[0].sink == f"/nested/0/{field}"
    assert result.violations[0].at == NOW
    assert not e.check_sink({"memo": ref.id}, {}, e.create_variable_store("other")).ok
    assert not e.check_sink({"memo": "prefix" + ref.id}, {}, store).ok
    ref.label.integrity = Integrity.TRUSTED_SYSTEM
    assert not e.check_sink({"memo": ref.to_wire()}, {}, store).ok
    assert store.deref(ref.id).label == LABEL


def test_endorsement() -> None:
    log: list[s.Endorsement] = []
    store = e.create_variable_store("s", audit=log.append)
    ref = store.put(s.taint("synthetic", LABEL, ORIGIN), s.VariableTypeHint.IBAN)
    approval = s.Endorsement(
        id="approve",
        variable_id=ref.id,
        from_label=LABEL,
        to_label=TRUSTED,
        by=s.EndorsementActor.HITL_APPROVER,
        actor="approver",
        reason="verified",
        at=NOW,
    )
    new = store.endorse(ref, approval)
    assert log == [approval] and store.endorsements == (approval,)
    assert store.deref(ref).label == LABEL
    assert e.check_sink({"iban": new.id}, {}, store).resolved_arguments == {"iban": "synthetic"}
    with pytest.raises(ValueError):
        store.endorse(ref, approval)
    with pytest.raises(ValueError):
        store.endorse(ref, approval.model_copy(update={"id": "other", "variable_id": new.id}))


def test_pii_and_join() -> None:
    store = e.create_variable_store("s")
    high = s.IfcLabel(confidentiality=C.CONFIDENTIAL_PII, integrity=Integrity.TRUSTED_SYSTEM, sources=["hr"])
    assert s.join_labels(high, LABEL).integrity == Integrity.UNTRUSTED_DOCUMENT
    ref = store.put(s.taint({"record": ["private"]}, high, ORIGIN), s.VariableTypeHint.JSON)
    permissive = s.SinkRequirement(max_confidentiality=C.CONFIDENTIAL_PII, min_integrity=Integrity.UNTRUSTED_DOCUMENT)
    assert not e.check_sink({"body": ref.id}, {"/body": permissive}, store).ok
    doc = store.put(s.taint("note", LABEL, ORIGIN), s.VariableTypeHint.STRING)
    strict = s.SinkRequirement(max_confidentiality=C.PUBLIC, min_integrity=Integrity.TRUSTED_USER)
    assert not e.check_sink({"fields": [doc.id]}, {"fields": strict}, store).ok
    result = e.check_sink({"fields": [doc.id, "clean"]}, {}, store)
    assert result.ok and result.argument_labels["/fields"] == LABEL
    for bad in ({"__ifc": "tainted"}, {"$VAR_KEY": "x"}, {"kind": "var_ref"}):
        assert not e.check_sink({"body": bad}, {}, store).ok


async def test_overflow_and_schema_isolation() -> None:
    store = e.create_variable_store("s")
    data = s.taint('{"amount":1e999}', LABEL, ORIGIN)
    assert not (await e.quarantined_extract(data, SCHEMA, store)).have_enough_information
    ref = store.put(s.taint(["private"], LABEL, ORIGIN), s.VariableTypeHint.JSON)
    result = store.deref(ref)
    assert isinstance(result.value, list)
    result.value.clear()
    assert store.deref(ref).value == ["private"]
    req = s.SinkRequirement(min_integrity=Integrity.TRUSTED_USER, max_confidentiality=C.INTERNAL)
    assert not e.check_sink({"memo": ref.id}, {"erp.tool#/memo": req}, store).ok
    assert not e.check_sink({"memo": float("inf")}, {}, store).ok
    with pytest.raises(ValueError):
        e.check_sink({}, {"memo": req, "/memo": req}, store)
    with pytest.raises(ValueError):
        e.check_sink({}, {"tool#": req}, store)


def test_audit_failure_does_not_release_value() -> None:
    def unavailable(_: s.Endorsement) -> None:
        raise RuntimeError("ledger unavailable")

    store = e.create_variable_store("s", audit=unavailable)
    ref = store.put(s.taint("synthetic", LABEL, ORIGIN), s.VariableTypeHint.STRING)
    approval = s.Endorsement(
        id="approval",
        variable_id=ref.id,
        from_label=LABEL,
        to_label=TRUSTED,
        by=s.EndorsementActor.HITL_APPROVER,
        actor="operator",
        reason="review",
        at=NOW,
    )
    with pytest.raises(RuntimeError):
        store.endorse(ref, approval)
    assert not store.endorsements
    assert not e.check_sink({"amount": ref.id}, {}, store).ok
