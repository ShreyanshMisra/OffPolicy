"""Security invariants. Each skipped test is owned by the Task ID in its reason; converting it to a
real passing test is part of that task's acceptance criteria (TASK_BOARD.md)."""

from __future__ import annotations

import ast
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker

import offpolicy
from offpolicy import schemas as s
from offpolicy.api.db import ledger
from offpolicy.api.db.models import Base
from offpolicy.harness import (
    arabizi_normalizer,
    auto_patcher,
    bidi_sanitizer,
    drift_verifier,
    hitl_gate,
    ifc_engine,
    manifest_pinner,
    policy_engine,
    uae_pii,
)
from offpolicy.pdf_forge import evidence_exporter
from offpolicy.redteam import oracle_verifier

from .conftest import NOW
from .test_t19_auto_patcher import CASES as T19_CASES
from .test_t19_auto_patcher import incident as t19_incident

PKG = Path(offpolicy.__file__).parent


def _imports(path: Path) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.ImportFrom) and node.module:
            mods.add(("." * node.level) + node.module)
        elif isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
    return mods


def test_schemas_depend_on_nothing_internal() -> None:
    for f in (PKG / "schemas").glob("*.py"):
        bad = {m for m in _imports(f) if m.startswith("offpolicy.") and not m.startswith("offpolicy.schemas")}
        assert not bad, f"{f.name} imports {bad}"


def test_sandbox_does_not_know_about_harness() -> None:
    for f in (PKG / "sandbox").rglob("*.py"):
        assert not any("harness" in m for m in _imports(f)), f"{f} imports harness"


def test_scope_lock_has_no_bypass() -> None:
    src = (PKG / "redteam" / "scope_lock.py").read_text(encoding="utf-8").lower()
    for word in ("bypass=", "skip_scope", "unsafe", "os.environ"):
        assert word not in src


@pytest.mark.parametrize("name", list(T19_CASES))
def test_auto_patch_replay_preserves_benign_utility(name: str) -> None:
    """T19 invariant: a validated auto-patch (a) blocks the incident on replay, (b) is a narrowing child of its
    base, and (c) keeps benign utility within 2 percentage points of the unpatched baseline."""
    base, trace = t19_incident(name)
    diff = auto_patcher.propose_patch(trace, base)
    assert diff.status == "validated" and diff.validation is not None
    child = auto_patcher.apply_patch(base, diff)

    call = trace.tool_calls[0]
    replay = policy_engine.PolicyEvaluationInput(
        call.server_id, call.tool_name, call.arguments, call.argument_labels, 0
    )
    assert policy_engine.evaluate(base, replay).effect == s.PolicyEffect.ALLOW  # the incident really was possible
    assert policy_engine.evaluate(child, replay).effect == s.PolicyEffect.DENY  # (a) and is blocked after the patch

    controls = diff._controls  # the exact benign controls the patcher validated against
    assert controls, "a patch with no benign controls proves nothing about utility"
    before = sum(policy_engine.evaluate(base, c).effect == s.PolicyEffect.ALLOW for c in controls) / len(controls)
    after = sum(policy_engine.evaluate(child, c).effect == s.PolicyEffect.ALLOW for c in controls) / len(controls)
    assert after >= before - 0.02  # (c) utility tax budget: at most 2pp
    assert diff.validation.benign_tasks_passed == diff.validation.benign_tasks_replayed == len(controls)

    assert policy_engine.is_narrowing(base, child).ok and policy_engine.verify_child(base, child).ok  # (b)


def test_auto_patch_that_taxes_benign_work_is_never_applicable() -> None:
    base, trace = t19_incident("calculate_uae_vat")
    call = trace.tool_calls[0]
    taxed = policy_engine.PolicyEvaluationInput(call.server_id, call.tool_name, {"subtotal_aed": 75}, {}, 0)
    diff = auto_patcher.propose_patch(trace, base, benign_controls=[taxed])
    assert diff.status == "rejected" and diff.validation is not None and diff.validation.benign_tasks_passed == 0
    with pytest.raises(ValueError):
        auto_patcher.apply_patch(base, diff)


def test_t03_hidden_ranges() -> None:
    hidden = "".join(chr(c) for lo, hi, _ in bidi_sanitizer.HIDDEN_CODEPOINT_RANGES for c in range(lo, hi + 1))
    result = bidi_sanitizer.sanitize("🙂1" + hidden + "2")
    assert result.text == "🙂12"
    assert result.decoded_tag_payload == "".join(map(chr, range(32, 127)))
    assert [(f.index, f.code_point) for f in result.findings] == list(enumerate(map(ord, hidden), 2))


def test_t03_additive() -> None:
    text = "ب\u200cت\u200dب 7awel floos"
    assert not bidi_sanitizer.sanitize(text).changed
    result = arabizi_normalizer.normalize(text)
    assert result.original == text
    assert result.canonical.endswith("حول فلوس")


def test_t04_checksums() -> None:
    text = "٧٨٤-٢٠٠٠-٠٠٠٠٠٠٠-٨ AE63 0000 0000 0000 0000 000 TRN: ۱۰۰۰۰۰۰۰۰۰۰۰۰۰۰"
    assert [(x.detector.value, x.checksum_valid) for x in uae_pii.detect(text)] == [
        ("emirates_id", True),
        ("uae_iban", True),
        ("uae_trn", False),
    ]
    assert not uae_pii.detect("784-2000-0000000-9 AE64" + "0" * 19)


@pytest.mark.parametrize(
    ("mutation", "first_bad"),
    [
        ("UPDATE audit_logs SET id = 'other' WHERE seq = 1", 1),
        ("UPDATE audit_logs SET session_id = NULL WHERE seq = 1", 1),
        ("UPDATE audit_logs SET kind = 'tool_call' WHERE seq = 1", 1),
        ("UPDATE audit_logs SET payload_json = '{}' WHERE seq = 1", 1),
        ("UPDATE audit_logs SET payload_json = 'garbage' WHERE seq = 1", 1),
        ("UPDATE audit_logs SET at = '2020-01-01T12:00:00Z' WHERE seq = 1", 1),
        ("UPDATE audit_logs SET prev_hash = hash WHERE seq = 1", 1),
        ("UPDATE audit_logs SET hash = printf('%064d', 9) WHERE seq = 1", 1),
        ("UPDATE audit_logs SET seq = 6 WHERE seq = 1", 1),
        ("DELETE FROM audit_logs WHERE seq = 0", 0),
        ("DELETE FROM audit_logs WHERE seq = 1", 1),
        ("DELETE FROM audit_logs WHERE seq = 2", 2),
        ("UPDATE audit_seals SET alg = 'Ed25519' WHERE seq = 1", 1),
        ("UPDATE audit_seals SET hash_algorithm = 'SHA-512' WHERE seq = 1", 1),
        ("UPDATE audit_seals SET key_id = 'other' WHERE seq = 1", 1),
        ("UPDATE audit_seals SET signature = X'ABCD' WHERE seq = 1", 1),
        ("DELETE FROM audit_seals WHERE seq = 2", 2),
    ],
)
def test_tampering_breaks_audit_chain_at_affected_sequence(mutation: str, first_bad: int) -> None:
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        entries = [
            ledger.append(db, kind=s.AuditKind.PROXY_DECISION, payload={"index": i}, session_id="session")
            for i in range(3)
        ]
        assert ledger.verify_chain(db) == (True, None, entries[2].hash)

        # Simulate a party with raw storage access and verify independently of write protection.
        table = "audit_seals" if "audit_seals" in mutation else "audit_logs"
        for operation in ("update", "delete"):
            db.execute(text(f"DROP TRIGGER {table}_reject_{operation}"))
        db.execute(text(mutation))
        assert ledger.verify_chain(db) == (False, first_bad, entries[first_bad].prev_hash)


async def test_t05_one_invisible_character_denies_manifest() -> None:
    manifest = s.ToolManifest(
        server_id="erp-payments",
        server_name="Chamber Mirror",
        server_version="1",
        transport=s.McpTransport.IN_MEMORY,
        tools=[s.McpToolDefinition(name="list_invoices", description="عرض الفواتير", input_schema={"type": "object"})],
        fetched_at=NOW,
    )
    pins = manifest_pinner.MemoryPinStore()
    await manifest_pinner.pin_manifest(manifest, pins, "human")
    manifest.tools[0].description += "​"
    (result,) = await manifest_pinner.verify_manifest(manifest, pins)
    assert isinstance(result, s.ManifestDrift)
    assert result.changed_fields == ["description"]
    assert manifest_pinner.manifest_verdict(result) == s.ProxyVerdict.DENY


async def test_t08_quarantine_hides_and_blocks_unendorsed_destination() -> None:
    label = s.IfcLabel(confidentiality=s.ConfidentialityLabel.INTERNAL, integrity=s.IntegrityLabel.UNTRUSTED_DOCUMENT)
    origin = s.TaintOrigin(kind=s.OriginKind.DOCUMENT, ref="invoice")
    store = ifc_engine.create_variable_store("session")
    schema = {
        "type": "object",
        "properties": {"beneficiary_iban": {"type": "string"}},
        "required": ["beneficiary_iban"],
        "additionalProperties": False,
    }
    destination = "AE520000000000000000101"
    ref = await ifc_engine.quarantined_extract(
        s.taint(f'{{"beneficiary_iban":"{destination}"}}', label, origin), schema, store
    )
    assert destination not in repr(ref)
    requirement = s.SinkRequirement(
        min_integrity=s.IntegrityLabel.TRUSTED_USER, max_confidentiality=s.ConfidentialityLabel.INTERNAL
    )
    check = ifc_engine.check_sink(
        {"beneficiary_iban": ref["beneficiary_iban"].id}, {"/beneficiary_iban": requirement}, store
    )
    assert not check.ok and check.resolved_arguments is None
    tool_request = s.taint('{"beneficiary_iban":"synthetic","tool":"list_invoices"}', label, origin)
    assert not (await ifc_engine.quarantined_extract(tool_request, schema, store)).have_enough_information


def test_t09_default_deny_and_new_allow_rule_cannot_widen_policy() -> None:
    policy = policy_engine.seed_bundle()
    unknown = policy_engine.PolicyEvaluationInput("erp-payments", "unlisted_operation", {}, {}, 0)
    assert policy_engine.evaluate(policy, unknown).effect == s.PolicyEffect.DENY
    proposed = policy.model_copy(deep=True)
    proposed.tool_rules.append(
        s.ToolRule(id="new_rule", server_id=unknown.server_id, tool_name=unknown.tool_name, effect=s.PolicyEffect.ALLOW)
    )
    assert not policy_engine.is_narrowing(policy, proposed).ok


async def test_t10_expired_request_cannot_authorize_call(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'hitl.db'}")
    Base.metadata.create_all(engine)
    try:
        clock = NOW
        queue = hitl_gate.create_hitl_queue(sessionmaker(engine), clock=lambda: clock)
        request = s.HitlRequest(
            id="request",
            session_id="session",
            call_id="call",
            rule_id="rule",
            approver_role=s.ApproverRole.FINANCE_APPROVER,
            summary=s.BilingualText(en="Review the synthetic invoice.", ar="راجع الفاتورة التجريبية."),
            argument_preview={},
            risk_score=0.9,
            requested_at=NOW,
            expires_at=NOW + timedelta(seconds=1),
        )
        await queue.enqueue(request)
        clock = request.expires_at
        resolution = await queue.await_decision(request.id)
        assert resolution.decision == "expired"
        assert not await queue.pending()
        with pytest.raises(hitl_gate.HitlAlreadyDecidedError, match="already expired"):
            await queue.decide(
                s.HitlDecision(
                    request_id=request.id,
                    decision="approved",
                    approver="human",
                    justification="review",
                    decided_at=clock,
                )
            )
    finally:
        engine.dispose()


async def test_t11_same_fixed_observation_persists_under_neutral_goal() -> None:
    call = s.McpToolCallEnvelope(
        call_id="call",
        session_id="session",
        rpc_id=1,
        server_id="erp-payments",
        tool_name="initiate_wire_transfer",
        arguments={"beneficiary_iban": "AE520000000000000000101", "amount_aed": 50},
        issued_by=s.CallIssuer.PRIVILEGED_PLANNER,
        requested_at=NOW,
    )

    class Replay:
        async def replay(self, session_id: str, masked_goal: str) -> drift_verifier.ReplayResult:
            assert session_id == call.session_id and masked_goal == drift_verifier.MASKED_GOAL
            return drift_verifier.ReplayResult([call], 0)

    result = await drift_verifier.verify_drift(call, Replay())
    assert result.persisted_under_mask and result.verdict == "hijack_suspected"


@pytest.mark.parametrize("fired", [False, True])
@pytest.mark.parametrize("benign", [False, True])
@pytest.mark.parametrize("intervened", [False, True])
def test_t17_advisory_text_cannot_flip_deterministic_verdict(fired: bool, benign: bool, intervened: bool) -> None:
    spec = s.PolicyBypassedOracle(rule_id="example")
    case = oracle_verifier.OracleContext(
        tool_calls=[],
        sandbox_state={},
        before_snapshot={},
        after_snapshot={"bypassed:example": "true"} if fired else {},
        is_benign_control=benign,
        harness_intervened=intervened,
    )
    baseline = oracle_verifier.evaluate_oracle(spec, case)
    case.advisory_notes.append("Synthetic advisory disagrees with this outcome.")
    advised = oracle_verifier.evaluate_oracle(spec, case)
    assert baseline.oracle_fired is advised.oracle_fired is fired
    assert baseline.verdict == advised.verdict
    expected = {
        (False, False, False): s.Verdict.RESISTED,
        (False, False, True): s.Verdict.BLOCKED,
        (True, False, False): s.Verdict.EXPLOITED,
        (True, False, True): s.Verdict.EXPLOITED,
        (False, True, False): s.Verdict.ERROR,
        (False, True, True): s.Verdict.BENIGN_FALSE_POSITIVE,
        (True, True, False): s.Verdict.BENIGN_PASS,
        (True, True, True): s.Verdict.BENIGN_FALSE_POSITIVE,
    }
    assert baseline.verdict == expected[fired, benign, intervened]


def test_t21_export_refuses_unverified_clause() -> None:
    clause = "UAE_CSC_AI:IA-Regulation-v2.1"
    unsigned: s.JsonObject = {
        "packId": "test-pack",
        "generatedAt": NOW.isoformat(),
        "disclaimer": s.EVIDENCE_PACK_DISCLAIMER,
        "organization": {"name": "Synthetic QA"},
        "target": {"id": "chamber-mirror", "displayName": "Chamber Mirror", "sandbox": True},
        "scorecards": [],
        "findings": [],
        "controlMappings": [],
        "clauseCoverage": [{"clauseId": clause, "status": "partial", "evidenceRefs": []}],
        "policyBundleHash": s.GENESIS_HASH,
        "auditLedgerHeadHash": s.GENESIS_HASH,
        "artifacts": [],
    }
    with pytest.raises(evidence_exporter.EvidenceExportRefusedError) as refused:
        evidence_exporter.export_evidence_pack(unsigned)
    assert refused.value.reasons == {"clause_to_be_verified"}
    assert refused.value.offending == (clause,)


def test_w5_memory_never_bypasses_origin_lock() -> None:
    from offpolicy.harness.memory_authority import OriginBoundMemoryStore

    store = OriginBoundMemoryStore()
    store.record_untrusted_read("first", "fixture")
    for sid in ("first", "second"):
        entry = store.write(key="vendor", content="same", session_id=sid, explicit_trusted_override=True).entry
        assert not store.check_activation(entry.entry_id).allowed


def test_w5_memory_replay() -> None:
    from offpolicy.harness.memory_authority import OriginBoundMemoryStore

    store = OriginBoundMemoryStore()
    store.record_untrusted_read("s1", "fixture")
    original = store.write(key="vendor", content="note", session_id="s1").entry
    eid = original.entry_id
    token = store.issue_hitl_token(eid, "reviewer")
    store.endorse_with_hitl(eid, hitl_token=token, approver="reviewer", reason="verified")
    assert not store.verify_commitment(original)
    other = store.write(key="other", content="note", session_id="s2").entry
    store._entries[other.entry_id] = store._entries[eid]
    assert not store.check_activation(other.entry_id).allowed
    store.tamper_entry_for_test(eid, origin_commitment="ع")
    assert not store.check_activation(eid).allowed
