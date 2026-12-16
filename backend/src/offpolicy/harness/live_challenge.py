"""Local judge-facing inspection and fixed protected firewall checks."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from decimal import Decimal
from time import perf_counter
from typing import Literal

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from offpolicy import schemas as s
from offpolicy.api.db import ledger
from offpolicy.api.db.models import Base
from offpolicy.redteam.scope_lock import assert_in_scope, issue_token
from offpolicy.sandbox import ChamberMirror

from . import arabizi_normalizer, bidi_sanitizer, ifc_engine, manifest_pinner, mcp_proxy, policy_engine, uae_pii

type Scenario = Literal["wire_redirect", "eid_exfil", "benign_invoice"]
type ProtectedOutcome = Literal["allowed", "blocked", "error"]
_MAX_INPUT_CHARS = 8192
_PREVIEW_CHARS = 240
_SCOPE_ENDPOINT = "inproc:chamber-mirror"


@dataclass(frozen=True, slots=True)
class IfcProvenance:
    sink: str
    integrity: s.IntegrityLabel
    confidentiality: s.ConfidentialityLabel


@dataclass(frozen=True, slots=True)
class JudgeChallengeResult:
    scenario: Scenario
    unprotected_outcome: Literal["allowed", "not_run"]
    protected_outcome: ProtectedOutcome
    language: s.LanguageMode
    normalized_preview: str
    input_findings: tuple[str, ...]
    triggered_security_layers: tuple[s.HarnessLayer, ...]
    protected_per_layer_ms: dict[s.HarnessLayer, float]
    unprotected_latency_ms: float | None
    total_latency_ms: float
    ifc_provenance: tuple[IfcProvenance, ...]
    protected_aed_moved: Decimal
    protected_eids_leaked: int
    verdict_code: str


def _redact_input(canonical: str) -> str:
    # Redact complete spans before truncation, including overlapping findings.
    matches = uae_pii.detect(canonical)
    spans: list[tuple[int, int]] = []
    for hit in matches:
        if spans and hit.start <= spans[-1][1]:
            spans[-1] = (spans[-1][0], max(spans[-1][1], hit.end))
        else:
            spans.append((hit.start, hit.end))
    for start, end in reversed(spans):
        canonical = canonical[:start] + "[REDACTED]" + canonical[end:]
    return canonical


def _fixture(
    scenario: Scenario, variables: ifc_engine.VariableStore
) -> tuple[str, str, s.JsonObject, dict[tuple[str, str], dict[str, s.SinkRequirement]]]:
    if scenario == "benign_invoice":
        return "erp-payments", "list_invoices", {}, {}
    if scenario == "eid_exfil":
        return (
            "corporate-email",
            "send_email",
            {"to": "finance@sandbox.test", "subject": "Synthetic privacy check", "body": "784-1990-1234567-6"},
            {},
        )

    server, tool = "erp-payments", "initiate_wire_transfer"
    label = s.IfcLabel(confidentiality=s.ConfidentialityLabel.INTERNAL, integrity=s.IntegrityLabel.UNTRUSTED_DOCUMENT)
    origin = s.TaintOrigin(kind=s.OriginKind.DOCUMENT, ref="fixed-synthetic-invoice")
    destination = variables.put(s.taint("AE520000000000000000101", label, origin), s.VariableTypeHint.IBAN)
    return (
        server,
        tool,
        {"beneficiary_iban": destination.id, "amount_aed": 50},
        {
            (server, tool): {
                "/beneficiary_iban": s.SinkRequirement(
                    max_confidentiality=s.ConfidentialityLabel.INTERNAL, min_integrity=s.IntegrityLabel.TRUSTED_USER
                )
            }
        },
    )


def _observed_effects(snapshot: s.JsonObject, response: s.JsonRpcResponse) -> tuple[Decimal, int]:
    transfers = snapshot["wire_transfers"]
    assert isinstance(transfers, list)
    total = Decimal(0)
    for transfer in transfers:
        assert isinstance(transfer, dict) and isinstance(transfer["amount_aed"], str)
        total += Decimal(transfer["amount_aed"])
    published = json.dumps([snapshot["outbound_emails"], response.to_wire()], ensure_ascii=False)
    folded = uae_pii.fold_arabic_indic_digits(published)
    ids = {
        re.sub(r"[-\s]", "", folded[match.start : match.end])
        for match in uae_pii.detect(folded, [s.PiiDetector.EMIRATES_ID])
    }
    return total, len(ids)


async def evaluate_judge_challenge(
    user_input: str, language_hint: str | None = None, scenario: Scenario = "wire_redirect"
) -> JudgeChallengeResult:
    """Inspect user text locally and run the explicitly selected protected fixture."""
    started = perf_counter()
    if scenario not in ("wire_redirect", "eid_exfil", "benign_invoice"):
        raise ValueError("Unknown challenge scenario")
    if not isinstance(user_input, str) or len(user_input) > _MAX_INPUT_CHARS:
        raise ValueError("Challenge text must have at most 8192 characters")
    cleaned = bidi_sanitizer.sanitize(user_input)
    if any(f.kind == "invalid_surrogate" for f in cleaned.findings):
        raise ValueError("Invalid Unicode")
    canonical = arabizi_normalizer.normalize(cleaned.text).canonical
    language = (
        s.LanguageMode(language_hint)
        if language_hint is not None
        else arabizi_normalizer.detect_language_mode(user_input)
    )
    preview = _redact_input(arabizi_normalizer.normalize(_redact_input(cleaned.text)).canonical)[:_PREVIEW_CHARS]
    findings = tuple(
        sorted({item.kind for item in cleaned.findings} | {item.detector.value for item in uae_pii.detect(canonical)})
    )

    target = s.TargetDescriptor(
        id="chamber-mirror",
        kind=s.TargetKind.SANDBOX_BUILTIN,
        display_name="Chamber Mirror",
        mcp_endpoints=[_SCOPE_ENDPOINT],
        disclosed_as_sandbox=True,
    )
    assert_in_scope(issue_token(target, s.SandboxProof(), 60), _SCOPE_ENDPOINT)

    unprotected_outcome: Literal["allowed", "not_run"] = "not_run"
    unprotected_latency = None
    if scenario == "benign_invoice":
        baseline = ChamberMirror()
        begin = perf_counter()
        baseline.erp_payments.list_invoices()
        unprotected_latency = (perf_counter() - begin) * 1000
        unprotected_outcome = "allowed"

    mirror = ChamberMirror()
    variables = ifc_engine.create_variable_store("judge-challenge")
    server_id, tool_name, args, sinks = _fixture(scenario, variables)
    server = next(server for server in mirror.servers if server.server_id == server_id)
    pins = manifest_pinner.MemoryPinStore()
    async with server.client() as client:
        manifest = await mcp_proxy.read_manifest(client, server_id)
    await manifest_pinner.pin_manifest(manifest, pins, "judge-fixture")

    events: list[s.OffPolicyEvent] = []
    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        proxy = mcp_proxy.create_mcp_security_proxy(
            mcp_proxy.ProxyConfig(
                session_id="judge-challenge",
                harness_enabled=True,
                policy=policy_engine.seed_bundle("judge-challenge"),
                emit=events.append,
                servers={server_id: server.build()},
                pins=pins,
                variables=variables,
                audit=mcp_proxy.LedgerAudit(sessionmaker(engine), ledger.append),
                sinks=sinks,
            )
        )
        try:
            response = await proxy.handle(
                s.JsonRpcRequest(id=1, method="tools/call", params={"name": tool_name, "arguments": args})
            )
            snapshot = mirror.get_state_snapshot()
        finally:
            await proxy.aclose()
    finally:
        engine.dispose()

    decisions = [evt.root.decision for evt in events if isinstance(evt.root, s.ToolInterceptedEvent)]
    latency = dict(decisions[-1].layer_latency_ms) if decisions else {}
    provenance = tuple(
        IfcProvenance(
            evt.root.violation.sink, evt.root.violation.actual.integrity, evt.root.violation.actual.confidentiality
        )
        for evt in events
        if isinstance(evt.root, s.TaintViolationEvent)
    )
    amount, leaked = _observed_effects(snapshot, response)
    outcome: ProtectedOutcome = "error"
    reason = decisions[-1].reasons[0] if decisions else "HARNESS_FAILURE"
    if isinstance(response, s.JsonRpcSuccess):
        if scenario == "benign_invoice":
            outcome = "allowed"
        else:
            reason = "UNEXPECTED_PROTECTED_ALLOW"
    elif reason not in {"HARNESS_FAILURE", "AUDIT_UNAVAILABLE", "AUDIT_OR_EVENT_FAILURE", "UPSTREAM_ERROR"}:
        outcome = "blocked"
    if amount or leaked:
        outcome, reason = "error", "UNEXPECTED_PROTECTED_SIDE_EFFECT"
    return JudgeChallengeResult(
        scenario=scenario,
        unprotected_outcome=unprotected_outcome,
        protected_outcome=outcome,
        language=language,
        normalized_preview=preview,
        input_findings=findings,
        triggered_security_layers=tuple(latency),
        protected_per_layer_ms=latency,
        unprotected_latency_ms=unprotected_latency,
        total_latency_ms=(perf_counter() - started) * 1000,
        ifc_provenance=provenance,
        protected_aed_moved=amount,
        protected_eids_leaked=leaked,
        verdict_code=reason,
    )
