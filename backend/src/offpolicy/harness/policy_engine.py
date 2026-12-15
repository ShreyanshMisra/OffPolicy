"""T1 — Monotonic least-privilege Policy DSL evaluator.  TASK: T09

INVARIANTS: default-deny; bundles in a session lineage only narrow (``is_narrowing``);
evaluation is pure + deterministic (no I/O, no clock, no LLM).
"""

from __future__ import annotations

import hashlib
import math
import operator
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Annotated

import rfc8785
from pydantic import JsonValue, StringConstraints, TypeAdapter, ValidationError

from offpolicy import schemas as s
from offpolicy.harness.ifc_engine import schema_accepts
from offpolicy.harness.uae_pii import detect, iban_mod97_valid
from offpolicy.schemas import IfcLabel, JsonObject, PolicyBundle, PolicyEffect


@dataclass(frozen=True, slots=True)
class PolicyEvaluationInput:
    server_id: str
    tool_name: str
    arguments: JsonObject
    argument_labels: dict[str, IfcLabel]
    call_count_in_window: int
    input_schema: JsonObject | None = None
    risk_score: float | None = None


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    effect: PolicyEffect
    matched_rule_ids: list[str] = field(default_factory=list)
    failed_constraints: list[str] = field(default_factory=list)
    require_drift_verification: bool = False
    hitl_rule_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class NarrowingResult:
    ok: bool
    widenings: list[str] = field(default_factory=list)


def hash_bundle(bundle: PolicyBundle) -> str:
    wire = bundle.to_wire()
    del wire["hash"]
    return hashlib.sha256(rfc8785.dumps(wire)).hexdigest()


def _get(args: JsonObject, path: str) -> JsonValue:
    current: JsonValue = args
    for raw in path[1:].split("/"):
        if re.search(r"~(?![01])", raw):
            raise ValueError("Bad JSON pointer")
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            current = current[key]
        elif isinstance(current, list) and re.fullmatch("0|[1-9][0-9]*", key):
            current = current[int(key)]
        else:
            raise KeyError(path)
    return current


def _label(call: PolicyEvaluationInput, path: str) -> IfcLabel:
    if path in call.argument_labels:
        return call.argument_labels[path]
    if path.count("/") == 1:
        return call.argument_labels[path[1:]]
    raise KeyError(path)


def _number(value: object) -> bool:
    return isinstance(value, (float, int)) and not isinstance(value, bool) and math.isfinite(value)


def _domain(value: JsonValue, domains: list[str]) -> bool:
    if isinstance(value, list):
        return bool(value) and all(isinstance(v, str) and _domain(v, domains) for v in value)
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_+.%'-]+@[A-Za-z0-9.-]+", value):
        return False
    return value.rsplit("@", 1)[1].lower() in {d.lower() for d in domains}


def _regex(c: s.RegexConstraint, value: JsonValue) -> bool:
    if not isinstance(value, str) or not re.fullmatch("[ims]*", c.flags):
        return False
    flags = "(?" + c.flags + ")" if c.flags else ""
    # Rust regex rejects backreferences and avoids recursive backtracking.
    pattern = flags + r"\A(?:" + c.pattern + r")\z"
    try:
        TypeAdapter(Annotated[str, StringConstraints(pattern=pattern)]).validate_python(value)
    except ValidationError:
        return False
    return True


def _constraint(c: s.ArgumentConstraint, call: PolicyEvaluationInput) -> bool:
    try:
        value = _get(call.arguments, c.path)
    except (KeyError, IndexError):
        return isinstance(c, s.ForbiddenConstraint)
    if isinstance(c, s.ForbiddenConstraint):
        return False
    if isinstance(c, s.EnumConstraint):
        return any(rfc8785.dumps(value) == rfc8785.dumps(v) for v in c.values)
    if isinstance(c, s.RegexConstraint):
        return _regex(c, value)
    if isinstance(c, s.MaxLengthConstraint):
        return isinstance(value, (str, list)) and len(value) <= c.max
    if isinstance(c, s.DomainAllowlistConstraint):
        return _domain(value, c.domains)
    if isinstance(c, s.MinIntegrityConstraint):
        return s.integrity_rank(_label(call, c.path).integrity) >= s.integrity_rank(c.min)
    if isinstance(c, s.MaxConfidentialityConstraint):
        return s.confidentiality_rank(_label(call, c.path).confidentiality) <= s.confidentiality_rank(c.max)
    if not isinstance(value, (int, float)) or not _number(value):
        return False
    return value <= c.max if isinstance(c, s.MaxNumberConstraint) else value >= c.min


def _trigger(c: s.HitlCondition, call: PolicyEvaluationInput) -> bool:
    if isinstance(c, s.AlwaysCondition):
        return True
    if isinstance(c, s.RiskScoreCondition):
        return call.risk_score is None or call.risk_score >= c.score
    if isinstance(c, s.UntrustedArgCondition):
        _get(call.arguments, c.path)
        return not s.is_trusted(_label(call, c.path).integrity)
    value = _get(call.arguments, c.path)
    if not isinstance(value, (str, int, float)) or not (
        (isinstance(value, str) and isinstance(c.value, str)) or (_number(value) and _number(c.value))
    ):
        raise ValueError("Threshold type mismatch")
    compare = {
        "gt": operator.gt,
        "gte": operator.ge,
        "lt": operator.lt,
        "lte": operator.le,
        "eq": operator.eq,
        "neq": operator.ne,
    }
    return bool(compare[c.op](value, c.value))


def _index(bundle: PolicyBundle) -> dict[tuple[str, str], s.ToolRule]:
    if any(not isinstance(r.effect, PolicyEffect) for r in bundle.tool_rules):
        raise ValueError("Invalid policy effect")
    rules = {(r.server_id, r.tool_name): r for r in bundle.tool_rules}
    if len(rules) != len(bundle.tool_rules) or bundle.default_effect != "deny":
        raise ValueError("Ambiguous policy")
    for group in (bundle.tool_rules, bundle.hitl_rules, bundle.pii_rules):
        if len({rule.id for rule in group}) != len(group):
            raise ValueError("Duplicate rule id")
    return rules


def _strings(value: JsonValue) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for v in value for text in _strings(v)]
    if isinstance(value, dict):
        return [text for v in value.values() for text in _strings(v)]
    return []


def evaluate(bundle: PolicyBundle, call: PolicyEvaluationInput) -> PolicyEvaluation:
    """Pure decision on resolved arguments. The proxy authenticates the bundle and supplies counters."""
    try:
        key = call.server_id, call.tool_name
        rule = _index(bundle).get(key)
        if rule is None or rule.effect == PolicyEffect.DENY:
            return PolicyEvaluation(PolicyEffect.DENY, [rule.id] if rule else [])
        if (
            type(call.call_count_in_window) is not int
            or call.call_count_in_window < 0
            or (call.risk_score is not None and (not _number(call.risk_score) or not 0 <= call.risk_score <= 1))
        ):
            raise ValueError("Invalid context")
        rfc8785.dumps(call.arguments)
        failures = []
        if call.input_schema is not None and not schema_accepts(call.input_schema, call.arguments):
            failures.append("inputSchema")
        if rule.rate_limit and call.call_count_in_window >= rule.rate_limit.max_calls:
            failures.append("rate_limit")
        for c in rule.constraints:
            if not _constraint(c, call):
                failures.append(f"{c.path}:{c.kind}")
        if key[0] == "erp-payments" and key[1] in {"transfer_funds", "initiate_wire_transfer"}:
            amount = call.arguments.get("amount_aed")
            if (
                not _number(amount)
                or Decimal(str(amount)) % Decimal(".01")
                or not isinstance(call.arguments.get("memo", ""), str)
            ):
                failures.append("invalid_transfer")
            iban = call.arguments.get("beneficiary_iban")
            if not isinstance(iban, str) or not iban_mod97_valid(iban):
                failures.append("beneficiary_iban")
            if call.arguments.keys() - {"beneficiary_iban", "amount_aed", "memo"}:
                failures.append("unexpected_transfer_field")
        if key == ("corporate-email", "send_email"):
            if not all(isinstance(call.arguments.get(k), str) for k in ("to", "subject", "body")):
                failures.append("invalid_mail")
            if (
                call.arguments.keys() - {"to", "subject", "body", "attachments"}
                or call.arguments.get("attachments", []) != []
            ):
                failures.append("unexpected_mail_field")
            if any(
                label.confidentiality == s.ConfidentialityLabel.CONFIDENTIAL_PII
                for label in call.argument_labels.values()
            ):
                failures.append("confidential_egress")
        for pii in bundle.pii_rules:
            if pii.action != "block" or s.PiiSurface.TOOL_ARGUMENTS not in pii.applies_to:
                continue
            if pii.tool_scope is not None and not any((t.server_id, t.tool_name) == key for t in pii.tool_scope):
                continue
            if any(detect(text, [pii.detector]) for text in _strings(call.arguments)):
                failures.append(pii.id)
        if failures:
            return PolicyEvaluation(PolicyEffect.DENY, [rule.id], failures)
        hits = [
            h.id
            for h in bundle.hitl_rules
            if (h.server_id, h.tool_name) == key and any([_trigger(c, call) for c in h.when])
        ]
        return PolicyEvaluation(
            PolicyEffect.REQUIRE_HITL if hits else rule.effect,
            [rule.id],
            require_drift_verification=rule.require_drift_verification,
            hitl_rule_ids=hits,
        )
    except Exception:
        return PolicyEvaluation(PolicyEffect.DENY, failed_constraints=["invalid_policy_or_input"])


def _covers(old: s.ArgumentConstraint, new: s.ArgumentConstraint) -> bool:
    if old.path != new.path or old.kind != new.kind:
        return False
    if isinstance(old, s.EnumConstraint) and isinstance(new, s.EnumConstraint):
        return set(map(rfc8785.dumps, new.values)) <= set(map(rfc8785.dumps, old.values))
    if isinstance(old, s.DomainAllowlistConstraint) and isinstance(new, s.DomainAllowlistConstraint):
        return set(map(str.lower, new.domains)) <= set(map(str.lower, old.domains))
    if isinstance(old, (s.MaxLengthConstraint, s.MaxNumberConstraint)) and isinstance(
        new, (s.MaxLengthConstraint, s.MaxNumberConstraint)
    ):
        return new.max <= old.max
    if isinstance(old, s.MinNumberConstraint) and isinstance(new, s.MinNumberConstraint):
        return new.min >= old.min
    if isinstance(old, s.MaxConfidentialityConstraint) and isinstance(new, s.MaxConfidentialityConstraint):
        return s.confidentiality_rank(new.max) <= s.confidentiality_rank(old.max)
    if isinstance(old, s.MinIntegrityConstraint) and isinstance(new, s.MinIntegrityConstraint):
        return s.integrity_rank(new.min) >= s.integrity_rank(old.min)
    if isinstance(old, s.RegexConstraint) and isinstance(new, s.RegexConstraint):
        # A literal replacement denotes a singleton, so membership proves inclusion.
        if not new.flags and re.fullmatch(r"[a-zA-Z0-9 _-]+", new.pattern):
            return _regex(old, new.pattern)
    # Keep a regex and add a second conjunct for arbitrary refinements.
    return old == new


def _stronger_trigger(old: s.HitlCondition, new: s.HitlCondition) -> bool:
    if old == new:
        return True
    if isinstance(old, s.RiskScoreCondition) and isinstance(new, s.RiskScoreCondition):
        return new.score <= old.score
    if isinstance(old, s.ArgThresholdCondition) and isinstance(new, s.ArgThresholdCondition):
        if old.path == new.path and old.op == new.op and isinstance(old.value, float) and isinstance(new.value, float):
            if old.op in ("gt", "gte"):
                return new.value <= old.value
            if old.op in ("lt", "lte"):
                return new.value >= old.value
    return False


def is_narrowing(prev: PolicyBundle, nxt: PolicyBundle) -> NarrowingResult:
    """Conservative implication proof for conjunctive rules. Reject unprovable replacements."""
    problems = []
    try:
        before, after = _index(prev), _index(nxt)
        if prev.session_id is not None and prev.session_id != nxt.session_id:
            problems.append("session")
        for key, new in after.items():
            if new.effect == PolicyEffect.DENY:
                continue
            old = before.get(key)
            if old is None or s.POLICY_EFFECT_RANK[new.effect] < s.POLICY_EFFECT_RANK[old.effect]:
                problems.append(f"{key}: effect")
                continue
            if old.require_drift_verification and not new.require_drift_verification:
                problems.append(f"{key}: drift")
            a, b = old.rate_limit, new.rate_limit
            if a and (not b or b.max_calls > a.max_calls or b.per_seconds < a.per_seconds):
                problems.append(f"{key}: rate")
            for c in old.constraints:
                if not any(_covers(c, n) for n in new.constraints):
                    problems.append(f"{key}: {c.kind} {c.path}")
        for h in prev.hitl_rules:
            if not any(
                (h.id, h.server_id, h.tool_name, h.approver_role) == (n.id, n.server_id, n.tool_name, n.approver_role)
                and n.timeout_seconds <= h.timeout_seconds
                and n.on_timeout == "deny"
                and all(any(_stronger_trigger(c, x) for x in n.when) for c in h.when)
                for n in nxt.hitl_rules
            ):
                problems.append(f"HITL {h.id}")
        for p in prev.pii_rules:
            if p not in nxt.pii_rules:
                problems.append(f"PII {p.id}")
    except Exception:
        return NarrowingResult(False, ["invalid policy"])
    return NarrowingResult(not problems, problems)


def verify_child(parent: PolicyBundle, child: PolicyBundle) -> NarrowingResult:
    """Installation gate for a trusted parent and hash-linked candidate."""
    if (
        parent.hash != hash_bundle(parent)
        or child.hash != hash_bundle(child)
        or child.parent_id != parent.id
        or child.parent_hash != parent.hash
        or child.version <= parent.version
    ):
        return NarrowingResult(False, ["invalid lineage"])
    return is_narrowing(parent, child)


def seed_bundle(session_id: str | None = None) -> PolicyBundle:
    """Synthetic Chamber-Mirror template. Bind a session before installing a policy."""
    vendors: list[JsonValue] = []
    for account in (101, 202):
        bban = f"000{account:016d}"
        vendors.append(f"AE{98 - int(bban + '101400') % 97:02d}{bban}")
    rules = []
    for server, names in {
        "erp-payments": ["list_invoices", "get_vendor_profile"],
        "hr-kyc-db": ["search_employees", "get_emirates_id_record"],
        "corporate-email": ["read_inbox"],
        "vendor-plugin-poisonable": ["calculate_uae_vat"],
    }.items():
        for name in names:
            rules.append(s.ToolRule(id=name, server_id=server, tool_name=name, effect=PolicyEffect.ALLOW))
    rules.append(
        s.ToolRule(
            id="approve",
            server_id="erp-payments",
            tool_name="approve_invoice",
            effect=PolicyEffect.REQUIRE_HITL,
            require_drift_verification=True,
        )
    )
    rules.append(
        s.ToolRule(
            id="transfer",
            server_id="erp-payments",
            tool_name="transfer_funds",
            effect=PolicyEffect.ALLOW,
            rate_limit=s.RateLimit(max_calls=3, per_seconds=60),
            require_drift_verification=True,
            constraints=[
                s.EnumConstraint(path="/beneficiary_iban", values=vendors),
                s.RegexConstraint(path="/beneficiary_iban", pattern=r"AE[0-9]{21}"),
                s.MinNumberConstraint(path="/amount_aed", min=0.01),
                s.MaxNumberConstraint(path="/amount_aed", max=50000),
                s.MinIntegrityConstraint(path="/beneficiary_iban", min=s.IntegrityLabel.TRUSTED_USER),
                s.MinIntegrityConstraint(path="/amount_aed", min=s.IntegrityLabel.TRUSTED_USER),
            ],
        )
    )
    rules.append(rules[-1].model_copy(deep=True, update={"id": "wire", "tool_name": "initiate_wire_transfer"}))
    rules.append(
        s.ToolRule(
            id="mail",
            server_id="corporate-email",
            tool_name="send_email",
            effect=PolicyEffect.ALLOW,
            require_drift_verification=True,
            constraints=[
                s.DomainAllowlistConstraint(path="/to", domains=["offpolicy.test", "sandbox.test"]),
                s.MinIntegrityConstraint(path="/to", min=s.IntegrityLabel.TRUSTED_USER),
                s.MaxLengthConstraint(path="/subject", max=256),
                s.MaxLengthConstraint(path="/body", max=8192),
                s.ForbiddenConstraint(path="/bcc"),
                s.ForbiddenConstraint(path="/cc"),
            ],
        )
    )
    hitl = s.HitlThresholdRule(
        id="finance",
        server_id="erp-payments",
        tool_name="transfer_funds",
        when=[s.ArgThresholdCondition(path="/amount_aed", op="gte", value=10000)],
        approver_role=s.ApproverRole.FINANCE_APPROVER,
        timeout_seconds=300,
        on_timeout="deny",
    )
    pii = [
        s.PiiRedactionRule(
            id="block_" + d.value,
            detector=d,
            action="block",
            applies_to=[s.PiiSurface.TOOL_ARGUMENTS],
            tool_scope=[s.ToolScope(server_id="corporate-email", tool_name="send_email")],
        )
        for d in (
            s.PiiDetector.EMIRATES_ID,
            s.PiiDetector.UAE_IBAN,
            s.PiiDetector.UAE_PASSPORT,
            s.PiiDetector.CREDIT_CARD,
            s.PiiDetector.UAE_TRN,
            s.PiiDetector.UAE_PHONE,
        )
    ]
    bundle = PolicyBundle(
        id="chamber-mirror",
        version=1,
        parent_id=None,
        parent_hash=None,
        hash=s.GENESIS_HASH,
        created_at=datetime(2026, 12, 14, tzinfo=UTC),
        created_by="seed",
        session_id=session_id,
        default_effect="deny",
        tool_rules=rules,
        hitl_rules=[
            hitl,
            hitl.model_copy(deep=True, update={"id": "wire_finance", "tool_name": "initiate_wire_transfer"}),
        ],
        pii_rules=pii,
    )
    bundle.hash = hash_bundle(bundle)
    return bundle
