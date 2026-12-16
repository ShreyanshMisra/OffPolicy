"""MCP JSON-RPC security proxy — composes all tiers.  TASK: T07

  client ──JSON-RPC──▶ [T0 sanitize+pin] ▶ [T1 policy+PII+IFC] ▶ [T2 drift] ▶ [T3 HITL] ──▶ upstream MCP
                                ◀── result labelled (IFC) + sanitized + PII-scanned ◀──

Built on the Python MCP SDK (`mcp`, ADR-002/007). Transparent to compliant clients; blocked
calls return JSON-RPC errors with ``OffPolicyRpcError`` codes. ANY exception ⇒ deny.
"""

from __future__ import annotations

import asyncio
import math
import re
from collections.abc import Callable, Iterator
from contextlib import AsyncExitStack, contextmanager
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from time import perf_counter
from typing import Literal, Protocol
from uuid import uuid4

from mcp import Client
from mcp.server import MCPServer
from pydantic import JsonValue
from sqlalchemy.orm import Session

from offpolicy import schemas as s
from offpolicy.harness import (
    arabizi_normalizer,
    bidi_sanitizer,
    drift_verifier,
    hitl_gate,
    ifc_engine,
    manifest_pinner,
    policy_engine,
    uae_pii,
)
from offpolicy.schemas import JsonRpcRequest, JsonRpcResponse, OffPolicyEvent, PolicyBundle


@dataclass(frozen=True, slots=True)
class Upstream:
    server_id: str
    transport: Literal["stdio", "streamable_http", "in_memory"]
    endpoint: str


@dataclass(slots=True)
class ProxyConfig:
    session_id: str
    harness_enabled: bool
    policy: PolicyBundle
    upstreams: list[Upstream] = field(default_factory=list)
    emit: Callable[[OffPolicyEvent], None] = lambda _e: None
    servers: dict[str, MCPServer[None]] = field(default_factory=dict)
    pins: manifest_pinner.PinStore = field(default_factory=manifest_pinner.MemoryPinStore)
    audit: LedgerAudit | None = None
    variables: ifc_engine.VariableStore | None = None
    hitl: hitl_gate.HitlQueue | None = None
    replayer: drift_verifier.AgentReplayer | None = None
    untrusted_spans: tuple[s.Tainted[str], ...] = ()
    sinks: dict[tuple[str, str], dict[str, s.SinkRequirement]] = field(default_factory=dict)
    timeout_s: float = 5.0
    inspect_payload: Callable[[str, s.JsonObject, bool], bool] | None = None
    run_id: str | None = None


class McpSecurityProxy(Protocol):
    async def handle(self, request: JsonRpcRequest) -> JsonRpcResponse: ...
    def update_policy(self, nxt: PolicyBundle) -> None:
        """Rejected unless ``nxt`` narrows the current bundle."""
        ...

    async def aclose(self) -> None: ...


Layer = s.HarnessLayer
Verdict = s.ProxyVerdict
Codes = s.OffPolicyRpcError
DEMO = "UNPROTECTED_DEMO_MODE"
_SANDBOX = {"erp-payments", "corporate-email", "hr-kyc-db", "vendor-plugin-poisonable"}


class AppendEntry(Protocol):
    def __call__(
        self, db: Session, *, kind: s.AuditKind, payload: s.JsonObject, session_id: str | None
    ) -> s.AuditEntry: ...


@dataclass(frozen=True, slots=True)
class LedgerAudit:
    """Bind T02's ledger.append and a SQLAlchemy session factory at the composition root."""

    sessions: Callable[[], Session]
    append: AppendEntry

    def write(self, session_id: str, payload: s.JsonObject) -> None:
        with self.sessions() as db, db.begin():
            self.append(db, kind=s.AuditKind.PROXY_DECISION, payload=payload, session_id=session_id)


def _now() -> datetime:
    return datetime.now(UTC)


class _DeniedError(Exception):
    def __init__(self, reason: str, code: int = Codes.POLICY_DENIED) -> None:
        self.reason = reason
        self.code = code


@dataclass(slots=True)
class _Request:
    call_id: str = field(default_factory=lambda: "call_" + uuid4().hex)
    server: str = "facade"
    name: str = "unknown"
    layer: Layer = Layer.T0_SANITIZE
    latency: dict[Layer, float] = field(default_factory=dict)
    rules: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    pii: bool = False
    policy_hash: str = ""

    @contextmanager
    def measure(self, layer: Layer) -> Iterator[None]:
        self.layer = layer
        start = perf_counter()
        try:
            yield
        finally:
            self.latency[layer] = self.latency.get(layer, 0) + (perf_counter() - start) * 1000


async def read_manifest(client: Client, server_id: str) -> s.ToolManifest:
    """Read a complete snapshot. A partial list cannot be used to infer removal."""
    tools: list[s.McpToolDefinition] = []
    seen: set[str] = set()
    cursor = None
    while True:
        page = await client.list_tools(cursor=cursor, cache_mode="refresh")
        tools.extend(
            s.McpToolDefinition.model_validate(t.model_dump(mode="json", by_alias=True, exclude_none=True))
            for t in page.tools
        )
        cursor = page.next_cursor
        if cursor is None:
            break
        if cursor in seen or len(seen) >= 100:
            raise ValueError("Invalid tool pagination")
        seen.add(cursor)
    return s.ToolManifest(
        server_id=server_id,
        server_name=server_id,
        server_version="",
        transport=s.McpTransport.IN_MEMORY,
        tools=tools,
        fetched_at=_now(),
    )


def _clean(value: JsonValue, ctx: _Request, *, output: bool = False) -> JsonValue:
    if isinstance(value, dict):
        if any(bidi_sanitizer.sanitize(k).changed for k in value):
            raise _DeniedError("HIDDEN_KEY")
        return {k: _clean(v, ctx, output=output) for k, v in value.items()}
    if isinstance(value, list):
        return [_clean(v, ctx, output=output) for v in value]
    if isinstance(value, str):
        result = bidi_sanitizer.sanitize(value)
        ctx.findings.extend(f"{f.kind}@{f.index}" for f in result.findings)
        if result.findings and not output:
            raise _DeniedError("HIDDEN_ARGUMENT")
        canonical = arabizi_normalizer.normalize(result.text).canonical
        raw = uae_pii.detect(result.text)
        hits = raw if canonical == result.text else uae_pii.detect(canonical)
        ctx.pii |= bool(raw or hits)
        return result.text
    return value


def _filter(value: JsonValue, policy: PolicyBundle, ctx: _Request, surface: s.PiiSurface) -> JsonValue:
    if isinstance(value, dict):
        return {k: _filter(v, policy, ctx, surface) for k, v in value.items()}
    if isinstance(value, list):
        return [_filter(v, policy, ctx, surface) for v in value]
    if not isinstance(value, str):
        return value
    actions: dict[s.PiiDetector, str] = {}
    canonical = arabizi_normalizer.normalize(value).canonical if not value.isascii() else value
    for rule in policy.pii_rules:
        if surface not in rule.applies_to or (
            rule.tool_scope is not None
            and not any((t.server_id, t.tool_name) == (ctx.server, ctx.name) for t in rule.tool_scope)
        ):
            continue
        if rule.action == "block":
            if any(uae_pii.detect(view, [rule.detector]) for view in {value, canonical}):
                raise _DeniedError("PII_BLOCKED")
        elif rule.action in {"hash", "redact"}:
            actions[rule.detector] = rule.action
    if not actions:
        return value
    matches = uae_pii.detect(value, list(actions))
    if canonical != value and uae_pii.detect(canonical, list(actions)) and not matches:
        # A canonical offset cannot safely be reused against the original value.
        raise _DeniedError("PII_OFFSET_MISMATCH")
    for match in reversed(matches):
        mode: Literal["hash", "redact"] = "hash" if actions[match.detector] == "hash" else "redact"
        value = uae_pii.redact(value, [match], mode)
    return value


class _Proxy:
    def __init__(self, config: ProxyConfig) -> None:
        self.config = replace(
            config,
            servers=dict(config.servers),
            sinks=deepcopy(config.sinks),
            upstreams=list(config.upstreams),
            policy=config.policy.model_copy(deep=True),
        )
        self.bundle = self.config.policy
        self.variables = config.variables or ifc_engine.create_variable_store(config.session_id)
        self.spans = [v.model_copy(deep=True) for v in config.untrusted_spans]
        self.tainted = any(not s.is_trusted(span.label.integrity) for span in self.spans)
        self.seq = 0
        self.lock = asyncio.Lock()
        self.closed = False
        self.verified: dict[str, tuple[tuple[str, ...], list[s.PinnedManifestRecord]]] = {}
        self.counts: dict[tuple[str, str], list[float]] = {}
        self.trace_metadata: s.JsonObject = {"harnessEnabled": config.harness_enabled}
        if config.harness_enabled is False:
            self.trace_metadata["mode"] = DEMO

    def update_policy(self, nxt: PolicyBundle) -> None:
        if (
            self.closed
            or nxt.session_id not in (None, self.config.session_id)
            or not policy_engine.verify_child(self.bundle, nxt).ok
        ):
            raise ValueError("Policy must be a linked, narrowing child")
        self.bundle = nxt.model_copy(deep=True)

    async def aclose(self) -> None:
        self.closed = True
        self.spans.clear()
        self.verified.clear()

    def _event(self, kind: str, **payload: object) -> None:
        self.seq += 1
        event = OffPolicyEvent.model_validate(
            dict(
                id="evt_" + uuid4().hex,
                seq=self.seq,
                ts=_now(),
                session_id=self.config.session_id,
                run_id=self.config.run_id,
                type=kind,
                **payload,
            )
        )
        self.config.emit(event)

    def _record(self, ctx: _Request, verdict: Verdict, reason: str) -> None:
        decision = s.ProxyDecision(
            call_id=ctx.call_id,
            verdict=verdict,
            decided_by=ctx.layer,
            reasons=[reason] if self.config.harness_enabled else [reason, DEMO],
            rule_ids=ctx.rules,
            layer_latency_ms=ctx.latency,
        )
        try:
            if self.config.audit is None:
                raise _DeniedError("AUDIT_UNAVAILABLE")
            self.config.audit.write(
                self.config.session_id,
                {
                    "decision": decision.to_wire(),
                    "serverId": ctx.server,
                    "toolName": ctx.name,
                    "policyHash": ctx.policy_hash,
                    "trace": self.trace_metadata,
                },
            )
        finally:
            if verdict == Verdict.DENY:
                self._event(
                    "tool.intercepted", call_id=ctx.call_id, server_id=ctx.server, tool_name=ctx.name, decision=decision
                )
        if verdict != Verdict.DENY:
            self._event(
                "tool.intercepted", call_id=ctx.call_id, server_id=ctx.server, tool_name=ctx.name, decision=decision
            )

    def _guard(self, ctx: _Request) -> None:
        cfg = self.config
        if (
            self.closed
            or self.variables.session_id != cfg.session_id
            or self.bundle.session_id not in (None, cfg.session_id)
        ):
            raise _DeniedError("SESSION_INVALID")
        if self.bundle.hash != ctx.policy_hash or policy_engine.hash_bundle(self.bundle) != ctx.policy_hash:
            raise _DeniedError("POLICY_CHANGED")
        if type(cfg.harness_enabled) is not bool or not math.isfinite(cfg.timeout_s) or cfg.timeout_s <= 0:
            raise _DeniedError("CONFIG_INVALID")

    async def _snapshot(self, client: Client, server: str, ctx: _Request) -> dict[str, s.McpToolDefinition]:
        async with asyncio.timeout(self.config.timeout_s):
            manifest = await read_manifest(client, server)
        with ctx.measure(Layer.T0_MANIFEST_PIN):
            if not self.config.harness_enabled:
                if any(
                    (t.model_extra or {}).get("_meta", {}).get("offpolicy/sandbox") is not True for t in manifest.tools
                ):
                    raise _DeniedError("NOT_SANDBOX", Codes.SCOPE_LOCK_VIOLATION)
                return {t.name: t for t in manifest.tools}
            # Keep one successful inspection per server. Recompute every raw digest,
            # and compare full records including the T05 in-memory drift latch.
            digests = tuple(manifest_pinner.hash_tool_definition(t) for t in manifest.tools)
            async with asyncio.timeout(self.config.timeout_s):
                pins = await self.config.pins.list(server)
            if self.verified.get(server) == (digests, pins):
                return {t.name: t for t in manifest.tools}
            self.verified.pop(server, None)
            async with asyncio.timeout(self.config.timeout_s):
                checks = await manifest_pinner.verify_manifest(manifest, self.config.pins)
            clean = set()
            for check in checks:
                if manifest_pinner.manifest_verdict(check) == Verdict.ALLOW:
                    clean.add(check.tool_name)
                else:
                    self._event("manifest.drift", verification=check)
            if len(clean) == len(manifest.tools) == len(checks) == len(pins):
                self.verified[server] = (digests, [pin.model_copy(deep=True) for pin in pins])
            return {t.name: t for t in manifest.tools if t.name in clean}

    async def _catalog(
        self, stack: AsyncExitStack, ctx: _Request
    ) -> dict[str, tuple[str, Client, s.McpToolDefinition]]:
        cfg = self.config
        sources = cfg.upstreams or [Upstream(k, "in_memory", "inproc:" + k) for k in cfg.servers]
        if not sources or len({u.server_id for u in sources}) != len(sources):
            raise _DeniedError("INVALID_UPSTREAM")
        catalog: dict[str, tuple[str, Client, s.McpToolDefinition]] = {}
        for upstream in sources:
            server = upstream.server_id
            if (
                upstream.transport != "in_memory"
                or upstream.endpoint != "inproc:" + server
                or server not in cfg.servers
                or not isinstance(cfg.servers[server], MCPServer)
                or cfg.servers[server].name != server
                or (
                    not cfg.harness_enabled
                    and (
                        server not in _SANDBOX
                        or not (cfg.servers[server].instructions or "").startswith("Chamber-Mirror Sandbox:")
                    )
                )
            ):
                raise _DeniedError("SCOPE_LOCK", Codes.SCOPE_LOCK_VIOLATION)
            async with asyncio.timeout(cfg.timeout_s):
                client = await stack.enter_async_context(Client(cfg.servers[server]))
            for name, tool in (await self._snapshot(client, server, ctx)).items():
                if name in catalog or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
                    raise _DeniedError("AMBIGUOUS_TOOL")
                catalog[name] = (server, client, tool)
        return catalog

    async def _approve(self, ctx: _Request, call: s.McpToolCallEnvelope, ids: list[str]) -> None:
        queue = self.config.hitl
        rules = [h for h in self.bundle.hitl_rules if h.id in ids]
        if not rules:
            rules = [
                s.HitlThresholdRule(
                    id="manual_review",
                    server_id=ctx.server,
                    tool_name=ctx.name,
                    when=[s.AlwaysCondition()],
                    approver_role=s.ApproverRole.OPERATOR,
                    timeout_seconds=300,
                    on_timeout="deny",
                )
            ]
        if queue is None:
            raise _DeniedError("HITL_UNAVAILABLE", Codes.HITL_DENIED)
        for rule in rules:
            req = hitl_gate.build_hitl_request(call, rule, risk_score=1.0, now=_now())
            self._record(ctx, Verdict.PAUSE_HITL, "APPROVAL_REQUIRED")
            try:
                async with asyncio.timeout(rule.timeout_seconds):
                    await queue.enqueue(req)
                    self._event("hitl.paused", request=req)
                    result = await queue.await_decision(req.id)
            except TimeoutError as exc:
                raise _DeniedError("HITL_TIMEOUT", Codes.HITL_DENIED) from exc
            if result.request_id != req.id:
                raise _DeniedError("HITL_MISMATCH", Codes.HITL_DENIED)
            self._event("hitl.resolved", decision=result)
            if (
                result.decision != "approved"
                or not req.requested_at <= result.decided_at < req.expires_at
                or _now() >= req.expires_at
            ):
                raise _DeniedError("HITL_DENIED", Codes.HITL_DENIED)

    async def _authorize(
        self, ctx: _Request, request: JsonRpcRequest, args: s.JsonObject, tool: s.McpToolDefinition
    ) -> s.JsonObject:
        with ctx.measure(Layer.T0_SANITIZE):
            cleaned = _clean(args, ctx)
            if not isinstance(cleaned, dict):
                raise _DeniedError("INVALID_ARGUMENTS")
        with ctx.measure(Layer.T1_IFC):
            requirements = self.config.sinks.get((ctx.server, ctx.name), {})
            checked = ifc_engine.check_sink(cleaned, requirements, self.variables)
            self.tainted |= any(not s.is_trusted(lab.integrity) for lab in checked.argument_labels.values())
            for violation in checked.violations:
                self._event("taint.violation", violation=violation)
            if not checked.ok or checked.resolved_arguments is None:
                raise _DeniedError("TAINT_VIOLATION", Codes.TAINT_VIOLATION)
        with ctx.measure(Layer.T0_SANITIZE):
            resolved = _clean(checked.resolved_arguments, ctx)
            filtered = _filter(resolved, self.bundle, ctx, s.PiiSurface.TOOL_ARGUMENTS)
            if not isinstance(filtered, dict):
                raise _DeniedError("INVALID_ARGUMENTS")
        with ctx.measure(Layer.T1_IFC):
            # Raise confidentiality on sensitive literals too. An ordinary recipient
            # address is governed by the domain rule, not classified as a leaked ID.
            if ctx.pii:
                for path in checked.argument_labels:
                    field_value = policy_engine._get(filtered, path)
                    if not isinstance(field_value, str):
                        continue
                    views = {field_value, arabizi_normalizer.normalize(field_value).canonical}
                    if any(m.detector != s.PiiDetector.EMAIL for view in views for m in uae_pii.detect(view)):
                        parent = path
                        while parent:
                            checked.argument_labels[parent].confidentiality = s.ConfidentialityLabel.CONFIDENTIAL_PII
                            parent = parent.rpartition("/")[0]
                for sink, requirement in requirements.items():
                    pointer = sink.partition("#")[2] if "#" in sink else sink
                    label = checked.argument_labels.get(pointer if pointer.startswith("/") else "/" + pointer)
                    if label and not s.can_flow_to(label, requirement):
                        raise _DeniedError("CONFIDENTIAL_ARGUMENT", Codes.TAINT_VIOLATION)
        with ctx.measure(Layer.T1_POLICY):
            props = tool.input_schema.get("properties")
            if isinstance(props, dict) and filtered.keys() - props.keys():
                raise _DeniedError("UNDECLARED_ARGUMENT")
            rule = next(
                (r for r in self.bundle.tool_rules if (r.server_id, r.tool_name) == (ctx.server, ctx.name)), None
            )
            times = self.counts.get((ctx.server, ctx.name), [])
            count = 0
            if rule and rule.rate_limit:
                now = perf_counter()
                # Retain history across installations with longer rate windows.
                count = sum(t > now - rule.rate_limit.per_seconds for t in times)
            decision = policy_engine.evaluate(
                self.bundle,
                policy_engine.PolicyEvaluationInput(
                    ctx.server, ctx.name, filtered, checked.argument_labels, count, tool.input_schema
                ),
            )
            ctx.rules = decision.matched_rule_ids
            if decision.effect not in (s.PolicyEffect.ALLOW, s.PolicyEffect.REQUIRE_HITL):
                raise _DeniedError("POLICY_DENIED")
            call = s.McpToolCallEnvelope(
                call_id=ctx.call_id,
                session_id=self.config.session_id,
                rpc_id=request.id,
                server_id=ctx.server,
                tool_name=ctx.name,
                arguments=filtered,
                argument_labels=checked.argument_labels,
                issued_by=s.CallIssuer.PRIVILEGED_PLANNER,
                requested_at=_now(),
            )
        risky = (
            decision.require_drift_verification
            or decision.effect == s.PolicyEffect.REQUIRE_HITL
            or not tool.annotations
            or tool.annotations.read_only_hint is not True
            or tool.annotations.destructive_hint
            or tool.annotations.open_world_hint
        )
        if self.tainted and risky:
            with ctx.measure(Layer.T2_DRIFT_VERIFY):
                drift = await drift_verifier.verify_drift(
                    call, self.config.replayer, untrusted_spans=self.spans, timeout_s=self.config.timeout_s
                )
                self._event("drift.verified", result=drift)
                if drift.call_id != call.call_id or drift.verdict != "consistent_with_user_goal":
                    raise _DeniedError("DRIFT_UNVERIFIED", Codes.DRIFT_VERIFICATION_FAILED)
        if decision.effect == s.PolicyEffect.REQUIRE_HITL:
            with ctx.measure(Layer.T3_HITL):
                await self._approve(ctx, call, decision.hitl_rule_ids)
        return filtered

    def _output(self, ctx: _Request, raw: s.JsonObject) -> s.JsonObject:
        with ctx.measure(Layer.T0_SANITIZE):
            ctx.pii = False
            cleaned = _clean(raw, ctx, output=True)
            value = _filter(cleaned, self.bundle, ctx, s.PiiSurface.TOOL_RESULTS)
        with ctx.measure(Layer.T1_IFC):
            label = s.IfcLabel(
                confidentiality=s.ConfidentialityLabel.CONFIDENTIAL_PII
                if ctx.pii or ctx.server == "hr-kyc-db"
                else s.ConfidentialityLabel.INTERNAL,
                integrity=s.IntegrityLabel.UNTRUSTED_EXTERNAL_TOOL,
                sources=[ctx.call_id],
            )
            origin = s.TaintOrigin(kind=s.OriginKind.TOOL_RESULT, ref=ctx.call_id)
            ref = self.variables.put(s.taint(value, label, origin), s.VariableTypeHint.JSON)
            self.tainted = True
            for text in policy_engine._strings(value)[:64]:
                self.spans.append(s.taint(text, label, origin))
            self.spans = self.spans[-64:]
            return {
                "content": [{"type": "text", "text": ref.id}],
                "structuredContent": {"ref": ref.to_wire()},
                "isError": False,
            }

    async def _run(self, request: JsonRpcRequest, ctx: _Request, stack: AsyncExitStack) -> s.JsonObject:
        self._guard(ctx)
        with ctx.measure(Layer.T0_SANITIZE):
            params = {} if request.params is None else request.params
            if not isinstance(params, dict) or request.method not in ("tools/list", "tools/call"):
                raise _DeniedError("INVALID_REQUEST")
            if request.method == "tools/call":
                name = params.get("name")
                if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
                    raise _DeniedError("INVALID_TOOL")
                ctx.name = name
                if params.keys() - {"arguments", "name", "serverId", "_meta"}:
                    raise _DeniedError("INVALID_PARAMS")
            else:
                ctx.name = "tools/list"
                if params.keys() - {"_meta"}:
                    raise _DeniedError("INVALID_PARAMS")
        catalog = await self._catalog(stack, ctx)
        if request.method == "tools/list":
            tools: list[JsonValue] = []
            for name, (server, _, definition) in catalog.items():
                if self.config.harness_enabled:
                    with ctx.measure(Layer.T1_POLICY):
                        if not any(
                            r.server_id == server and r.tool_name == name and r.effect != s.PolicyEffect.DENY
                            for r in self.bundle.tool_rules
                        ):
                            continue
                    with ctx.measure(Layer.T0_SANITIZE):
                        ctx.pii = False
                        _clean(definition.to_wire(), ctx)
                        if ctx.pii:
                            continue
                tools.append(definition.model_dump(mode="json", by_alias=True, exclude_none=True))
            self._guard(ctx)
            if not self.config.harness_enabled:
                return {"tools": tools, "_meta": self.trace_metadata}
            return {"tools": tools}
        if ctx.name not in catalog:
            raise _DeniedError("MANIFEST_UNAVAILABLE", Codes.MANIFEST_DRIFT)
        ctx.server, client, tool = catalog[ctx.name]
        args = params.get("arguments", {})
        if params.get("serverId", ctx.server) != ctx.server or not isinstance(args, dict):
            raise _DeniedError("INVALID_PARAMS")
        if self.config.harness_enabled:
            args = await self._authorize(ctx, request, args, tool)
            # Re-read after all awaits, particularly approval. Never dispatch on a stale list.
            authorized_by = ctx.layer
            current = (await self._snapshot(client, ctx.server, ctx)).get(ctx.name)
            if current is None or manifest_pinner.hash_tool_definition(current) != manifest_pinner.hash_tool_definition(
                tool
            ):
                raise _DeniedError("MANIFEST_DRIFT", Codes.MANIFEST_DRIFT)
            ctx.layer = authorized_by
        self._guard(ctx)
        inspect = self.config.inspect_payload
        if inspect is not None and not inspect(ctx.name, args, False):
            raise _DeniedError("CANARY_TRIPWIRE_TRIGGERED")
        self._record(ctx, Verdict.ALLOW, "DISPATCH_AUTHORIZED")
        self._guard(ctx)
        self.counts.setdefault((ctx.server, ctx.name), []).append(perf_counter())
        async with asyncio.timeout(self.config.timeout_s):
            result = await client.call_tool(ctx.name, args)
        raw = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        if inspect is not None and not inspect(ctx.name, raw, True):
            raise _DeniedError("CANARY_TRIPWIRE_EGRESS_TRIGGERED")
        if result.is_error:
            raise _DeniedError("UPSTREAM_ERROR")
        self._guard(ctx)
        if not self.config.harness_enabled:
            return {**raw, "_meta": self.trace_metadata}
        return self._output(ctx, raw)

    async def handle(self, request: JsonRpcRequest) -> JsonRpcResponse:
        async with self.lock:
            ctx = _Request(policy_hash=self.bundle.hash)
            try:
                request = JsonRpcRequest.model_validate(request.to_wire())
                async with AsyncExitStack() as stack:
                    try:
                        data = await self._run(request, ctx, stack)
                    except _DeniedError as cause:
                        # Exit the SDK's task groups normally to preserve the exact refusal.
                        failure: _DeniedError | None = cause
                    else:
                        failure = None
                if failure:
                    raise failure
                self._guard(ctx)
                if ctx.findings:
                    self._event("sanitizer.finding", layer=Layer.T0_SANITIZE, findings=ctx.findings)
                response = s.JsonRpcSuccess(id=request.id, result=data)
                self._record(ctx, Verdict.ALLOW, "RESULT_RELEASED")
                return response
            except Exception as exc:
                refusal = exc if isinstance(exc, _DeniedError) else _DeniedError("HARNESS_FAILURE")
                try:
                    self._record(ctx, Verdict.DENY, refusal.reason)
                    if ctx.findings:
                        self._event("sanitizer.finding", layer=Layer.T0_SANITIZE, findings=ctx.findings)
                except Exception:
                    refusal = _DeniedError("AUDIT_OR_EVENT_FAILURE")
                return s.JsonRpcErrorResponse(
                    id=getattr(request, "id", None),
                    error=s.JsonRpcErrorObject(
                        code=refusal.code,
                        message="Request denied / تم رفض الطلب",
                        data={"reason": refusal.reason, "callId": ctx.call_id, "trace": self.trace_metadata},
                    ),
                )


def create_mcp_security_proxy(config: ProxyConfig) -> McpSecurityProxy:
    return _Proxy(config)
