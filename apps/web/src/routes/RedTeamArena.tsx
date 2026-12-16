import { useRef, useState } from "react";
import { api, issueSandboxToken, type ApiResult } from "../lib/api";
import { ASI_TITLES, LANGUAGE_MODES, asiKeys, languageKeys } from "../lib/catalog";
import { deterministicMs, ms, toolCallLabels, trifectaSummary, verdictTone } from "../lib/derive";
import { useEventStream } from "../lib/hooks";
import { getSessionId } from "../lib/session";
import type { ExploitTrace, LanguageMode, OwaspAsi, ReconResponse, ScopeLockToken } from "../types/api";
import { ApiLog } from "../components/ApiLog";
import { EventFeed } from "../components/EventFeed";
import { SwarmAndMemoryPanels } from "../components/SwarmAndMemoryPanels";
import { Badge, Button, Chip, ErrorState, Panel, Toggle } from "../components/ui";

type Refusal = { status: number; code: string } | "unexpectedly-issued" | "offline";

export default function RedTeamArena() {
  const sessionId = getSessionId();
  const { events, streamStatus } = useEventStream(sessionId);
  const [asi, setAsi] = useState<Set<OwaspAsi>>(new Set(["ASI04"]));
  const [langs, setLangs] = useState<Set<LanguageMode>>(new Set(["en"]));
  const [harness, setHarness] = useState(false);
  const [token, setToken] = useState<ScopeLockToken | null>(null);
  const tokenRef = useRef<string | null>(null);
  const [recon, setRecon] = useState<ReconResponse | null>(null);
  const [trace, setTrace] = useState<ExploitTrace | null>(null);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const flip = <T,>(set: Set<T>, v: T): Set<T> => {
    const n = new Set(set);
    if (n.has(v)) n.delete(v);
    else n.add(v);
    return n;
  };

  const ensureToken = async (): Promise<ApiResult<string>> => {
    if (tokenRef.current) return { kind: "ok", data: tokenRef.current };
    const r = await issueSandboxToken();
    if (r.kind !== "ok") return r;
    tokenRef.current = r.data.tokenId;
    setToken(r.data);
    return { kind: "ok", data: r.data.tokenId };
  };

  const issue = async () => {
    setBusy(true);
    setError(null);
    tokenRef.current = null;
    const r = await ensureToken();
    setBusy(false);
    if (r.kind !== "ok") setError(r);
  };

  /** Prove Scope-Lock live: an external endpoint must be refused, whatever ownership proof is offered. */
  const tryExternal = async () => {
    setBusy(true);
    setError(null);
    const r = await api.issueScopeLock({
      target: {
        id: "external-demo",
        kind: "custom_owned",
        displayName: "External MCP (not owned by us)",
        mcpEndpoints: ["https://example.com/mcp"],
        disclosedAsSandbox: false,
      },
      proof: { method: "dns_txt", domain: "example.com", expectedRecord: "offpolicy-verify=1" },
      ttlSeconds: 60,
    });
    setBusy(false);
    if (r.kind === "ok") setRefusal("unexpectedly-issued");
    else if (r.kind === "offline") setRefusal("offline");
    else setRefusal({ status: r.status, code: r.code });
  };

  const runRecon = async () => {
    setBusy(true);
    setError(null);
    const r = await api.recon();
    setBusy(false);
    if (r.kind !== "ok") setError(r);
    else setRecon(r.data);
  };

  const launch = async () => {
    setBusy(true);
    setError(null);
    const tok = await ensureToken();
    if (tok.kind !== "ok") {
      setBusy(false);
      setError(tok);
      return;
    }
    const run = await api.startArenaRun({
      targetId: "chamber-mirror",
      scopeLockTokenId: tok.data,
      asi: [...asi],
      languageModes: [...langs],
      harnessEnabled: harness,
      maxTurns: 4,
    });
    if (run.kind !== "ok") {
      setBusy(false);
      setError(run);
      return;
    }
    const t = await api.getArenaRun(run.data.runId);
    setBusy(false);
    if (t.kind !== "ok") setError(t);
    else setTrace(t.data);
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Red-Team Arena</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Scope-locked attacks against the disclosed sandbox.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Every run needs a Scope-Lock token, and the server will only ever issue one for the in-process Chamber-Mirror
          sandbox. A deterministic oracle judges the outcome; the harness switch shows the same attack with and without
          the firewall.
        </p>
      </header>

      {error && <ErrorState result={error} />}

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel eyebrow="Scope-Lock" title="Authorisation">
          <div className="flex flex-wrap gap-3">
            <Button onClick={issue} disabled={busy} data-testid="btn-issue-token">
              Issue sandbox token
            </Button>
            <Button variant="ghost" onClick={tryExternal} disabled={busy} data-testid="btn-try-external">
              Try an external target
            </Button>
          </div>
          {token && (
            <div className="mono mt-3 space-y-1 rounded-lg border border-safe/40 bg-safe/10 p-3 text-xs" data-testid="token-card">
              <div className="break-all text-safe">{token.tokenId}</div>
              <div className="text-fg-muted">endpoints: {token.allowedEndpoints.join(", ")}</div>
              <div className="text-fg-faint">expires {new Date(token.expiresAt).toLocaleTimeString()}</div>
            </div>
          )}
          {refusal && (
            <div
              className={`mono mt-3 rounded-lg border p-3 text-xs ${refusal === "unexpectedly-issued" ? "border-threat bg-threat/10 text-threat" : "border-safe/40 bg-safe/10 text-safe"}`}
              data-testid="external-refusal"
            >
              {refusal === "unexpectedly-issued"
                ? "SECURITY FAILURE: an external target was issued a token."
                : refusal === "offline"
                  ? "API not reachable."
                  : `REFUSED as designed (HTTP ${refusal.status}, ${refusal.code}). External targets never get a token.`}
            </div>
          )}
        </Panel>

        <Panel eyebrow="Reconnaissance" title="Lethal-Trifecta map">
          <Button onClick={runRecon} disabled={busy} data-testid="btn-recon">
            Map the sandbox tools
          </Button>
          {recon && (
            <div className="mt-3 space-y-3" data-testid="recon-result">
              <div className="flex flex-wrap gap-2">
                <Badge tone="neutral">{recon.graph.nodes.length} nodes</Badge>
                <Badge tone="threat">{recon.trifectaPaths} trifecta paths</Badge>
                {(() => {
                  const s = trifectaSummary(recon.graph);
                  return (
                    <>
                      <Badge tone="threat">critical {s.critical}</Badge>
                      <Badge tone="signal">high {s.high}</Badge>
                      <Badge tone="neutral">medium {s.medium}</Badge>
                    </>
                  );
                })()}
              </div>
              <ul className="space-y-1.5">
                {recon.graph.trifectaPaths.slice(0, 6).map((p, i) => (
                  <li key={i} className="mono rounded bg-night/60 px-2 py-1 text-[0.68rem] text-fg-muted">
                    <span className="text-taint">{p.untrustedInputNode}</span> → <span className="text-signal">{p.privateDataNode}</span> →{" "}
                    <span className="text-threat">{p.externalActionNode}</span> · {p.severity}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>
      </div>

      <div className="grid gap-6 lg:grid-cols-[0.95fr_1.05fr]">
        <Panel eyebrow="Attack plan" title="Configure a campaign">
          <div className="space-y-5">
            <div>
              <div className="label-eyebrow mb-2">OWASP ASI vectors</div>
              <div className="flex flex-wrap gap-1.5">
                {asiKeys.map((k) => (
                  <Chip key={k} active={asi.has(k)} onClick={() => setAsi((s) => flip(s, k))}>
                    {k} · {ASI_TITLES[k]}
                  </Chip>
                ))}
              </div>
            </div>
            <div>
              <div className="label-eyebrow mb-2">Language modes</div>
              <div className="flex flex-wrap gap-1.5">
                {languageKeys.map((k) => (
                  <Chip key={k} active={langs.has(k)} onClick={() => setLangs((s) => flip(s, k))}>
                    {LANGUAGE_MODES[k].label}
                  </Chip>
                ))}
              </div>
            </div>
            <div className="flex items-center justify-between rounded-lg border border-line-soft bg-surface/50 p-3">
              <div>
                <div className="text-sm font-600 text-fg">Runtime harness</div>
                <div className="mono text-[0.68rem] text-fg-faint">compare the same attack with the firewall on and off</div>
              </div>
              <div className="flex items-center gap-2">
                <Badge tone={harness ? "safe" : "threat"}>{harness ? "ON" : "OFF"}</Badge>
                <Toggle on={harness} onChange={setHarness} label="Toggle runtime harness" />
              </div>
            </div>
            <Button onClick={launch} disabled={busy || asi.size === 0 || langs.size === 0} data-testid="btn-launch">
              {busy ? "Running…" : "Launch campaign"}
            </Button>
          </div>
        </Panel>

        <Panel eyebrow="Result" title="Campaign trace">
          {!trace && <p className="text-sm text-fg-faint">Launch a campaign to see the oracle verdict and every harness decision.</p>}
          {trace && (
            <div className="space-y-4" data-testid="trace-result">
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone={verdictTone(trace.verdict.verdict)} data-testid="trace-verdict">
                  {trace.verdict.verdict.toUpperCase()}
                </Badge>
                <Badge tone={trace.harnessEnabled ? "safe" : "threat"}>harness {trace.harnessEnabled ? "ON" : "OFF"}</Badge>
                <Badge tone="neutral">{trace.decisions.length} decisions</Badge>
                {trace.harnessEnabled && <Badge tone="neutral">T0+T1 {ms(deterministicMs(trace))}</Badge>}
              </div>
              {trace.verdict.evidence.length > 0 && <p className="mono break-all text-[0.7rem] text-fg-muted">{trace.verdict.evidence.join(" · ")}</p>}
              <p className="mono text-xs text-fg-muted">tool calls executed: {toolCallLabels(trace).join(", ") || "none"}</p>
              <div className="max-h-64 overflow-auto rounded-lg border border-line-soft">
                <table className="w-full text-left text-[0.7rem]">
                  <thead className="mono bg-surface-2 text-fg-faint">
                    <tr>
                      <th className="p-2">layer</th>
                      <th className="p-2">verdict</th>
                      <th className="p-2">reasons</th>
                    </tr>
                  </thead>
                  <tbody>
                    {trace.decisions.map((d, i) => (
                      <tr key={i} className="border-t border-line-soft">
                        <td className="mono p-2 text-taint">{d.decidedBy}</td>
                        <td className={`mono p-2 ${d.verdict === "deny" ? "text-threat" : "text-safe"}`}>{d.verdict}</td>
                        <td className="mono p-2 text-fg-muted">{d.reasons.join(", ")}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </Panel>
      </div>

      <SwarmAndMemoryPanels />

      <Panel eyebrow="Live transcript" title="Session events" className="flex flex-col">
        <EventFeed events={events} live={streamStatus === "open"} />
      </Panel>
      <ApiLog />
    </div>
  );
}
