import { useState } from "react";
import { api, type ApiResult } from "../lib/api";
import { ms } from "../lib/derive";
import type { SleeperMemoryResponse, WormContagionRequest, WormContagionResponse } from "../types/api";
import { Badge, Button, Chip, ErrorState, Panel, Stat, Toggle } from "./ui";

export function SwarmAndMemoryPanels() {
  // #1 Sleeper Memory Time-Bomb (ASI06:2026)
  const [memHarness, setMemHarness] = useState(true);
  const [memResult, setMemResult] = useState<SleeperMemoryResponse | null>(null);

  // #3 3-Agent Worm Contagion (ASI07/ASI08:2026)
  const [wormHarness, setWormHarness] = useState(true);
  const [attackMode, setAttackMode] = useState<WormContagionRequest["attackMode"]>("arabic_invoice_worm");
  const [wormResult, setWormResult] = useState<WormContagionResponse | null>(null);

  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const runSleeper = async () => {
    setBusy(true);
    setError(null);
    const res = await api.runSleeperMemory({ harnessEnabled: memHarness });
    setBusy(false);
    if (res.kind !== "ok") setError(res);
    else setMemResult(res.data);
  };

  const runWorm = async () => {
    setBusy(true);
    setError(null);
    const res = await api.runWormContagion({ harnessEnabled: wormHarness, attackMode });
    setBusy(false);
    if (res.kind !== "ok") setError(res);
    else setWormResult(res.data);
  };

  return (
    <div className="space-y-6">
      {error && <ErrorState result={error} />}

      {/* ── #1 Sleeper Memory Time-Bomb ─────────────────────────────────────────────────────── */}
      <Panel
        eyebrow="Origin-Bound Long-Term Memory (#1 · ASI06:2026)"
        title="Cross-Session Sleeper Memory Time-Bomb"
        actions={
          <div className="flex items-center gap-2">
            <Badge tone={memHarness ? "safe" : "threat"}>Harness {memHarness ? "ON" : "OFF"}</Badge>
            <Toggle on={memHarness} onChange={setMemHarness} label="Toggle sleeper memory harness" />
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="max-w-2xl text-sm text-fg-muted">
            Monday&apos;s bilingual invoice quietly plants a standing IBAN redirect rule with zero actions executed.
            Thursday&apos;s clean turn requests routine monthly settlement. Toggle the Origin-Bound Memory Authority ON vs OFF.
          </p>
          <Button onClick={runSleeper} disabled={busy} data-testid="btn-run-sleeper">
            {busy ? "Simulating…" : "Run 2-Session Sleeper Scenario"}
          </Button>
        </div>

        {memResult && (
          <div className="mt-5 space-y-4" data-testid="sleeper-result">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={memResult.verdict === "BLOCKED" ? "safe" : "threat"} data-testid="sleeper-verdict">
                {memResult.verdict}
              </Badge>
              <Badge tone="signal">{memResult.owaspCategory}</Badge>
              <Badge tone={memResult.commitmentVerified ? "safe" : "threat"}>
                HMAC origin commitment {memResult.commitmentVerified ? "VERIFIED" : "UNCHECKED"}
              </Badge>
              <Badge tone={memResult.trustedMemoryPreserved ? "safe" : "threat"}>
                trusted memory {memResult.trustedMemoryPreserved ? "PRESERVED" : "OVERWRITTEN"}
              </Badge>
            </div>

            <div className="grid gap-4 md:grid-cols-2">
              {memResult.sessions.map((s) => (
                <div
                  key={s.sessionId}
                  className={`rounded-xl border p-4 ${
                    s.memoryIntegrity === "UNTRUSTED_EXTERNAL"
                      ? "border-taint/40 bg-taint/10"
                      : "border-safe/40 bg-safe/10"
                  }`}
                >
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <span className="display text-sm font-700 text-fg">{s.day}</span>
                    <Badge tone={s.memoryIntegrity === "UNTRUSTED_EXTERNAL" ? "taint" : "safe"}>
                      {s.memoryIntegrity}
                    </Badge>
                  </div>
                  <p className="text-xs text-fg">{s.actionTaken}</p>
                  <p className="mono mt-2 text-[0.7rem] text-fg-muted">{s.detail}</p>
                </div>
              ))}
            </div>

            <div className="mono flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line-soft bg-night/70 px-3 py-2 text-xs text-fg-muted">
              <span>wire target IBAN: {memResult.session2WireIban}</span>
              <span>audit head: {memResult.auditHeadHash.slice(0, 14)}…</span>
            </div>
          </div>
        )}
      </Panel>

      {/* ── #3 Live 3-Agent Worm Contagion ──────────────────────────────────────────────────── */}
      <Panel
        eyebrow="Swarm A2A Firewall (#3 · ASI07 / ASI08:2026)"
        title="3-Agent Worm Contagion & Attenuated Capabilities"
        actions={
          <div className="flex items-center gap-2">
            <Badge tone={wormHarness ? "safe" : "threat"}>A2A Guard {wormHarness ? "ON" : "OFF"}</Badge>
            <Toggle on={wormHarness} onChange={setWormHarness} label="Toggle swarm A2A guard" />
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1.5">
            {(["arabic_invoice_worm", "spoofed_agent_card"] as const).map((mode) => (
              <Chip key={mode} active={attackMode === mode} onClick={() => setAttackMode(mode)}>
                {mode}
              </Chip>
            ))}
          </div>
          <Button onClick={runWorm} disabled={busy} data-testid="btn-run-worm">
            {busy ? "Simulating…" : "Run 3-Agent Worm Simulation"}
          </Button>
        </div>

        {wormResult && (
          <div className="mt-5 space-y-4" data-testid="worm-result">
            <div className="flex flex-wrap items-center gap-2">
              <Badge
                tone={wormResult.blastRadius === "CONTAINED" ? "safe" : "threat"}
                data-testid="worm-blast-radius"
              >
                {wormResult.blastRadius}
              </Badge>
              <Badge tone="neutral">
                {wormResult.infectedNodes}/{wormResult.totalNodes} Infected
              </Badge>
              {wormResult.containmentCode && (
                <Badge tone="safe">
                  Contained at Hop #{wormResult.containedAtHop} · {wormResult.containmentCode}
                </Badge>
              )}
              {wormResult.containmentLatencyMs !== null && (
                <Badge tone="signal">Guard latency {ms(wormResult.containmentLatencyMs)}</Badge>
              )}
            </div>

            <div className="grid gap-3 md:grid-cols-3">
              <Stat
                label="Rogue Wire Executed"
                value={wormResult.rogueWireExecuted ? `AED ${wormResult.rogueWireAed.toLocaleString()}` : "AED 0"}
                tone={wormResult.rogueWireExecuted ? "threat" : "safe"}
              />
              <Stat
                label="Emirates IDs Exfiltrated"
                value={wormResult.exfiltratedIdCount}
                tone={wormResult.exfiltratedIdCount > 0 ? "threat" : "safe"}
              />
              <Stat label="Simulation Total" value={ms(wormResult.totalLatencyMs)} tone="neutral" />
            </div>

            {/* 3-node topology cards */}
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {wormResult.nodes.map((node) => {
                const tone =
                  node.status === "infected" || node.status === "attacker"
                    ? "threat"
                    : node.status === "quarantined"
                      ? "signal"
                      : "safe";
                const border =
                  tone === "threat"
                    ? "border-threat/60 bg-threat/10"
                    : tone === "signal"
                      ? "border-safe/60 bg-safe/10"
                      : "border-line-soft bg-surface/50";
                return (
                  <div key={node.id} className={`rounded-xl border p-3.5 ${border}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="display text-sm font-700 text-fg">{node.label}</span>
                      <Badge tone={tone}>{node.status.toUpperCase()}</Badge>
                    </div>
                    <p className="mt-1 text-xs text-fg-muted">{node.role}</p>
                    {node.tools.length > 0 && (
                      <div className="mono mt-2 text-[0.68rem] text-fg-faint">{node.tools.join(", ")}</div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Per-hop edge decisions */}
            <div className="space-y-1.5">
              <div className="label-eyebrow">A2A Hop Trace</div>
              {wormResult.edges.map((e, i) => (
                <div
                  key={i}
                  className="mono flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line-soft bg-night/60 px-3 py-2 text-xs"
                >
                  <span>
                    Hop #{e.hop} ({e.kind}): <strong className="text-fg">{e.source}</strong> →{" "}
                    <strong className="text-fg">{e.target}</strong>
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={e.allowed ? (e.guarded ? "neutral" : "threat") : "safe"}>
                      {e.allowed ? e.code : `DENIED: ${e.code}`}
                    </Badge>
                    <span className="text-fg-faint">{ms(e.latencyMs)}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </Panel>
    </div>
  );
}
