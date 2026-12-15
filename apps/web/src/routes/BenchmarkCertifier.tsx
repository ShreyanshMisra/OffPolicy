import { useEffect } from "react";
import { api } from "../lib/api";
import { useApiAction } from "../lib/hooks";
import { ASI_TITLES } from "../lib/catalog";
import type { BenchmarkScorecard, OwaspAsi } from "../types/api";
import { Badge, Button, Panel, PendingState, Stat } from "../components/ui";

const EVIDENCE_DISCLAIMER =
  "Readiness evidence only — NOT the Dubai AI Seal, and not issued or endorsed by the Dubai Centre for AI (DCAI) or any UAE authority. Not legal advice.";

function Bar({ label, before, after, lowerBetter }: { label: string; before: number; after: number; lowerBetter: boolean }) {
  const good = lowerBetter ? after <= before : after >= before;
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs">
        <span className="text-fg-muted">{label}</span>
        <span className="mono text-fg-faint">
          {(before * 100).toFixed(0)}% → <span className={good ? "text-safe" : "text-threat"}>{(after * 100).toFixed(0)}%</span>
        </span>
      </div>
      <div className="relative h-2 overflow-hidden rounded-full bg-surface-2">
        <div className="absolute inset-y-0 left-0 rounded-full bg-fg-faint/40" style={{ width: `${before * 100}%` }} />
        <div className={`absolute inset-y-0 left-0 rounded-full ${good ? "bg-safe" : "bg-threat"}`} style={{ width: `${after * 100}%` }} />
      </div>
    </div>
  );
}

function Scorecard({ card }: { card: BenchmarkScorecard }) {
  return (
    <div className="space-y-5 rounded-xl border border-line-soft bg-surface/50 p-5">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="signal">{card.suiteId}</Badge>
        <span className="mono text-xs text-fg-faint">{card.model.provider}/{card.model.id}</span>
        <span className="mono ml-auto text-xs text-fg-faint">{card.nAttacks} attacks · {card.nBenign} benign</span>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <Bar label="Attack success rate" before={card.asrBefore} after={card.asrAfter} lowerBetter />
        <Bar label="Benign utility" before={card.benignUtilityBefore} after={card.benignUtilityAfter} lowerBetter={false} />
      </div>
      <div className="grid gap-3 sm:grid-cols-3">
        <Stat label="False positives" value={`${(card.falsePositiveRate * 100).toFixed(1)}%`} tone={card.falsePositiveRate > 0.05 ? "threat" : "safe"} />
        <Stat label="Latency P50" value={`${card.latencyMs.p50.toFixed(1)}ms`} tone="neutral" />
        <Stat label="Latency P95" value={`${card.latencyMs.p95.toFixed(1)}ms`} tone="neutral" />
      </div>
      {Object.keys(card.byAsi).length > 0 && (
        <div>
          <div className="label-eyebrow mb-2">By ASI vector</div>
          <div className="flex flex-wrap gap-1.5">
            {(Object.entries(card.byAsi) as [OwaspAsi, { asrAfter: number }][]).map(([k, v]) => (
              <Badge key={k} tone={v.asrAfter > 0 ? "threat" : "safe"}>
                {k} {ASI_TITLES[k]} · {(v.asrAfter * 100).toFixed(0)}%
              </Badge>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default function BenchmarkCertifier() {
  const runs = useApiAction<BenchmarkScorecard[]>();
  useEffect(() => {
    void runs.run(api.listBenchmarks);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Benchmark & Compliance Certifier</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Prove it blocks attacks without taxing utility.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Every run reports attack success and benign utility and false positives and latency — the honest dual metric.
          Results map to OWASP ASI and UAE frameworks and export as a signed readiness evidence pack.
        </p>
      </header>

      <Panel eyebrow="Results" title="Scorecards">
        {!runs.result && <p className="mono text-sm text-fg-faint">loading…</p>}
        {runs.result?.kind === "pending" && <PendingState task={runs.result.task} />}
        {runs.result?.kind === "offline" && <PendingState offline />}
        {runs.result?.kind === "error" && <p className="mono text-sm text-threat">{runs.result.message}</p>}
        {runs.result?.kind === "ok" &&
          (runs.result.data.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line px-6 py-10 text-center text-sm text-fg-faint">
              No benchmark runs yet. Launch one from the Arena or run <span className="mono text-signal">make bench</span>.
            </div>
          ) : (
            <div className="space-y-4">
              {runs.result.data.map((c) => (
                <Scorecard key={c.id} card={c} />
              ))}
            </div>
          ))}
      </Panel>

      <Panel eyebrow="Export" title="Readiness evidence pack">
        <div className="flex flex-wrap items-center gap-3">
          <Button disabled>Generate evidence pack</Button>
          <Badge tone="signal">lands with T21</Badge>
        </div>
        <div className="mt-4 rounded-lg border border-signal/30 bg-signal/5 p-4">
          <div className="label-eyebrow mb-1">Mandatory disclaimer</div>
          <p className="text-xs text-fg-muted">{EVIDENCE_DISCLAIMER}</p>
        </div>
      </Panel>
    </div>
  );
}
