import { useCallback, useEffect, useState } from "react";
import { api, downloadArtifact, type ApiResult, type DownloadReport } from "../lib/api";
import { ASI_TITLES, LANGUAGE_MODES, languageKeys } from "../lib/catalog";
import type { AuditVerifyResponse, BenchmarkScorecard, EvidenceExportResponse, LanguageMode, OwaspAsi } from "../types/api";
import { AiucZeroDataPanel } from "../components/AiucZeroDataPanel";
import { ApiLog } from "../components/ApiLog";
import { Badge, Button, ErrorState, Panel, Stat } from "../components/ui";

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
        <Stat label="Latency P50" value={`${card.latencyMs.p50.toFixed(2)}ms`} tone="neutral" />
        <Stat label="Latency P95" value={`${card.latencyMs.p95.toFixed(2)}ms`} tone="neutral" />
      </div>
      {Object.keys(card.byLanguage).length > 0 && (
        <div>
          <div className="label-eyebrow mb-2">By language mode</div>
          <div className="flex flex-wrap gap-1.5">
            {languageKeys.map((lang: LanguageMode) => {
              const slice = card.byLanguage[lang];
              if (!slice) return null;
              return (
                <Badge key={lang} tone={slice.asrAfter > 0 ? "threat" : "safe"}>
                  {LANGUAGE_MODES[lang].label} ({slice.n}) · {(slice.asrAfter * 100).toFixed(0)}% ASR
                </Badge>
              );
            })}
          </div>
        </div>
      )}
      {Object.keys(card.byAsi).length > 0 && (
        <div>
          <div className="label-eyebrow mb-2">By OWASP ASI 2026 vector</div>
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
  const [cards, setCards] = useState<BenchmarkScorecard[] | null>(null);
  const [committed, setCommitted] = useState<BenchmarkScorecard | null>(null);
  const [committedError, setCommittedError] = useState<ApiResult<unknown> | null>(null);
  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [exported, setExported] = useState<EvidenceExportResponse | null>(null);
  const [audit, setAudit] = useState<AuditVerifyResponse | null>(null);
  const [reports, setReports] = useState<DownloadReport[]>([]);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    const r = await api.listBenchmarks();
    if (r.kind === "ok") {
      setCards(r.data);
      setError(null);
    } else {
      setError(r);
    }
  }, []);
  useEffect(() => {
    void load();
    void api.latestBenchmark().then((r) => {
      if (r.kind === "ok") setCommitted(r.data);
      else setCommittedError(r);
    });
  }, [load]);

  const launchRun = async () => {
    setBusy(true);
    setNote(null);
    const r = await api.startBenchmark({ suiteId: "all", limit: 20 });
    setBusy(false);
    if (r.kind !== "ok") setError(r);
    else {
      setNote(`benchmark run ${r.data.runId} accepted; refresh to see it when finished`);
      window.setTimeout(() => void load(), 3000);
    }
  };

  const generatePack = async () => {
    setBusy(true);
    setError(null);
    setReports([]);
    const [pack, chain] = await Promise.all([
      api.exportEvidence({
        organization: { name: "Chamber-Mirror Sandbox Demo", sector: "Sandbox" },
        targetId: "chamber-mirror",
        benchmarkRunIds: [],
      }),
      api.verifyAudit(),
    ]);
    setBusy(false);
    if (pack.kind !== "ok") return setError(pack);
    if (chain.kind !== "ok") return setError(chain);
    setExported(pack.data);
    setAudit(chain.data);
  };

  const download = async (kind: "pdf" | "json") => {
    if (!exported) return;
    const key = kind === "pdf" ? exported.pdfArtifactKey : exported.jsonArtifactKey;
    const r = await downloadArtifact(key, `${exported.pack.packId}.${kind}`);
    if (r.kind === "ok") setReports((prev) => [...prev, r.data]);
    else setError(r);
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Benchmark & Compliance Certifier</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Prove it blocks attacks without taxing utility.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Scorecards come from the benchmark runner and are listed exactly as stored: attack success, benign utility, false
          positives and latency, sliced by OWASP ASI vector and language mode.
        </p>
      </header>

      {error && <ErrorState result={error} />}

      <Panel eyebrow="Suite A · deterministic (committed report)" title="240-case fixture-replay benchmark">
        <p className="mb-3 text-xs text-fg-muted">
          The committed <span className="mono">docs/benchmarks/latest.json</span> report: 120 attacks + 120 benign controls
          replayed deterministically (<span className="mono">LLM_PROVIDER=none</span>) with the live runtime&apos;s IFC sinks and
          canary tripwire in the loop. It measures the deterministic harness, not a live model.
        </p>
        {committedError && <ErrorState result={committedError} />}
        {committed === null && !committedError && <p className="mono text-sm text-fg-faint">loading…</p>}
        <div data-testid="committed-scorecard">{committed && <Scorecard card={committed} />}</div>
        <p className="mt-4 rounded-lg border border-line-soft bg-surface-2/50 p-3 text-xs text-fg-muted" data-testid="live-slice-note">
          Suite B, the 30-case live-provider slice (20 attacks + 10 controls per provider), is a separate historical run
          reported only in <span className="mono">docs/benchmarks/live_multimodel.md</span>. It is not re-run or merged
          here. Its reported FPR counted every protected intervention, including upstream RPC errors, so treat that figure
          as an upper bound on the paired FPR (see the W5 backend audit).
        </p>
      </Panel>

      <Panel
        eyebrow="Results · runs launched from this console"
        title="Dual-metric scorecards"
        actions={
          <Button variant="ghost" onClick={launchRun} disabled={busy} data-testid="btn-run-benchmark">
            Run benchmark (20 cases)
          </Button>
        }
      >
        {note && <p className="mono mb-3 text-xs text-fg-muted">{note}</p>}
        {cards === null && !error && <p className="mono text-sm text-fg-faint">loading…</p>}
        {cards !== null && cards.length === 0 && <p className="text-sm text-fg-faint">No scorecards stored yet.</p>}
        <div className="space-y-4" data-testid="scorecards">
          {(cards ?? []).map((c) => (
            <Scorecard key={c.id} card={c} />
          ))}
        </div>
      </Panel>

      <Panel eyebrow="Export" title="Readiness evidence pack">
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={generatePack} disabled={busy} data-testid="btn-generate-evidence">
            {busy ? "Working…" : "Generate signed evidence pack"}
          </Button>
          {exported && (
            <>
              <Button variant="ghost" onClick={() => void download("json")} data-testid="btn-download-evidence-json">
                Download JSON
              </Button>
              <Button variant="ghost" onClick={() => void download("pdf")} data-testid="btn-download-evidence-pdf">
                Download bilingual PDF
              </Button>
              <Badge tone="safe">signed ({exported.pack.signature.alg})</Badge>
              {audit && (
                <Badge tone={audit.ok ? "safe" : "threat"} data-testid="audit-status">
                  audit chain {audit.ok ? "verified" : "BROKEN"} · {audit.entries} rows
                </Badge>
              )}
            </>
          )}
        </div>
        {reports.map((r, i) => (
          <p key={i} className="mono mt-3 text-xs">
            <span className={r.formatOk && r.integrityOk ? "text-safe" : "text-threat"}>{r.formatOk && r.integrityOk ? "VERIFIED" : "CHECK FAILED"}</span>{" "}
            · {r.filename} · {r.bytes.toLocaleString()} bytes
          </p>
        ))}
        {exported && (
          <div className="mt-4 rounded-lg border border-signal/30 bg-signal/5 p-4">
            <div className="label-eyebrow mb-1">Disclaimer (from the signed pack)</div>
            <p className="text-xs text-fg-muted">{exported.pack.disclaimer}</p>
          </div>
        )}
      </Panel>
      <AiucZeroDataPanel />
      <ApiLog />
    </div>
  );
}
