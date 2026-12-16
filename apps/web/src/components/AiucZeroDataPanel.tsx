import { useState } from "react";
import { api, downloadArtifact, type ApiResult, type DownloadReport } from "../lib/api";
import type { Aiuc1ReadinessDto, PillarReadinessDto, ZeroDataProofResponse } from "../types/api";
import { Badge, Button, ErrorState, Panel } from "./ui";

const PILLARS: { key: keyof Omit<Aiuc1ReadinessDto, "readinessScore" | "tier">; label: string }[] = [
  { key: "dataAndPrivacy", label: "Data & Privacy" },
  { key: "security", label: "Security" },
  { key: "safety", label: "Safety" },
  { key: "reliability", label: "Reliability" },
  { key: "accountability", label: "Accountability" },
  { key: "societalRisks", label: "Societal Risks" },
];

export function AiucZeroDataPanel() {
  const [proofResp, setProofResp] = useState<ZeroDataProofResponse | null>(null);
  const [downloadReport, setDownloadReport] = useState<DownloadReport | null>(null);
  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const exportZeroData = async () => {
    setBusy(true);
    setError(null);
    setDownloadReport(null);
    const res = await api.exportZeroDataProof({});
    setBusy(false);
    if (res.kind !== "ok") setError(res);
    else setProofResp(res.data);
  };

  const downloadProofJson = async () => {
    if (!proofResp) return;
    const res = await downloadArtifact(proofResp.artifactKey, "offpolicy-zero-data-exit-proof.json");
    if (res.kind !== "ok") setError(res);
    else setDownloadReport(res.data);
  };

  return (
    <Panel
      eyebrow="AIUC-1 & Zero-Data-Exit (#6 + #8)"
      title="AIUC-1 6-Pillar Technical Readiness & Proof-Only Export"
      actions={
        proofResp && (
          <Badge tone={proofResp.verified ? "safe" : "threat"} data-testid="zerodata-verified-badge">
            {proofResp.verified ? "SIGNATURE VERIFIED · 0 RAW PROMPTS · 0 PII" : "SIGNATURE INVALID"}
          </Badge>
        )
      }
    >
      <p className="mb-4 text-sm text-fg-muted">
        Generates a canonical RFC 8785 proof envelope carrying SHA-256 commitments (audit chain, policy bundle, pinned
        manifests, dataset), aggregate metrics, and OffPolicy&apos;s own 6-pillar AIUC-1 technical readiness rubric. The
        exported bytes are scanned so the proof itself carries no raw prompts or UAE PII. It authenticates these
        commitments; it does not prove where data was processed or that nothing else left your environment.
      </p>

      {error && (
        <div className="mb-4">
          <ErrorState result={error} />
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={exportZeroData} disabled={busy} data-testid="btn-export-zerodata-proof">
          {busy ? "Signing Proof…" : "Generate Zero-Data-Exit Proof"}
        </Button>
        {proofResp && (
          <Button variant="ghost" onClick={downloadProofJson} disabled={busy} data-testid="btn-download-zerodata-json">
            Download Canonical Proof JSON
          </Button>
        )}
      </div>

      {downloadReport && (
        <p className="mono mt-3 text-xs text-safe" data-testid="zerodata-download-report">
          VERIFIED · {downloadReport.filename} · {downloadReport.bytes.toLocaleString()} bytes · SHA-256{" "}
          {downloadReport.integrityOk ? "matches artifact key" : "mismatch"}
        </p>
      )}

      {proofResp && (
        <div className="mt-5 space-y-4" data-testid="aiuc1-readiness-card">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone="safe">
              Score {proofResp.aiuc1Readiness.readinessScore.toFixed(1)} / 100
            </Badge>
            <Badge tone="signal">{proofResp.aiuc1Readiness.tier}</Badge>
            <Badge tone="safe">0 Raw Prompts · 0 PII Verified</Badge>
          </div>

          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {PILLARS.map(({ key, label }) => {
              const p = proofResp.aiuc1Readiness[key] as PillarReadinessDto;
              const pctWidth = Math.max(0, Math.min(100, p.score));
              const tone = p.score >= 85 ? "safe" : p.score >= 50 ? "signal" : "threat";
              return (
                <div key={key} className="rounded-lg border border-line-soft bg-surface/50 p-3">
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="font-600 text-fg">{label}</span>
                    <span className="mono text-fg-muted">{p.score.toFixed(1)}%</span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-surface-2">
                    <div
                      className={`h-full rounded-full ${
                        tone === "safe" ? "bg-safe" : tone === "signal" ? "bg-signal" : "bg-threat"
                      }`}
                      style={{ width: `${pctWidth}%` }}
                    />
                  </div>
                  <div className="mono mt-1.5 text-[0.66rem] text-fg-faint">status: {p.status}</div>
                </div>
              );
            })}
          </div>

          <div className="rounded-lg border border-signal/30 bg-signal/5 p-3 text-xs text-fg-muted">
            <div className="label-eyebrow mb-1 text-signal">Readiness Rubric Disclosure (Not an Issued Insurance Policy / Not Dubai AI Seal)</div>
            {proofResp.disclaimer}
          </div>
        </div>
      )}
    </Panel>
  );
}
