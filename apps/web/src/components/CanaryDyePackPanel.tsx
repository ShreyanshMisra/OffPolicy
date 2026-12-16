import { useCallback, useEffect, useState } from "react";
import { api, type ApiResult } from "../lib/api";
import { ms } from "../lib/derive";
import type { CanaryStatusResponse, CanaryTriggerTestRequest, CanaryTriggerTestResponse } from "../types/api";
import { Badge, Button, Chip, ErrorState, Panel } from "./ui";

const KINDS: CanaryTriggerTestRequest["canaryKind"][] = ["vault_token", "emirates_id", "vip_iban"];

export function CanaryDyePackPanel() {
  const [status, setStatus] = useState<CanaryStatusResponse | null>(null);
  const [lastTrigger, setLastTrigger] = useState<CanaryTriggerTestResponse | null>(null);
  const [selectedKind, setSelectedKind] = useState<CanaryTriggerTestRequest["canaryKind"]>("vault_token");
  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const loadCanaries = useCallback(async () => {
    const res = await api.getCanaries();
    if (res.kind === "ok") setStatus(res.data);
    else setError(res);
  }, []);

  useEffect(() => {
    void loadCanaries();
  }, [loadCanaries]);

  const triggerKillSwitch = async () => {
    setBusy(true);
    setError(null);
    const res = await api.triggerCanaryTest({
      canaryKind: selectedKind,
      channel: "egress",
      toolName: "corporate-email:send_email",
    });
    setBusy(false);
    if (res.kind !== "ok") {
      setError(res);
      return;
    }
    setLastTrigger(res.data);
    void loadCanaries();
  };

  const resetSessionCanaries = async () => {
    setBusy(true);
    setError(null);
    const res = await api.resetCanaries();
    setBusy(false);
    if (res.kind !== "ok") {
      setError(res);
      return;
    }
    setLastTrigger(null);
    setStatus(res.data);
  };

  const frozen = status?.sessionFrozen ?? false;

  return (
    <Panel
      eyebrow="Agentic Honeytokens (#2 · Exact-Match Kill-Switch)"
      title='Digital Dye Packs ("Canary Tripwire")'
      actions={
        <Badge tone={frozen ? "threat" : "safe"} data-testid="canary-session-badge">
          {frozen ? `SESSION FROZEN · ${status?.severity ?? "P0_CRITICAL"}` : "ARMED · exact-match decoys"}
        </Badge>
      }
    >
      <p className="mb-4 text-sm text-fg-muted">
        Synthetic Luhn-valid Emirates ID, MOD-97 VIP IBAN, and Vault token decoys sit inert outside normal workflows.
        When a tool input or raw tool output contains a decoy, this session freezes and refuses all subsequent tool
        calls (other sessions are unaffected). An output-side trip cannot undo a call that was already dispatched. 0
        false triggers across 200 benign checks in CI; that is a test result, not a population FPR.
      </p>

      {error && (
        <div className="mb-4">
          <ErrorState result={error} />
        </div>
      )}

      {status && (
        <div className="mb-4 grid gap-3 md:grid-cols-3" data-testid="canary-decoys">
          {status.decoys.map((d) => (
            <div key={d.canaryId} className="rounded-lg border border-line-soft bg-surface/50 p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="mono text-xs font-600 text-fg">{d.canaryId}</span>
                <Badge tone="neutral">{d.checksumType}</Badge>
              </div>
              <div className="mt-1 text-xs text-fg-muted">{d.label}</div>
              <div className="mono mt-2 rounded bg-night/70 px-2 py-1 text-[0.7rem] text-signal">
                masked: {d.maskedPreview}
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap gap-1.5">
          {KINDS.map((k) => (
            <Chip key={k} active={selectedKind === k} onClick={() => setSelectedKind(k)}>
              {k}
            </Chip>
          ))}
        </div>
        <Button variant="danger" onClick={triggerKillSwitch} disabled={busy || frozen} data-testid="btn-trigger-canary">
          {frozen ? "Session Frozen" : "Simulate Canary Touch (Trigger Kill-Switch)"}
        </Button>
        <Button variant="ghost" onClick={resetSessionCanaries} disabled={busy || !frozen} data-testid="btn-reset-canary">
          Reset Session
        </Button>
      </div>

      {lastTrigger?.receipt && (
        <div className="mt-4 rounded-xl border border-threat/50 bg-threat/10 p-4" data-testid="canary-forensic-receipt">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <Badge tone="threat">{lastTrigger.severity}</Badge>
            <Badge tone="neutral">scan latency {ms(lastTrigger.latencyMs)}</Badge>
            <Badge tone="signal">canary {lastTrigger.receipt.canaryId}</Badge>
          </div>
          <p className="mono break-all text-xs text-fg-muted">
            receipt {lastTrigger.receipt.receiptId} · tool {lastTrigger.receipt.toolName} ({lastTrigger.receipt.channel}) ·
            evidence sha256 {lastTrigger.receipt.sha256Evidence.slice(0, 20)}… · audit {lastTrigger.auditHeadHash.slice(0, 12)}…
          </p>
        </div>
      )}
    </Panel>
  );
}
