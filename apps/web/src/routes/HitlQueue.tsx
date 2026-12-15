import { useEffect } from "react";
import { api } from "../lib/api";
import { useApiAction } from "../lib/hooks";
import type { HitlDecision, HitlRequest } from "../types/api";
import { Badge, Bilingual, Button, Panel, PendingState } from "../components/ui";

function countdown(expiresAt: string): string {
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (Number.isNaN(ms)) return "—";
  if (ms <= 0) return "expired → deny";
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
}

export default function HitlQueue() {
  const pending = useApiAction<HitlRequest[]>();
  const decision = useApiAction<HitlDecision>();

  const refresh = () => pending.run(api.hitlPending);
  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const decide = async (req: HitlRequest, verdict: "approved" | "denied") => {
    await decision.run(() =>
      api.hitlDecide(req.id, {
        requestId: req.id,
        decision: verdict,
        approver: "operator@sandbox",
        justification: verdict === "approved" ? "Reviewed; beneficiary confirmed out-of-band." : "Untrusted provenance; refused.",
        decidedAt: new Date().toISOString(),
      }),
    );
    void refresh();
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">HITL Oversight Queue</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Consequential actions wait for a human.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          High-risk tool calls pause here with a bilingual summary, redacted arguments and taint provenance — never the
          agent’s own narration. If the timer expires, the call is denied. This is the statutory oversight gate.
        </p>
      </header>

      <Panel eyebrow="Awaiting decision" title="Pending requests" actions={<Button variant="ghost" onClick={refresh}>Refresh</Button>}>
        {!pending.result && <p className="mono text-sm text-fg-faint">loading…</p>}
        {pending.result?.kind === "pending" && <PendingState task={pending.result.task} />}
        {pending.result?.kind === "offline" && <PendingState offline />}
        {pending.result?.kind === "error" && <p className="mono text-sm text-threat">{pending.result.message}</p>}
        {pending.result?.kind === "ok" &&
          (pending.result.data.length === 0 ? (
            <div className="rounded-xl border border-dashed border-line px-6 py-10 text-center">
              <Badge tone="safe">queue clear</Badge>
              <p className="mono mt-3 text-xs text-fg-faint">No actions are awaiting human approval.</p>
            </div>
          ) : (
            <ul className="space-y-4">
              {pending.result.data.map((req) => (
                <li key={req.id} className="rounded-xl border border-hitl/30 bg-hitl/5 p-4">
                  <div className="mb-3 flex flex-wrap items-center gap-2">
                    <Badge tone="hitl">{req.approverRole}</Badge>
                    <Badge tone={req.riskScore >= 0.66 ? "threat" : "signal"}>risk {req.riskScore.toFixed(2)}</Badge>
                    <span className="mono ml-auto text-xs text-fg-faint">⏱ {countdown(req.expiresAt)}</span>
                  </div>
                  <Bilingual en={req.summary.en} ar={req.summary.ar} />
                  {req.taintedArguments.length > 0 && (
                    <div className="mt-3 flex flex-wrap items-center gap-1.5">
                      <span className="label-eyebrow">tainted</span>
                      {req.taintedArguments.map((a) => (
                        <Badge key={a} tone="taint">
                          {a}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {req.regulatoryBasis.length > 0 && (
                    <p className="mono mt-2 text-[0.68rem] text-fg-faint">basis: {req.regulatoryBasis.join(" · ")}</p>
                  )}
                  <div className="mt-4 flex gap-2">
                    <Button variant="primary" onClick={() => decide(req, "approved")} disabled={decision.loading}>
                      Approve (endorse)
                    </Button>
                    <Button variant="danger" onClick={() => decide(req, "denied")} disabled={decision.loading}>
                      Deny
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          ))}
      </Panel>
    </div>
  );
}
