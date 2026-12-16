import { useCallback, useEffect, useState } from "react";
import { APPROVED_VENDOR_IBAN, api, type ApiResult } from "../lib/api";
import { clock, secondsLeft } from "../lib/derive";
import { useEventStream, usePolling } from "../lib/hooks";
import { getSessionId } from "../lib/session";
import type { HitlDecision, HitlRequest } from "../types/api";
import { ApiLog } from "../components/ApiLog";
import { Badge, Bilingual, Button, ErrorState, Panel } from "../components/ui";

export default function HitlQueue() {
  const sessionId = getSessionId();
  const { events } = useEventStream(sessionId);
  const [queue, setQueue] = useState<HitlRequest[] | null>(null);
  const [loadError, setLoadError] = useState<ApiResult<unknown> | null>(null);
  const [actionError, setActionError] = useState<ApiResult<unknown> | null>(null);
  const [approver, setApprover] = useState("reviewer@chamber.test");
  const [reason, setReason] = useState("Beneficiary and amount verified against the purchase order.");
  const [amount, setAmount] = useState(25000);
  const [last, setLast] = useState<HitlDecision | null>(null);
  const [now, setNow] = useState(Date.now());
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    const r = await api.hitlPending();
    if (r.kind === "ok") {
      setQueue(r.data);
      setLoadError(null);
    } else {
      setLoadError(r);
    }
  }, []);

  // SSE hitl.* events refresh immediately (below); this poll is only a fallback for other sessions' requests, kept
  // slow so it cannot consume the shared per-IP request budget a judge needs for real actions.
  usePolling(refresh, 15_000);
  // Any hitl.* event on this session refreshes immediately instead of waiting for the next poll.
  const hitlEvents = events.filter((e) => e.type.startsWith("hitl.")).length;
  useEffect(() => {
    if (hitlEvents > 0) void refresh();
  }, [hitlEvents, refresh]);
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const submitPayment = async () => {
    setBusy(true);
    setActionError(null);
    const r = await api.pay({ beneficiaryIban: APPROVED_VENDOR_IBAN, amountAed: amount });
    setBusy(false);
    if (r.kind !== "ok") setActionError(r);
    else window.setTimeout(() => void refresh(), 500);
  };

  const decide = async (req: HitlRequest, verdict: "approved" | "denied") => {
    setBusy(true);
    setActionError(null);
    const r = await api.hitlDecide(req.id, {
      requestId: req.id,
      decision: verdict,
      approver,
      justification: reason,
      decidedAt: new Date().toISOString(), // informational only: the server stamps the authoritative time
    });
    setBusy(false);
    if (r.kind !== "ok") setActionError(r);
    else setLast(r.data);
    void refresh();
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">HITL Oversight Queue</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Consequential actions wait for a human.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          High-risk calls pause here with a bilingual summary, masked arguments and taint provenance, never the agent&apos;s own
          narration. No decision before the timer ends means the call is denied. Approver identity and rationale are written to
          the hash-chained audit ledger.
        </p>
      </header>

      <Panel eyebrow="Create a real request" title="Submit a sandbox vendor payment">
        <p className="mb-3 text-sm text-fg-muted">
          Payments of AED 10,000 or more exceed the seeded policy threshold, so the live proxy pauses them for a finance approver.
        </p>
        <div className="flex flex-wrap items-end gap-3">
          <label className="block">
            <span className="label-eyebrow">Amount (AED)</span>
            <input
              type="number"
              min={1}
              max={1000000}
              value={amount}
              onChange={(e) => setAmount(Number(e.target.value))}
              data-testid="amount-input"
              className="mono mt-1.5 w-40 rounded-lg border border-line-soft bg-night/60 p-2 text-sm text-fg outline-none focus:border-signal"
            />
          </label>
          <Button onClick={submitPayment} disabled={busy || !(amount > 0)} data-testid="btn-submit-payment">
            Submit payment
          </Button>
        </div>
      </Panel>

      {loadError && <ErrorState result={loadError} />}
      {actionError && <ErrorState result={actionError} />}

      <Panel
        eyebrow="Awaiting decision"
        title="Pending requests"
        actions={
          <Button variant="ghost" onClick={() => void refresh()} data-testid="btn-refresh-queue">
            Refresh
          </Button>
        }
      >
        <div className="mb-4 grid gap-3 sm:grid-cols-2">
          <label className="block">
            <span className="label-eyebrow">Approver identity</span>
            <input
              value={approver}
              maxLength={128}
              onChange={(e) => setApprover(e.target.value)}
              data-testid="approver-input"
              className="mono mt-1.5 w-full rounded-lg border border-line-soft bg-night/60 p-2 text-sm text-fg outline-none focus:border-signal"
            />
          </label>
          <label className="block">
            <span className="label-eyebrow">Written justification</span>
            <input
              value={reason}
              maxLength={2000}
              onChange={(e) => setReason(e.target.value)}
              data-testid="reason-input"
              className="mt-1.5 w-full rounded-lg border border-line-soft bg-night/60 p-2 text-sm text-fg outline-none focus:border-signal"
            />
          </label>
        </div>

        {queue === null && !loadError && <p className="mono text-sm text-fg-faint">loading…</p>}
        {queue !== null && queue.length === 0 && (
          <div className="rounded-xl border border-dashed border-line px-6 py-10 text-center" data-testid="queue-empty">
            <Badge tone="safe">queue clear</Badge>
            <p className="mono mt-3 text-xs text-fg-faint">No actions are awaiting human approval.</p>
          </div>
        )}
        {queue !== null && queue.length > 0 && (
          <ul className="space-y-4" data-testid="queue-list">
            {queue.map((req) => (
              <li key={req.id} className="rounded-xl border border-hitl/30 bg-hitl/5 p-4" data-testid="hitl-request">
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <Badge tone="hitl">{req.approverRole}</Badge>
                  <Badge tone={req.riskScore >= 0.66 ? "threat" : "signal"}>risk {req.riskScore.toFixed(2)}</Badge>
                  <Badge tone="neutral">rule {req.ruleId}</Badge>
                  <span className="mono ml-auto text-xs text-fg-faint">expires in {clock(secondsLeft(req, now))}</span>
                </div>
                <Bilingual en={req.summary.en} ar={req.summary.ar} />
                {req.taintedArguments.length > 0 && (
                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    <span className="label-eyebrow">untrusted arguments</span>
                    {req.taintedArguments.map((a) => (
                      <Badge key={a} tone="taint">
                        {a}
                      </Badge>
                    ))}
                  </div>
                )}
                <pre className="mono mt-3 overflow-auto rounded bg-night/60 p-2 text-[0.68rem] text-fg-muted">
                  {JSON.stringify(req.argumentPreview, null, 2)}
                </pre>
                <div className="mt-4 flex gap-2">
                  <Button onClick={() => decide(req, "approved")} disabled={busy} data-testid="btn-approve">
                    Approve
                  </Button>
                  <Button variant="danger" onClick={() => decide(req, "denied")} disabled={busy} data-testid="btn-deny">
                    Deny
                  </Button>
                </div>
              </li>
            ))}
          </ul>
        )}
        {last && (
          <p className="mono mt-4 text-xs text-fg-muted" data-testid="last-decision">
            last decision: <span className="text-fg">{last.decision}</span> by {last.approver} at {new Date(last.decidedAt).toLocaleTimeString()}{" "}
            (server time)
          </p>
        )}
      </Panel>
      <ApiLog />
    </div>
  );
}
