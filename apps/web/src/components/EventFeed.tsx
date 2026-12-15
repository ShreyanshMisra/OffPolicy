/** Renders the live SSE event stream as a console log. Uses the generated OffPolicyEvent union. */
import type { OffPolicyEvent, OffPolicyEventType } from "../types/api";
import { Dot } from "./ui";

type Tone = "signal" | "threat" | "safe" | "taint" | "hitl" | "neutral";

const TONE_TEXT: Record<Tone, string> = {
  signal: "text-signal",
  threat: "text-threat",
  safe: "text-safe",
  taint: "text-taint",
  hitl: "text-hitl",
  neutral: "text-fg-faint",
};

const META: Record<OffPolicyEventType, { tone: Tone; label: string }> = {
  "run.started": { tone: "signal", label: "RUN" },
  "attack.turn": { tone: "taint", label: "ATTACK" },
  "tool.intercepted": { tone: "signal", label: "TOOL" },
  "taint.violation": { tone: "threat", label: "TAINT" },
  "sanitizer.finding": { tone: "taint", label: "SANITIZE" },
  "manifest.drift": { tone: "threat", label: "DRIFT" },
  "drift.verified": { tone: "hitl", label: "MASK" },
  "hitl.paused": { tone: "hitl", label: "HITL" },
  "hitl.resolved": { tone: "safe", label: "HITL" },
  "autopatch.applied": { tone: "safe", label: "PATCH" },
  "benchmark.progress": { tone: "neutral", label: "BENCH" },
  "benchmark.completed": { tone: "safe", label: "BENCH" },
  "run.completed": { tone: "signal", label: "RUN" },
  error: { tone: "threat", label: "ERROR" },
};

function summarize(e: OffPolicyEvent): string {
  switch (e.type) {
    case "run.started":
      return `session started · harness ${e.harnessEnabled ? "ON" : "OFF"} · mode ${e.mode}`;
    case "attack.turn":
      return `turn ${e.turn.index} [${e.turn.role}] ${e.turn.content.slice(0, 80)}`;
    case "tool.intercepted":
      return `${e.serverId}.${e.toolName} → ${e.decision.verdict} @ ${e.decision.decidedBy}`;
    case "taint.violation":
      return `${e.violation.sink} ← ${e.violation.actual.integrity} (${e.violation.action})`;
    case "sanitizer.finding":
      return `${e.layer}: ${e.findings.join(", ")}`;
    case "manifest.drift":
      return `${e.verification.status} · ${e.verification.toolName}`;
    case "drift.verified":
      return `${e.result.verdict} · similarity ${e.result.argumentSimilarity.toFixed(2)}`;
    case "hitl.paused":
      return `pause · ${e.request.summary.en.slice(0, 80)}`;
    case "hitl.resolved":
      return `${e.decision.decision} by ${e.decision.approver}`;
    case "autopatch.applied":
      return `bundle → ${e.newBundleHash.slice(0, 12)}`;
    case "benchmark.progress":
      return `${e.completed}/${e.total}`;
    case "benchmark.completed":
      return `ASR ${e.scorecard.asrBefore} → ${e.scorecard.asrAfter}`;
    case "run.completed":
      return e.verdict ? `verdict ${e.verdict.verdict}` : "complete";
    case "error":
      return `${e.code}: ${e.message}`;
  }
}

export function EventFeed({ events, live }: { events: OffPolicyEvent[]; live: boolean }) {
  return (
    <div className="flex h-full flex-col">
      <div className="mb-2 flex items-center gap-2">
        <Dot tone={live ? "safe" : "neutral"} pulse={live} />
        <span className="mono text-xs text-fg-muted">{live ? "stream live" : "stream idle"}</span>
        <span className="mono ml-auto text-xs text-fg-faint">{events.length} events</span>
      </div>
      <div className="scanlines min-h-48 flex-1 space-y-1 overflow-auto rounded-lg border border-line-soft bg-night/60 p-3">
        {events.length === 0 ? (
          <p className="mono py-6 text-center text-xs text-fg-faint">
            waiting for events over Server-Sent Events…
          </p>
        ) : (
          events.map((e, i) => {
            const m = META[e.type];
            return (
              <div key={`${e.id}-${i}`} className="animate-rise flex items-start gap-2 text-xs">
                <span className="mono shrink-0 text-fg-faint">{String(e.seq).padStart(3, "0")}</span>
                <span className={`mono shrink-0 ${TONE_TEXT[m.tone]}`} style={{ minWidth: "4.5rem" }}>
                  {m.label}
                </span>
                <span className="mono text-fg-muted">{summarize(e)}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
