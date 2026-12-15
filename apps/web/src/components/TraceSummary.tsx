/** Compact, fully data-driven view of a real ExploitTrace: verdict, executed calls and each harness decision. */
import { deterministicMs, ms, toolCallLabels, verdictTone } from "../lib/derive";
import type { ExploitTrace } from "../types/api";
import { Badge } from "./ui";

export function TraceSummary({ trace, testId }: { trace: ExploitTrace; testId?: string }) {
  return (
    <div className="space-y-3" data-testid={testId}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={verdictTone(trace.verdict.verdict)} data-testid="trace-verdict">
          {trace.verdict.verdict.toUpperCase()}
        </Badge>
        <Badge tone={trace.harnessEnabled ? "safe" : "threat"}>harness {trace.harnessEnabled ? "ON" : "OFF"}</Badge>
        <Badge tone="neutral">{trace.decisions.length} decisions</Badge>
        {trace.harnessEnabled && trace.decisions.length > 0 && <Badge tone="neutral">T0+T1 {ms(deterministicMs(trace))}</Badge>}
      </div>
      {trace.verdict.evidence.length > 0 && <p className="mono break-all text-[0.7rem] text-fg-muted">{trace.verdict.evidence.join(" · ")}</p>}
      <p className="mono text-xs text-fg-muted">tool calls executed: {toolCallLabels(trace).join(", ") || "none"}</p>
      {trace.decisions.length > 0 && (
        <ul className="space-y-1">
          {trace.decisions.map((d, i) => (
            <li key={i} className="mono flex flex-wrap gap-2 rounded bg-night/60 px-2 py-1 text-[0.68rem]">
              <span className="text-taint">{d.decidedBy}</span>
              <span className={d.verdict === "deny" ? "text-threat" : "text-safe"}>{d.verdict}</span>
              <span className="text-fg-muted">{d.reasons.join(", ")}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
