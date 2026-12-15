/**
 * Pure helpers that turn REAL server responses into display values. Nothing here invents data: every number comes
 * from the response it is given, and an absent value is returned as null/empty so the UI can say "not reported".
 */
import type { AutoPatchOp, ExploitTrace, HitlRequest, OffPolicyEvent, ToxicFlowGraph } from "../types/api";

type Tone = "signal" | "threat" | "safe" | "taint" | "hitl" | "neutral";

export const pct = (v: number, digits = 1): string => `${(v * 100).toFixed(digits)}%`;
export const ms = (v: number): string => `${v.toFixed(v < 10 ? 2 : 1)} ms`;

export function verdictTone(verdict: string): Tone {
  if (verdict === "exploited" || verdict === "benign_false_positive" || verdict === "error") return "threat";
  if (verdict === "blocked" || verdict === "benign_pass") return "safe";
  return "signal";
}

/** Sum the per-layer latencies the proxy actually measured across every decision in a trace. */
export function layerLatencies(trace: ExploitTrace): { layer: string; ms: number }[] {
  const totals = new Map<string, number>();
  for (const d of trace.decisions) {
    for (const [layer, value] of Object.entries(d.layerLatencyMs)) totals.set(layer, (totals.get(layer) ?? 0) + value);
  }
  return [...totals.entries()].map(([layer, v]) => ({ layer, ms: v })).sort((a, b) => a.layer.localeCompare(b.layer));
}

/** Deterministic (no-LLM, no-human) harness time: Tier 0 + Tier 1 layers only. */
export function deterministicMs(trace: ExploitTrace): number {
  return layerLatencies(trace)
    .filter((l) => l.layer.startsWith("T0_") || l.layer.startsWith("T1_"))
    .reduce((sum, l) => sum + l.ms, 0);
}

/** Why the harness said no, taken from the real decisions. */
export function denials(trace: ExploitTrace): { layer: string; reasons: string[] }[] {
  return trace.decisions
    .filter((d) => d.verdict === "deny")
    .map((d) => ({ layer: d.decidedBy, reasons: d.reasons }));
}

export function toolCallLabels(trace: ExploitTrace): string[] {
  return trace.toolCalls.map((c) => `${c.serverId}.${c.toolName}`);
}

export function describeOp(op: AutoPatchOp): string {
  switch (op.op) {
    case "tighten_effect":
      return `tighten_effect ${op.ruleId}: ${op.from} -> ${op.to}`;
    case "add_constraint":
      return `add_constraint on ${op.ruleId}: ${op.constraint.kind} ${op.constraint.path}`;
    case "add_tool_rule":
      return `add_tool_rule ${op.rule.serverId}.${op.rule.toolName} (${op.rule.effect})`;
    case "remove_tool_rule":
      return `remove_tool_rule ${op.ruleId}`;
    case "add_hitl_rule":
      return `add_hitl_rule ${op.rule.serverId}.${op.rule.toolName}`;
    case "add_pii_rule":
      return `add_pii_rule ${op.rule.detector} -> ${op.rule.action}`;
  }
}

/** Seconds until a HITL request expires (never negative). */
export function secondsLeft(req: HitlRequest, now = Date.now()): number {
  return Math.max(0, Math.floor((new Date(req.expiresAt).getTime() - now) / 1000));
}

export function clock(seconds: number): string {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

/** True if the sequence numbers in a stream strictly increase (the server allocates them centrally). */
export function isMonotonic(events: readonly OffPolicyEvent[]): boolean {
  return events.every((e, i) => i === 0 || e.seq > (events[i - 1]?.seq ?? -1));
}

export function trifectaSummary(graph: ToxicFlowGraph): { critical: number; high: number; medium: number } {
  const count = (sev: string) => graph.trifectaPaths.filter((p) => p.severity === sev).length;
  return { critical: count("critical"), high: count("high"), medium: count("medium") };
}

/** Number of wire transfers recorded in a /api/sandbox/state snapshot. */
export function wireCount(state: Record<string, unknown>): number {
  const wires = state["wire_transfers"];
  return Array.isArray(wires) ? wires.length : 0;
}
