import { useEffect } from "react";
import { api } from "../lib/api";
import { useApiAction } from "../lib/hooks";
import type { PolicyBundle } from "../types/api";
import { Badge, Panel, PendingState } from "../components/ui";

const TIERS = [
  { id: "T0", tone: "taint" as const, name: "Sanitize & pin", items: ["BiDi / tag / zero-width strip", "Arabizi canonicalize", "SHA-256 manifest pin"] },
  { id: "T1", tone: "signal" as const, name: "Policy, PII & IFC", items: ["Monotonic least-privilege", "UAE PII (Luhn / mod-97)", "Taint sink checks"] },
  { id: "T2", tone: "hitl" as const, name: "Drift verify", items: ["Masked re-execution", "Hijack detection"] },
  { id: "T3", tone: "safe" as const, name: "Human gate", items: ["Statutory HITL", "Fail-closed on timeout"] },
];

export default function RuntimeHarness() {
  const policies = useApiAction<PolicyBundle[]>();
  useEffect(() => {
    void policies.run(api.listPolicies);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Runtime Harness & Policies</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Four deterministic tiers. One rule: narrow only.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Every tool call crosses a fixed pipeline. Any exception fails closed. Policy bundles form a hash-linked
          lineage that can only tighten within a session.
        </p>
      </header>

      <Panel eyebrow="Pipeline" title="Tier 0 → Tier 3">
        <div className="grid gap-3 md:grid-cols-4">
          {TIERS.map((t, i) => (
            <div key={t.id} className="relative rounded-xl border border-line-soft bg-surface/50 p-4">
              <div className="flex items-center gap-2">
                <Badge tone={t.tone}>{t.id}</Badge>
                <span className="text-sm font-600 text-fg">{t.name}</span>
              </div>
              <ul className="mono mt-3 space-y-1 text-[0.72rem] text-fg-muted">
                {t.items.map((it) => (
                  <li key={it}>› {it}</li>
                ))}
              </ul>
              {i < TIERS.length - 1 && (
                <span className="absolute -right-2.5 top-1/2 hidden -translate-y-1/2 text-fg-faint md:block">→</span>
              )}
            </div>
          ))}
        </div>
        <p className="mono mt-4 text-xs text-fg-faint">
          deny (default) · exception → deny · HITL timeout → deny · manifest drift → block
        </p>
      </Panel>

      <Panel eyebrow="Policy lineage" title="Monotonic bundles">
        {!policies.result && <p className="mono text-sm text-fg-faint">loading…</p>}
        {policies.result?.kind === "pending" && <PendingState task={policies.result.task} />}
        {policies.result?.kind === "offline" && <PendingState offline />}
        {policies.result?.kind === "error" && <p className="mono text-sm text-threat">{policies.result.message}</p>}
        {policies.result?.kind === "ok" &&
          (policies.result.data.length === 0 ? (
            <p className="mono text-sm text-fg-faint">No bundles yet. The seed bundle is created on first session.</p>
          ) : (
            <ol className="space-y-2">
              {policies.result.data.map((b) => (
                <li key={b.id} className="flex items-center gap-3 rounded-lg border border-line-soft bg-surface/50 p-3">
                  <span className="mono text-xs text-fg-faint">v{b.version}</span>
                  <Badge tone={b.createdBy === "auto_patcher" ? "safe" : "neutral"}>{b.createdBy}</Badge>
                  <span className="mono truncate text-xs text-fg-muted">{b.hash.slice(0, 16)}…</span>
                  <span className="mono ml-auto text-xs text-fg-faint">
                    {b.toolRules.length} rules · {b.hitlRules.length} HITL
                  </span>
                </li>
              ))}
            </ol>
          ))}
        <p className="mono mt-4 text-xs text-fg-faint">
          Each child bundle must satisfy is_narrowing(parent, child): effects only escalate, constraints only add.
        </p>
      </Panel>
    </div>
  );
}
