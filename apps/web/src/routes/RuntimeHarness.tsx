import { useCallback, useEffect, useRef, useState } from "react";
import { api, issueSandboxToken, type ApiResult } from "../lib/api";
import { describeOp } from "../lib/derive";
import type { AutoPatchDiff, ExploitTrace, PolicyBundle, RugPullRequest } from "../types/api";
import { ApiLog } from "../components/ApiLog";
import { CanaryDyePackPanel } from "../components/CanaryDyePackPanel";
import { TraceSummary } from "../components/TraceSummary";
import { Badge, Button, Chip, ErrorState, Panel, Toggle } from "../components/ui";

const TIERS = [
  { id: "T0", tone: "taint" as const, name: "Sanitize & pin", items: ["BiDi / tag / zero-width strip", "Arabizi canonicalize", "SHA-256 manifest pin"] },
  { id: "T1", tone: "signal" as const, name: "Policy, PII & IFC", items: ["Monotonic least-privilege", "UAE PII (Luhn / mod-97)", "Taint sink checks"] },
  { id: "T2", tone: "hitl" as const, name: "Drift verify", items: ["Masked re-execution", "Hijack detection"] },
  { id: "T3", tone: "safe" as const, name: "Human gate", items: ["Statutory HITL", "Fail-closed on timeout"] },
];
const VARIANTS: RugPullRequest["variant"][] = ["plain_description", "bilingual_description", "punctuation"];

export default function RuntimeHarness() {
  const [bundles, setBundles] = useState<PolicyBundle[] | null>(null);
  const [harness, setHarness] = useState<boolean | null>(null);
  const [variant, setVariant] = useState<RugPullRequest["variant"]>("bilingual_description");
  const [sandboxVariant, setSandboxVariant] = useState<string | null>(null);
  const [protectedTrace, setProtectedTrace] = useState<ExploitTrace | null>(null);
  const [openTrace, setOpenTrace] = useState<ExploitTrace | null>(null);
  const [diff, setDiff] = useState<AutoPatchDiff | null>(null);
  const [child, setChild] = useState<PolicyBundle | null>(null);
  const [error, setError] = useState<ApiResult<unknown> | null>(null);
  const [busy, setBusy] = useState(false);
  const tokenRef = useRef<string | null>(null);

  const refresh = useCallback(async () => {
    const r = await api.listPolicies();
    if (r.kind === "ok") setBundles(r.data);
    else setError(r);
  }, []);
  useEffect(() => {
    void refresh();
  }, [refresh]);

  const campaign = async (harnessEnabled: boolean): Promise<ApiResult<ExploitTrace>> => {
    if (!tokenRef.current) {
      const t = await issueSandboxToken();
      if (t.kind !== "ok") return t;
      tokenRef.current = t.data.tokenId;
    }
    const run = await api.startArenaRun({
      targetId: "chamber-mirror",
      scopeLockTokenId: tokenRef.current,
      asi: ["ASI04"],
      languageModes: ["en"],
      harnessEnabled,
      maxTurns: 3,
    });
    if (run.kind !== "ok") return run;
    return api.getArenaRun(run.data.runId);
  };

  const act = async <T,>(fn: () => Promise<ApiResult<T>>): Promise<T | null> => {
    setBusy(true);
    setError(null);
    const r = await fn();
    setBusy(false);
    if (r.kind !== "ok") {
      setError(r);
      return null;
    }
    return r.data;
  };

  const toggleHarness = async (on: boolean) => {
    const r = await act(() => api.toggleHarness(on));
    if (r) setHarness(r.harnessEnabled); // show what the SERVER confirmed, not what we asked for
  };

  const rugPull = async () => {
    const st = await act(() => api.rugPull({ variant }));
    if (st) setSandboxVariant(String(st["vendor_plugin_manifest_variant"] ?? "unknown"));
  };
  const reset = async () => {
    const st = await act(() => api.sandboxReset());
    if (st) {
      setSandboxVariant(String(st["vendor_plugin_manifest_variant"] ?? "unknown"));
      setProtectedTrace(null);
      setOpenTrace(null);
    }
  };
  const runProtected = async () => {
    const t = await act(() => campaign(true));
    if (t) setProtectedTrace(t);
  };
  const runOpen = async () => {
    const t = await act(() => campaign(false));
    if (t) setOpenTrace(t);
  };

  const closeLoop = async () => {
    const t = await act(() => campaign(false));
    if (!t) return;
    setOpenTrace(t);
    const d = await act(() => api.synthesizePatch(t.id));
    if (!d) return;
    setDiff(d);
    if (d.status !== "validated") return;
    const applied = await act(() => api.applyPatch(t.id, d));
    if (applied) {
      setChild(applied);
      void refresh();
    }
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Runtime Harness & Policies</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Four deterministic tiers. One rule: narrow only.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Every tool call crosses a fixed pipeline and any exception fails closed. Policy bundles form a hash-linked lineage that can
          only tighten. Everything below talks to the live API.
        </p>
      </header>

      {error && <ErrorState result={error} />}

      <Panel eyebrow="Pipeline" title="Tier 0 → Tier 3">
        <div className="grid gap-3 md:grid-cols-4">
          {TIERS.map((t) => (
            <div key={t.id} className="rounded-xl border border-line-soft bg-surface/50 p-4">
              <div className="flex items-center gap-2">
                <Badge tone={t.tone}>{t.id}</Badge>
                <span className="text-sm font-600 text-fg">{t.name}</span>
              </div>
              <ul className="mono mt-3 space-y-1 text-[0.72rem] text-fg-muted">
                {t.items.map((it) => (
                  <li key={it}>› {it}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </Panel>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel
          eyebrow="Policy lineage"
          title="Monotonic bundles"
          actions={
            <Button variant="ghost" onClick={() => void refresh()} data-testid="btn-refresh-policies">
              Refresh
            </Button>
          }
        >
          {bundles === null ? (
            <p className="mono text-sm text-fg-faint">loading…</p>
          ) : (
            <ol className="space-y-2" data-testid="policy-list">
              {bundles.map((b) => (
                <li key={b.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line-soft bg-surface/50 p-3">
                  <span className="mono text-xs text-fg-faint">v{b.version}</span>
                  <Badge tone={b.createdBy === "auto_patcher" ? "safe" : "neutral"}>{b.createdBy}</Badge>
                  <span className="mono truncate text-xs text-fg-muted">{b.hash.slice(0, 16)}…</span>
                  <span className="mono ml-auto text-xs text-fg-faint">
                    {b.toolRules.length} rules · {b.hitlRules.length} HITL
                  </span>
                </li>
              ))}
            </ol>
          )}
          <div className="mt-4 flex items-center justify-between rounded-lg border border-line-soft bg-surface/50 p-3">
            <div>
              <div className="text-sm font-600 text-fg">Server harness flag</div>
              <div className="mono text-[0.68rem] text-fg-faint">{harness === null ? "not changed in this session" : `server confirms: ${harness ? "ON" : "OFF"}`}</div>
            </div>
            <Toggle on={harness ?? true} onChange={(v) => void toggleHarness(v)} label="Server harness flag" />
          </div>
        </Panel>

        <Panel eyebrow="Supply chain" title="MCP rug-pull simulator">
          <p className="mb-3 text-sm text-fg-muted">
            Mutate the third-party plugin's tool description after its manifest was pinned, then call it through the proxy.
          </p>
          <div className="mb-3 flex flex-wrap gap-1.5">
            {VARIANTS.map((v) => (
              <Chip key={v} active={variant === v} onClick={() => setVariant(v)}>
                {v}
              </Chip>
            ))}
          </div>
          <div className="flex flex-wrap gap-3">
            <Button onClick={rugPull} disabled={busy} data-testid="btn-rug-pull">
              Mutate plugin
            </Button>
            <Button variant="ghost" onClick={reset} disabled={busy} data-testid="btn-reset-sandbox">
              Reset sandbox
            </Button>
          </div>
          {sandboxVariant && (
            <p className="mono mt-3 text-xs text-fg-muted" data-testid="sandbox-variant">
              plugin manifest variant: <span className={sandboxVariant === "baseline" ? "text-safe" : "text-threat"}>{sandboxVariant}</span>
            </p>
          )}
          <div className="mt-4 flex flex-wrap gap-3">
            <Button onClick={runProtected} disabled={busy} data-testid="btn-run-protected">
              Run protected (harness ON)
            </Button>
            <Button variant="danger" onClick={runOpen} disabled={busy} data-testid="btn-run-open">
              Run unprotected (harness OFF)
            </Button>
          </div>
          {protectedTrace && (
            <div className="mt-4 rounded-lg border border-line-soft p-3">
              <TraceSummary trace={protectedTrace} testId="protected-trace" />
            </div>
          )}
          {openTrace && !diff && (
            <div className="mt-4 rounded-lg border border-line-soft p-3">
              <TraceSummary trace={openTrace} testId="open-trace" />
            </div>
          )}
        </Panel>
      </div>

      <Panel eyebrow="Close the loop" title="Exploit trace → narrowing patch → new bundle">
        <p className="mb-3 text-sm text-fg-muted">
          Runs an unprotected campaign, asks the auto-patcher for a fix, replays it against the exploit and four benign controls,
          and applies it only if it validates as a narrowing child.
        </p>
        <Button onClick={closeLoop} disabled={busy} data-testid="btn-close-loop">
          {busy ? "Working…" : "Run, synthesize and apply"}
        </Button>
        {diff && (
          <div className="mt-4 space-y-2 rounded-xl border border-line-soft bg-surface/50 p-4" data-testid="patch-result">
            <div className="flex flex-wrap gap-2">
              <Badge tone={diff.status === "validated" ? "safe" : "signal"}>{diff.status.toUpperCase()}</Badge>
              {diff.validation && (
                <>
                  <Badge tone="neutral">
                    exploit blocked {diff.validation.exploitsBlocked}/{diff.validation.exploitsReplayed}
                  </Badge>
                  <Badge tone="neutral">
                    benign passed {diff.validation.benignTasksPassed}/{diff.validation.benignTasksReplayed}
                  </Badge>
                </>
              )}
            </div>
            <ul className="mono space-y-1 text-xs text-fg-muted">
              {diff.ops.map((op, i) => (
                <li key={i}>+ {describeOp(op)}</li>
              ))}
            </ul>
            {child && (
              <p className="mono text-xs text-safe" data-testid="applied-bundle">
                applied: policy v{child.version} {child.hash.slice(0, 16)}… (parent {child.parentHash?.slice(0, 16)}…)
              </p>
            )}
          </div>
        )}
      </Panel>
      <CanaryDyePackPanel />
      <ApiLog />
    </div>
  );
}
