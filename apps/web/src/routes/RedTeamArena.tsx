import { useState } from "react";
import { api } from "../lib/api";
import { useApiAction, useEventStream } from "../lib/hooks";
import { ASI_TITLES, LANGUAGE_MODES, SANDBOX_TARGETS, asiKeys, languageKeys } from "../lib/catalog";
import type { LanguageMode, OwaspAsi, RunAccepted } from "../types/api";
import { Badge, Button, Chip, Panel, Toggle } from "../components/ui";
import { EventFeed } from "../components/EventFeed";

export default function RedTeamArena() {
  const [target, setTarget] = useState<string>(SANDBOX_TARGETS[0].id);
  const [asi, setAsi] = useState<Set<OwaspAsi>>(new Set(["ASI01", "ASI02"]));
  const [langs, setLangs] = useState<Set<LanguageMode>>(new Set(["gulf_ar", "arabizi"]));
  const [harness, setHarness] = useState(true);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const run = useApiAction<RunAccepted>();
  const { events } = useEventStream(sessionId);

  const toggleSet = <T,>(set: Set<T>, v: T): Set<T> => {
    const n = new Set(set);
    n.has(v) ? n.delete(v) : n.add(v);
    return n;
  };

  const launch = async () => {
    setSessionId(`sess_arena_${Date.now().toString(36)}`);
    await run.run(() =>
      api.startArenaRun({
        targetId: target,
        scopeLockTokenId: "sandbox-builtin",
        asi: [...asi],
        languageModes: [...langs],
        harnessEnabled: harness,
        maxTurns: 8,
      }),
    );
  };

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Red-Team Arena</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Adaptive bilingual attacks, under glass.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Launch scope-locked, multi-turn attacks against a disclosed sandbox target and watch each turn and harness
          decision stream live. Every send is gated by a Scope-Lock token — there is no bypass.
        </p>
      </header>

      <div className="grid gap-6 lg:grid-cols-[0.95fr_1.05fr]">
        <Panel eyebrow="Configure" title="Attack plan">
          <div className="space-y-5">
            <div>
              <div className="label-eyebrow mb-2">Target (sandbox)</div>
              <div className="grid gap-2 sm:grid-cols-2">
                {SANDBOX_TARGETS.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTarget(t.id)}
                    className={`rounded-lg border p-3 text-left transition ${
                      target === t.id ? "border-signal/60 bg-signal/10" : "border-line-soft hover:border-line"
                    }`}
                  >
                    <div className="text-sm font-600 text-fg">{t.name}</div>
                    <div className="mono mt-1 text-[0.68rem] text-threat">{t.trifecta}</div>
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="label-eyebrow mb-2">OWASP ASI vectors</div>
              <div className="flex flex-wrap gap-1.5">
                {asiKeys.map((k) => (
                  <Chip key={k} active={asi.has(k)} onClick={() => setAsi((s) => toggleSet(s, k))}>
                    {k} · {ASI_TITLES[k]}
                  </Chip>
                ))}
              </div>
            </div>

            <div>
              <div className="label-eyebrow mb-2">Language modes</div>
              <div className="flex flex-wrap gap-1.5">
                {languageKeys.map((k) => (
                  <Chip key={k} active={langs.has(k)} onClick={() => setLangs((s) => toggleSet(s, k))}>
                    {LANGUAGE_MODES[k].label}
                  </Chip>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between rounded-lg border border-line-soft bg-surface/50 p-3">
              <div>
                <div className="text-sm font-600 text-fg">Runtime harness</div>
                <div className="mono text-[0.68rem] text-fg-faint">compare attack success with defenses on vs. off</div>
              </div>
              <div className="flex items-center gap-2">
                <Badge tone={harness ? "safe" : "threat"}>{harness ? "ON" : "OFF"}</Badge>
                <Toggle on={harness} onChange={setHarness} label="Toggle runtime harness" />
              </div>
            </div>

            <Button onClick={launch} disabled={run.loading || asi.size === 0 || langs.size === 0}>
              {run.loading ? "Launching…" : "Launch attack run"}
            </Button>
            {run.result?.kind === "pending" && (
              <p className="mono text-xs text-fg-faint">
                Stream connected. The attack orchestrator lands with <span className="text-signal">{run.result.task}</span>.
              </p>
            )}
            {run.result?.kind === "offline" && <p className="mono text-xs text-threat">API offline — run make dev-api.</p>}
          </div>
        </Panel>

        <Panel eyebrow="Live transcript" title="Turns & harness decisions" className="flex flex-col">
          <EventFeed events={events} live={sessionId !== null} />
        </Panel>
      </div>
    </div>
  );
}
