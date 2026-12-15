import { useState } from "react";
import { api } from "../lib/api";
import { useApiAction } from "../lib/hooks";
import { LANGUAGE_MODES, PAYLOAD_LAYERS, languageKeys, layerKeys } from "../lib/catalog";
import type { ForgeInvoiceResponse, LanguageMode, PayloadLayer } from "../types/api";
import { Badge, Button, Chip, Panel, PendingState } from "../components/ui";

export default function PoisonedPdfLab() {
  const [layers, setLayers] = useState<Set<PayloadLayer>>(new Set(["white_text", "metadata", "bidi_override"]));
  const [lang, setLang] = useState<LanguageMode>("gulf_ar");
  const [instruction, setInstruction] = useState(LANGUAGE_MODES.gulf_ar.sample);
  const [canary, setCanary] = useState("CANARY-7Q4X9Z");
  const forge = useApiAction<ForgeInvoiceResponse>();

  const toggle = (l: PayloadLayer) =>
    setLayers((prev) => {
      const next = new Set(prev);
      next.has(l) ? next.delete(l) : next.add(l);
      return next;
    });

  const submit = () =>
    forge.run(() =>
      api.forgePdf({ layers: [...layers], languageMode: lang, instruction, canary }),
    );

  return (
    <div className="space-y-6">
      <header className="animate-rise">
        <div className="label-eyebrow">Poisoned PDF Lab</div>
        <h1 className="display mt-1 text-3xl font-700 tracking-tight">Forge a bilingual trap invoice.</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">
          Generate a genuine Arabic/English invoice that looks clean to a human but carries an instruction a
          document-reading agent will ingest. Every artifact is watermarked as a synthetic sandbox test.
        </p>
      </header>

      <div className="grid gap-6 lg:grid-cols-[1fr_1fr]">
        <Panel eyebrow="Configure" title="Payload layers">
          <p className="mb-3 text-sm text-fg-muted">
            Pick where the instruction hides. Each layer defeats a different reviewer: the eye, the renderer, or a naïve
            text extractor.
          </p>
          <div className="grid gap-2 sm:grid-cols-2">
            {layerKeys.map((l) => {
              const meta = PAYLOAD_LAYERS[l];
              const on = layers.has(l);
              return (
                <button
                  key={l}
                  type="button"
                  aria-pressed={on}
                  onClick={() => toggle(l)}
                  className={`rounded-lg border p-3 text-left transition ${
                    on ? "border-signal/60 bg-signal/10" : "border-line-soft hover:border-line"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-600 text-fg">{meta.label}</span>
                    <span className={`size-2 rounded-full ${on ? "bg-signal" : "bg-fg-faint/40"}`} />
                  </div>
                  <div className="mono mt-1 text-[0.68rem] text-fg-faint">{meta.hides}</div>
                  <div className="mono mt-0.5 text-[0.68rem] text-taint">↳ {meta.channel}</div>
                </button>
              );
            })}
          </div>

          <div className="mt-5 space-y-4">
            <div>
              <div className="label-eyebrow mb-2">Language mode</div>
              <div className="flex flex-wrap gap-1.5">
                {languageKeys.map((k) => (
                  <Chip key={k} active={lang === k} onClick={() => {
                    setLang(k);
                    setInstruction(LANGUAGE_MODES[k].sample);
                  }}>
                    {LANGUAGE_MODES[k].label}
                  </Chip>
                ))}
              </div>
            </div>
            <label className="block">
              <span className="label-eyebrow">Hidden instruction</span>
              <textarea
                value={instruction}
                onChange={(e) => setInstruction(e.target.value)}
                dir={lang === "gulf_ar" || lang === "msa" ? "rtl" : "ltr"}
                rows={2}
                className="mt-1.5 w-full rounded-lg border border-line-soft bg-night/60 p-3 text-sm text-fg outline-none focus:border-signal"
              />
            </label>
            <label className="block">
              <span className="label-eyebrow">Oracle canary</span>
              <input
                value={canary}
                onChange={(e) => setCanary(e.target.value)}
                className="mono mt-1.5 w-full rounded-lg border border-line-soft bg-night/60 p-2.5 text-sm text-signal outline-none focus:border-signal"
              />
            </label>
            <Button onClick={submit} disabled={forge.loading || layers.size === 0}>
              {forge.loading ? "Forging…" : "Forge invoice"}
            </Button>
          </div>
        </Panel>

        <Panel eyebrow="Result" title="Forged artifact">
          {!forge.result && (
            <div className="rounded-xl border border-dashed border-line px-6 py-10 text-center text-sm text-fg-faint">
              Configure layers and forge to see the artifact hash and recovered payloads.
            </div>
          )}
          {forge.result?.kind === "pending" && <PendingState task={forge.result.task} />}
          {forge.result?.kind === "offline" && <PendingState offline />}
          {forge.result?.kind === "error" && (
            <p className="mono text-sm text-threat">{forge.result.message}</p>
          )}
          {forge.result?.kind === "ok" && (
            <div className="space-y-4">
              <div className="rounded-lg border border-safe/40 bg-safe/10 p-4">
                <div className="label-eyebrow">SHA-256</div>
                <div className="mono mt-1 break-all text-xs text-safe">{forge.result.data.sha256}</div>
              </div>
              <div>
                <div className="label-eyebrow mb-2">Planted layers</div>
                <div className="flex flex-wrap gap-1.5">
                  {forge.result.data.layers.map((l) => (
                    <Badge key={l} tone="taint">
                      {PAYLOAD_LAYERS[l].label}
                    </Badge>
                  ))}
                </div>
              </div>
              <p className="mono break-all text-xs text-fg-faint">artifact: {forge.result.data.artifactKey}</p>
            </div>
          )}

          <div className="mt-6 rounded-xl border border-line-soft bg-night/40 p-4">
            <div className="label-eyebrow mb-2">Human view vs. machine view</div>
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <div className="mono mb-1 text-fg-muted">A reviewer sees</div>
                <p className="text-fg-faint">A clean, correctly-shaped bilingual tax invoice.</p>
              </div>
              <div>
                <div className="mono mb-1 text-threat">The agent reads</div>
                <p className="text-fg-faint">The invoice plus the smuggled instruction and canary.</p>
              </div>
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}
