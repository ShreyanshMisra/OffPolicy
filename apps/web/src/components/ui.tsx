/** Shared console UI primitives. Presentational only — no backend types defined here. */
import type { ReactNode } from "react";

type Tone = "signal" | "threat" | "safe" | "taint" | "hitl" | "neutral";

const TONE_FG: Record<Tone, string> = {
  signal: "text-signal",
  threat: "text-threat",
  safe: "text-safe",
  taint: "text-taint",
  hitl: "text-hitl",
  neutral: "text-fg-muted",
};
const TONE_DOT: Record<Tone, string> = {
  signal: "bg-signal",
  threat: "bg-threat",
  safe: "bg-safe",
  taint: "bg-taint",
  hitl: "bg-hitl",
  neutral: "bg-fg-faint",
};

export function Panel({
  title,
  eyebrow,
  actions,
  children,
  className = "",
}: {
  title?: ReactNode;
  eyebrow?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel p-5 ${className}`}>
      {(title || eyebrow || actions) && (
        <header className="mb-4 flex items-start justify-between gap-3">
          <div>
            {eyebrow && <div className="label-eyebrow mb-1">{eyebrow}</div>}
            {title && <h2 className="display text-lg font-600 text-fg">{title}</h2>}
          </div>
          {actions}
        </header>
      )}
      {children}
    </section>
  );
}

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={`mono inline-flex items-center gap-1.5 rounded-full border border-line-soft px-2.5 py-0.5 text-[0.7rem] ${TONE_FG[tone]}`}
    >
      <span className={`size-1.5 rounded-full ${TONE_DOT[tone]}`} />
      {children}
    </span>
  );
}

export function Dot({ tone = "neutral", pulse = false }: { tone?: Tone; pulse?: boolean }) {
  return <span className={`inline-block size-2 rounded-full ${TONE_DOT[tone]} ${pulse ? "animate-pulse-dot" : ""}`} />;
}

export function Button({
  children,
  onClick,
  disabled,
  variant = "primary",
  type = "button",
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "primary" | "ghost" | "danger";
  type?: "button" | "submit";
}) {
  const styles: Record<string, string> = {
    primary: "bg-signal text-night hover:brightness-110",
    ghost: "border border-line text-fg hover:bg-surface-2",
    danger: "border border-threat/60 text-threat hover:bg-threat/10",
  };
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={`mono inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-600 transition disabled:cursor-not-allowed disabled:opacity-40 ${styles[variant]}`}
    >
      {children}
    </button>
  );
}

export function Toggle({ on, onChange, label }: { on: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      onClick={() => onChange(!on)}
      className={`relative h-6 w-11 shrink-0 rounded-full border transition ${on ? "border-safe/60 bg-safe/25" : "border-line bg-surface-2"}`}
    >
      <span
        className={`absolute top-0.5 size-4.5 rounded-full transition-all ${on ? "left-5.5 bg-safe" : "left-0.5 bg-fg-faint"}`}
        style={{ width: "1.05rem", height: "1.05rem" }}
      />
    </button>
  );
}

export function Chip({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={`mono rounded-md border px-2.5 py-1 text-xs transition ${
        active ? "border-signal/70 bg-signal/15 text-signal" : "border-line-soft text-fg-muted hover:border-line hover:text-fg"
      }`}
    >
      {children}
    </button>
  );
}

export function Stat({ label, value, tone = "neutral", sub }: { label: string; value: ReactNode; tone?: Tone; sub?: string }) {
  return (
    <div className="rounded-xl border border-line-soft bg-surface/60 p-4">
      <div className="label-eyebrow">{label}</div>
      <div className={`display mt-1 text-2xl font-700 tabular-nums ${TONE_FG[tone]}`}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-fg-faint">{sub}</div>}
    </div>
  );
}

/** Honest empty / pending state for endpoints not yet live (501) or offline API. */
export function PendingState({ task, offline }: { task?: string; offline?: boolean }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-line px-6 py-10 text-center">
      <Dot tone={offline ? "threat" : "signal"} pulse />
      {offline ? (
        <>
          <p className="text-sm text-fg">API not reachable.</p>
          <p className="mono text-xs text-fg-faint">Start it with <span className="text-signal">make dev-api</span> (:8787).</p>
        </>
      ) : (
        <>
          <p className="text-sm text-fg">Live endpoint not yet wired.</p>
          <p className="mono text-xs text-fg-faint">
            This surface is complete; its data path lands with <span className="text-signal">{task ?? "T22"}</span>.
          </p>
        </>
      )}
    </div>
  );
}

export function Bilingual({ en, ar }: { en: string; ar: string }) {
  return (
    <div className="space-y-1">
      <p className="text-sm text-fg">{en}</p>
      <p dir="rtl" lang="ar" className="rtl text-sm text-fg-muted">
        {ar}
      </p>
    </div>
  );
}
