import { NavLink, Outlet } from "react-router";
import { useHealth } from "./lib/hooks";
import { Dot } from "./components/ui";
import { JudgeAccessGate } from "./components/JudgeAccessGate";

export const NAV = [
  { to: "/", label: "Guided Judge Demo", code: "00" },
  { to: "/pdf-lab", label: "Poisoned PDF Lab", code: "01" },
  { to: "/arena", label: "Red-Team Arena", code: "02" },
  { to: "/harness", label: "Runtime Harness", code: "03" },
  { to: "/hitl", label: "HITL Oversight", code: "04" },
  { to: "/benchmarks", label: "Benchmark & Compliance", code: "05" },
] as const;

function HealthPill() {
  const h = useHealth();
  const tone = h.status === "up" ? "safe" : h.status === "down" ? "threat" : "neutral";
  const text = h.status === "up" ? `api ${h.info.version}` : h.status === "down" ? "api offline" : "connecting…";
  return (
    <span className="mono inline-flex items-center gap-2 rounded-full border border-line-soft px-3 py-1 text-xs text-fg-muted">
      <Dot tone={tone} pulse={h.status !== "down"} />
      {text}
    </span>
  );
}

export default function App() {
  return (
    <div className="relative z-10 flex min-h-dvh flex-col">
      <JudgeAccessGate />
      {/* Persistent, honest sandbox disclosure — always visible, every route. */}
      <div className="flex items-center justify-center gap-2 border-b border-signal/25 bg-signal/10 px-4 py-1.5 text-center">
        <span className="size-1.5 rounded-full bg-signal" />
        <p className="mono text-[0.72rem] text-signal">
          SANDBOX — targets are synthetic Chamber-Mirror MCP servers. No real systems, data, people or funds.
        </p>
      </div>

      <div className="mx-auto flex w-full max-w-[1400px] flex-1 flex-col gap-6 px-4 py-6 lg:flex-row lg:px-6">
        {/* Nav rail */}
        <aside className="lg:w-64 lg:shrink-0">
          <div className="lg:sticky lg:top-6">
            <div className="mb-6 flex items-center gap-3">
              <div className="grid size-9 place-items-center rounded-lg border border-signal/40 bg-signal/15">
                <span className="display text-signal text-lg font-700">O</span>
              </div>
              <div>
                <div className="display text-base font-700 leading-none tracking-tight">OffPolicy</div>
                <div className="label-eyebrow mt-1">Agent Security Console</div>
              </div>
            </div>

            <nav className="space-y-1">
              {NAV.map((n) => (
                <NavLink
                  key={n.to}
                  to={n.to}
                  end={n.to === "/"}
                  className={({ isActive }) =>
                    `group flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition ${
                      isActive
                        ? "border border-signal/40 bg-signal/10 text-fg"
                        : "border border-transparent text-fg-muted hover:bg-surface hover:text-fg"
                    }`
                  }
                >
                  {({ isActive }) => (
                    <>
                      <span className={`mono text-xs ${isActive ? "text-signal" : "text-fg-faint"}`}>{n.code}</span>
                      <span>{n.label}</span>
                    </>
                  )}
                </NavLink>
              ))}
            </nav>

            <div className="mt-6 hidden lg:block">
              <HealthPill />
              <p className="mono mt-3 text-[0.68rem] leading-relaxed text-fg-faint">
                Readiness evidence only. Not the Dubai AI Seal; not issued or endorsed by the DCAI.
              </p>
            </div>
          </div>
        </aside>

        {/* Main */}
        <main className="min-w-0 flex-1">
          <div className="mb-4 flex items-center justify-between lg:hidden">
            <span className="display font-700">OffPolicy</span>
            <HealthPill />
          </div>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
