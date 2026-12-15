import { NavLink, Outlet } from "react-router";

export const NAV = [
  { to: "/", label: "Guided Judge Demo" },
  { to: "/pdf-lab", label: "Poisoned PDF Lab" },
  { to: "/arena", label: "Red-Team Arena" },
  { to: "/harness", label: "Runtime Harness & Policies" },
  { to: "/hitl", label: "HITL Oversight Queue" },
  { to: "/benchmarks", label: "Benchmark & Compliance" },
] as const;

export default function App() {
  return (
    <div className="min-h-dvh bg-paper text-ink font-sans">
      <div className="bg-ink px-4 py-1 text-center text-xs text-paper">
        Sandbox disclosure: demo targets are synthetic Chamber-Mirror MCP servers. No real systems, data or funds.
      </div>
      <div className="mx-auto flex max-w-7xl gap-8 px-4 py-6">
        <nav className="w-56 shrink-0 space-y-1">
          <div className="mb-4 text-lg font-bold">OffPolicy</div>
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.to === "/"}
              className={({ isActive }) =>
                `block rounded px-3 py-2 text-sm ${isActive ? "bg-ink text-paper" : "hover:bg-ink/5"}`
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <main className="min-w-0 flex-1">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
