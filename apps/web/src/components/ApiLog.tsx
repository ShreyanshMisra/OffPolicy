/** Live list of the real API calls this tab made. Anything not 2xx is highlighted. */
import { useCallLog } from "../lib/hooks";

export function ApiLog({ limit = 8 }: { limit?: number }) {
  const calls = useCallLog().slice(-limit).reverse();
  return (
    <div data-testid="api-log" className="rounded-lg border border-line-soft bg-night/60 p-3">
      <div className="label-eyebrow mb-2">Live API calls</div>
      {calls.length === 0 ? (
        <p className="mono text-xs text-fg-faint">none yet</p>
      ) : (
        <ul className="space-y-0.5">
          {calls.map((c) => {
            const ok = typeof c.status === "number" && c.status >= 200 && c.status < 300;
            return (
              <li key={c.id} className="mono flex items-center gap-2 text-[0.7rem]">
                <span className={ok ? "text-safe" : "text-threat"} data-status={c.status}>
                  {c.status === "offline" ? "OFFLINE" : c.status}
                </span>
                <span className="text-fg-faint">{c.method}</span>
                <span className="truncate text-fg-muted">{c.path}</span>
                <span className="ml-auto text-fg-faint">{Math.round(c.ms)} ms</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
