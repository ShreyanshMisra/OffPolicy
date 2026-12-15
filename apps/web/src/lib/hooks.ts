import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiResult } from "./api";
import { getHealth } from "./api";
import { subscribeSession } from "./sse";
import type { HealthResponse, OffPolicyEvent } from "../types/api";

type HealthState = { status: "loading" } | { status: "up"; info: HealthResponse } | { status: "down" };

/** Polls /healthz so the console can show whether the backend is live. */
export function useHealth(intervalMs = 10_000): HealthState {
  const [state, setState] = useState<HealthState>({ status: "loading" });
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const r = await getHealth();
      if (!alive) return;
      setState(r.kind === "ok" ? { status: "up", info: r.data } : { status: "down" });
    };
    void tick();
    const id = setInterval(tick, intervalMs);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [intervalMs]);
  return state;
}

/** Subscribe to a session's live SSE stream, accumulating events. */
export function useEventStream(sessionId: string | null): { events: OffPolicyEvent[]; clear: () => void } {
  const [events, setEvents] = useState<OffPolicyEvent[]>([]);
  const clear = useCallback(() => setEvents([]), []);
  useEffect(() => {
    if (!sessionId) return;
    setEvents([]);
    const unsub = subscribeSession(sessionId, (e) => setEvents((prev) => [...prev, e]));
    return unsub;
  }, [sessionId]);
  return { events, clear };
}

/** Run an async API call on demand, tracking the typed result. */
export function useApiAction<T>(): {
  result: ApiResult<T> | null;
  loading: boolean;
  run: (fn: () => Promise<ApiResult<T>>) => Promise<void>;
} {
  const [result, setResult] = useState<ApiResult<T> | null>(null);
  const [loading, setLoading] = useState(false);
  const latest = useRef(0);
  const run = useCallback(async (fn: () => Promise<ApiResult<T>>) => {
    const token = ++latest.current;
    setLoading(true);
    const r = await fn();
    if (token === latest.current) {
      setResult(r);
      setLoading(false);
    }
  }, []);
  return { result, loading, run };
}
