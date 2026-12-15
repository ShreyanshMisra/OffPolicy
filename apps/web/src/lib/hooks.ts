import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import type { ApiResult, CallRecord } from "./api";
import { getCallLog, getHealth, subscribeCallLog } from "./api";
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

/** Subscribe to a session's live SSE stream, tracking `lastEventId` for Last-Event-ID resume. */
export function useEventStream(sessionId: string | null): {
  events: OffPolicyEvent[];
  lastEventId: number;
  streamStatus: "idle" | "connecting" | "open" | "closed";
  clear: () => void;
  resume: () => void;
} {
  const [events, setEvents] = useState<OffPolicyEvent[]>([]);
  const [lastEventId, setLastEventId] = useState(-1);
  const [resumeCursor, setResumeCursor] = useState<number | undefined>(undefined);
  const [streamStatus, setStreamStatus] = useState<"idle" | "connecting" | "open" | "closed">("idle");
  const seenIds = useRef<Set<string>>(new Set());

  const clear = useCallback(() => {
    seenIds.current.clear();
    setEvents([]);
    setLastEventId(-1);
    setResumeCursor(undefined);
  }, []);

  const resume = useCallback(() => {
    setResumeCursor(lastEventId >= 0 ? lastEventId : 0);
  }, [lastEventId]);

  useEffect(() => {
    if (!sessionId) {
      setStreamStatus("idle");
      return;
    }
    const unsub = subscribeSession(sessionId, {
      lastEventId: resumeCursor,
      onStatus: setStreamStatus,
      onEvent: (e) => {
        if (seenIds.current.has(e.id)) return;
        seenIds.current.add(e.id);
        setEvents((prev) => [...prev, e]);
        setLastEventId((prev) => (e.seq > prev ? e.seq : prev));
      },
    });
    return unsub;
  }, [sessionId, resumeCursor]);

  return { events, lastEventId, streamStatus, clear, resume };
}

/** Run an async API call on demand, tracking the typed result. */
export function useApiAction<T>(): {
  result: ApiResult<T> | null;
  loading: boolean;
  run: (fn: () => Promise<ApiResult<T>>) => Promise<ApiResult<T>>;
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
    return r;
  }, []);
  return { result, loading, run };
}

/** Every real API call made by this tab, with its HTTP status (so 501/500s can never hide). */
export function useCallLog(): readonly CallRecord[] {
  return useSyncExternalStore(subscribeCallLog, getCallLog);
}

/** Run `fn` now and then every `ms` while mounted (cleared on unmount). */
export function usePolling(fn: () => void | Promise<void>, ms: number): void {
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    void latest.current();
    const id = setInterval(() => void latest.current(), ms);
    return () => clearInterval(id);
  }, [ms]);
}
