import { EVENT_TYPES, type OffPolicyEvent } from "../types/api";

const KNOWN = new Set<string>(EVENT_TYPES);

export interface StreamOptions {
  lastEventId?: number;
  onEvent: (e: OffPolicyEvent) => void;
  onStatus?: (status: "connecting" | "open" | "closed") => void;
}

function parseAndEmit(raw: string, onEvent: (e: OffPolicyEvent) => void): number | null {
  try {
    const data = JSON.parse(raw) as { type?: unknown; seq?: unknown };
    if (typeof data.type === "string" && KNOWN.has(data.type)) {
      onEvent(data as OffPolicyEvent);
      return typeof data.seq === "number" ? data.seq : null;
    }
  } catch {
    /* malformed frame — ignore */
  }
  return null;
}

/**
 * Subscribe to a session's live SSE stream with EventSource + Last-Event-ID resume support.
 * When `lastEventId >= 0` is supplied, resumes via fetch streaming with the `Last-Event-ID` header
 * (matching `session_events` in `api/routes/system.py`); otherwise uses native `EventSource`.
 */
export function subscribeSession(
  sessionId: string,
  onEventOrOpts: ((e: OffPolicyEvent) => void) | StreamOptions,
): () => void {
  const opts: StreamOptions = typeof onEventOrOpts === "function" ? { onEvent: onEventOrOpts } : onEventOrOpts;
  const base = import.meta.env.VITE_API_BASE_URL ?? "";
  const url = `${base}/api/sessions/${encodeURIComponent(sessionId)}/events`;

  if (opts.lastEventId !== undefined && opts.lastEventId >= 0) {
    const controller = new AbortController();
    opts.onStatus?.("connecting");
    void (async () => {
      try {
        const res = await fetch(url, {
          headers: { Accept: "text/event-stream", "Last-Event-ID": String(opts.lastEventId) },
          signal: controller.signal,
        });
        if (!res.ok || !res.body) {
          opts.onStatus?.("closed");
          return;
        }
        opts.onStatus?.("open");
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split("\n\n");
          buffer = frames.pop() ?? "";
          for (const frame of frames) {
            const dataLines = frame
              .split("\n")
              .filter((ln) => ln.startsWith("data:"))
              .map((ln) => ln.slice(5).trim());
            if (dataLines.length > 0) parseAndEmit(dataLines.join("\n"), opts.onEvent);
          }
        }
      } catch {
        /* aborted or offline */
      } finally {
        opts.onStatus?.("closed");
      }
    })();
    return () => controller.abort();
  }

  opts.onStatus?.("connecting");
  const es = new EventSource(url);
  es.onopen = () => opts.onStatus?.("open");
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) opts.onStatus?.("closed");
  };
  const handler = (msg: MessageEvent<string>) => {
    parseAndEmit(msg.data, opts.onEvent);
  };
  for (const t of EVENT_TYPES) es.addEventListener(t, handler);
  return () => {
    es.close();
    opts.onStatus?.("closed");
  };
}
