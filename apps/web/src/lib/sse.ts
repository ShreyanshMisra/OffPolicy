import { EVENT_TYPES, type OffPolicyEvent } from "../types/api";

const KNOWN = new Set<string>(EVENT_TYPES);

/**
 * Subscribe to a session's live event stream. The server validates every event against the
 * Pydantic contract before sending; the client drops unknown types (forward compatibility). TASK: T23
 */
export function subscribeSession(sessionId: string, onEvent: (e: OffPolicyEvent) => void): () => void {
  const base = import.meta.env.VITE_API_BASE_URL ?? "";
  const es = new EventSource(`${base}/api/sessions/${encodeURIComponent(sessionId)}/events`);
  const handler = (msg: MessageEvent<string>) => {
    try {
      const data = JSON.parse(msg.data) as { type?: unknown };
      if (typeof data.type === "string" && KNOWN.has(data.type)) onEvent(data as OffPolicyEvent);
    } catch {
      /* malformed frame — ignore */
    }
  };
  for (const t of EVENT_TYPES) es.addEventListener(t, handler);
  return () => es.close();
}
