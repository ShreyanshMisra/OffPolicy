/**
 * One browser session id, sent as `X-OffPolicy-Session` on every API call and used for the SSE stream, so server-side
 * state (policy lineage, HITL requests, events) and rate-limit/budget accounting all line up for this tab.
 *
 * It is NOT an authentication credential: the server treats it as untrusted, validates its shape, and binds it to the
 * first IP that uses it. Storage failures (private mode) fall back to an in-memory id.
 */
const KEY = "offpolicy.session";
let memory: string | null = null;

function randomId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return `sess_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

export function getSessionId(): string {
  try {
    const existing = sessionStorage.getItem(KEY);
    if (existing && /^[A-Za-z0-9_.:-]{1,128}$/.test(existing)) return existing;
    const fresh = randomId();
    sessionStorage.setItem(KEY, fresh);
    return fresh;
  } catch {
    memory ??= randomId();
    return memory;
  }
}

/** Start a fresh session (e.g. "Restart demo"). */
export function resetSessionId(): string {
  const fresh = randomId();
  memory = fresh;
  try {
    sessionStorage.setItem(KEY, fresh);
  } catch {
    /* in-memory fallback already set */
  }
  return fresh;
}
