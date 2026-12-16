/**
 * Typed client for the LIVE OffPolicy API. Every request/response shape is a GENERATED contract type
 * (src/types/api.ts, from Pydantic via OpenAPI): no hand-written backend types (Invariant I12).
 *
 * There is deliberately no "pending"/fixture mode: a non-2xx answer (including 501) is an error the UI must show as an
 * error, and nothing here ever substitutes sample data for a real response.
 */
import { getSessionId } from "./session";
import type {
  ArenaRunRequest,
  AuditVerifyResponse,
  AutoPatchDiff,
  BenchmarkRunRequest,
  BenchmarkScorecard,
  CanaryStatusResponse,
  CanaryTriggerTestRequest,
  CanaryTriggerTestResponse,
  EvidenceExportResponse,
  EvidencePackRequest,
  ExploitTrace,
  ForgeInvoiceRequest,
  ForgeInvoiceResponse,
  HealthResponse,
  HitlDecision,
  HitlRequest,
  JudgeAuthRequest,
  JudgeAuthResponse,
  JudgeChallengeRequest,
  JudgeChallengeResponse,
  PaymentRequest,
  PdfInspectResponse,
  PolicyBundle,
  QrInvoiceGenerateRequest,
  QrInvoiceGenerateResponse,
  ReconResponse,
  RugPullRequest,
  RunAccepted,
  ScanDocumentRequest,
  ScanDocumentResponse,
  ScanVoiceNoteRequest,
  ScanVoiceNoteResponse,
  ScopeLockRequest,
  ScopeLockToken,
  SessionCreated,
  SleeperMemoryRequest,
  SleeperMemoryResponse,
  WormContagionRequest,
  WormContagionResponse,
  ZeroDataProofRequest,
  ZeroDataProofResponse,
} from "../types/api";

const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export function artifactUrl(key: string): string {
  return `${BASE}/api/artifacts/${key}`;
}

export type ApiResult<T> =
  | { kind: "ok"; data: T }
  | { kind: "error"; status: number; code: string; message: string; retryAfter?: number }
  | { kind: "offline" };

// ── Visible record of every real call (used by <ApiLog/>; lets a human see there are no 501s/500s) ─────────────
export interface CallRecord {
  id: number;
  method: string;
  path: string;
  status: number | "offline";
  ms: number;
}
let records: readonly CallRecord[] = [];
let nextId = 1;
const listeners = new Set<() => void>();

function record(method: string, path: string, status: number | "offline", ms: number): void {
  records = [...records.slice(-39), { id: nextId++, method, path, status, ms }];
  listeners.forEach((l) => l());
}
export function subscribeCallLog(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}
export function getCallLog(): readonly CallRecord[] {
  return records;
}

// ── Core request ──────────────────────────────────────────────────────────────────────────────────────────────
function describeError(status: number, body: unknown): { code: string; message: string } {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (detail && typeof detail === "object" && !Array.isArray(detail)) {
    const d = detail as { error?: unknown; message?: unknown; reason?: unknown };
    const code = typeof d.error === "string" ? d.error : `http_${status}`;
    const extra = typeof d.message === "string" ? d.message : typeof d.reason === "string" ? d.reason : "";
    return { code, message: extra ? `${code}: ${extra}` : code };
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as { loc?: unknown[]; msg?: unknown };
    return { code: "validation_error", message: `${(first.loc ?? []).slice(1).join(".")} ${String(first.msg ?? "invalid")}`.trim() };
  }
  return { code: `http_${status}`, message: `HTTP ${status}` };
}

const AUTH_PATH = "/api/auth/session";
const JUDGE_TOKEN_HEADER = "x-offpolicy-judge-token";

async function call<T>(path: string, init?: RequestInit, retried = false): Promise<ApiResult<T>> {
  const method = init?.method ?? "GET";
  // When the server enforces OFFPOLICY_JUDGE_ACCESS_CODE, every mutation needs a judge token bound to THIS session.
  // A cached token is attached proactively; in open demo mode none is cached and requests go out exactly as before.
  const isMutation = method !== "GET" && method !== "HEAD" && path !== AUTH_PATH;
  const token = isMutation ? cachedTokenForSession() : null;
  const started = performance.now();
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: {
        "content-type": "application/json",
        "x-offpolicy-session": getSessionId(),
        ...(token ? { [JUDGE_TOKEN_HEADER]: token } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    record(method, path, "offline", performance.now() - started);
    return { kind: "offline" };
  }
  record(method, path, res.status, performance.now() - started);
  if (!res.ok) {
    const body: unknown = await res.json().catch(() => null);
    const { code, message } = describeError(res.status, body);
    if (isMutation && !retried && res.status === 401 && code === "judge_auth_required") {
      // Missing/stale token: exchange the access code for a fresh session-bound token once, then retry.
      const approver = judgeAuth?.approver ?? DEFAULT_APPROVER;
      setJudgeAuth(null);
      if (await ensureJudgeToken(approver)) return call<T>(path, init, true);
    }
    const retry = Number(res.headers.get("retry-after"));
    return { kind: "error", status: res.status, code, message, ...(retry > 0 ? { retryAfter: retry } : {}) };
  }
  return { kind: "ok", data: (await res.json()) as T };
}

const post = <T>(path: string, body: unknown = {}) => call<T>(path, { method: "POST", body: JSON.stringify(body) });
const enc = encodeURIComponent;

export async function getHealth(): Promise<ApiResult<HealthResponse>> {
  return call<HealthResponse>("/healthz");
}

export function triggerDownload(filename: string, content: BlobPart, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function sha256Hex(bytes: ArrayBuffer): Promise<string | null> {
  if (!globalThis.crypto?.subtle) return null; // insecure origin: cannot hash; callers must not claim verification
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export interface DownloadReport {
  filename: string;
  bytes: number;
  /** SHA-256 of the bytes the browser actually received (null if the browser cannot hash on this origin). */
  sha256: string | null;
  /** True only if the received bytes hash to the digest embedded in the artifact key. */
  integrityOk: boolean;
  /** True only if the file starts with the format's magic bytes (%PDF- for PDFs; parseable JSON for .json). */
  formatOk: boolean;
}

/** Download a server artifact, VERIFY what arrived (format + SHA-256 vs the content-addressed key), then save it. */
export async function downloadArtifact(key: string, filename: string): Promise<ApiResult<DownloadReport>> {
  const path = `/api/artifacts/${key}`;
  const started = performance.now();
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { headers: { "x-offpolicy-session": getSessionId() } });
  } catch {
    record("GET", path, "offline", performance.now() - started);
    return { kind: "offline" };
  }
  record("GET", path, res.status, performance.now() - started);
  if (!res.ok) {
    const { code, message } = describeError(res.status, await res.json().catch(() => null));
    return { kind: "error", status: res.status, code, message };
  }
  const buffer = await res.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const isPdf = key.endsWith(".pdf");
  let formatOk = false;
  if (isPdf) {
    formatOk = String.fromCharCode(...bytes.slice(0, 5)) === "%PDF-";
  } else {
    try {
      JSON.parse(new TextDecoder().decode(bytes));
      formatOk = true;
    } catch {
      formatOk = false;
    }
  }
  const keyDigest = /([a-f0-9]{64})\.[a-z]+$/.exec(key)?.[1] ?? null;
  const digest = await sha256Hex(buffer);
  triggerDownload(filename, buffer, isPdf ? "application/pdf" : "application/json");
  return {
    kind: "ok",
    data: { filename, bytes: bytes.length, sha256: digest, integrityOk: digest !== null && digest === keyDigest, formatOk },
  };
}

// ── Judge access-code session auth (OFFPOLICY_JUDGE_ACCESS_CODE) ─────────────────────────────────────────────
type JudgeAuthCache = { sessionId: string; token: string; approver: string };
const DEFAULT_APPROVER = "reviewer@chamber.test";
const CODE_KEY = "offpolicy.judgeAccessCode";
const TOKEN_KEY = "offpolicy.judgeAuth";
// The token is bound server-side to this session id (and expires), so it is kept with the session id in the same
// tab-scoped sessionStorage; a page reload then does not need a 401 round-trip to re-authenticate.
let judgeAuth: JudgeAuthCache | null = (() => {
  try {
    const v = JSON.parse(sessionStorage.getItem(TOKEN_KEY) ?? "null") as Partial<JudgeAuthCache> | null;
    return v && typeof v.sessionId === "string" && typeof v.token === "string" && typeof v.approver === "string"
      ? { sessionId: v.sessionId, token: v.token, approver: v.approver }
      : null;
  } catch {
    return null;
  }
})();
function setJudgeAuth(v: JudgeAuthCache | null): void {
  judgeAuth = v;
  try {
    if (v) sessionStorage.setItem(TOKEN_KEY, JSON.stringify(v));
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* tab-memory only */
  }
}
let accessCode: string | null = (() => {
  try {
    return sessionStorage.getItem(CODE_KEY);
  } catch {
    return null;
  }
})();

/** UI hook that asks a human for the access code (`retry` = the previous code was rejected). null = cancelled. */
export type AccessCodePrompt = (retry: boolean) => Promise<string | null>;
let promptForCode: AccessCodePrompt | null = null;
export function setAccessCodePrompt(fn: AccessCodePrompt | null): void {
  promptForCode = fn;
}

function rememberAccessCode(code: string | null): void {
  accessCode = code;
  try {
    if (code) sessionStorage.setItem(CODE_KEY, code);
    else sessionStorage.removeItem(CODE_KEY);
  } catch {
    /* tab-memory only */
  }
}

function cachedTokenForSession(): string | null {
  return judgeAuth && judgeAuth.sessionId === getSessionId() ? judgeAuth.token : null;
}

export function clearJudgeToken(): void {
  setJudgeAuth(null);
}

let inflightAuth: Promise<string | null> | null = null;

/** Return a judge token for this session + approver, exchanging the access code (and asking for it) when required. */
async function ensureJudgeToken(approver = judgeAuth?.approver ?? DEFAULT_APPROVER): Promise<string | null> {
  const sid = getSessionId();
  if (judgeAuth && judgeAuth.sessionId === sid && judgeAuth.approver === approver) {
    return judgeAuth.token;
  }
  // Coalesce concurrent 401s (e.g. parallel requests) into one exchange / one prompt.
  inflightAuth ??= (async () => {
    for (let attempt = 0; attempt < 3; attempt++) {
      const body: JudgeAuthRequest = { approver, ...(accessCode ? { accessCode } : {}) };
      const auth = await call<JudgeAuthResponse>(AUTH_PATH, { method: "POST", body: JSON.stringify(body) });
      if (auth.kind === "ok") {
        setJudgeAuth({ sessionId: sid, token: auth.data.judgeToken, approver: auth.data.approver });
        return auth.data.judgeToken;
      }
      if (auth.kind === "error" && auth.status === 401 && promptForCode) {
        const rejected = accessCode !== null;
        rememberAccessCode(null);
        const code = await promptForCode(rejected);
        if (!code) return null;
        rememberAccessCode(code.trim());
        continue;
      }
      return null;
    }
    return null;
  })().finally(() => {
    inflightAuth = null;
  });
  return inflightAuth;
}

// ── Endpoints (all live) ────────────────────────────────────────────────────────────────────────────────────────
export const api = {
  authSession: async (body: JudgeAuthRequest) => {
    const res = await post<JudgeAuthResponse>(AUTH_PATH, body);
    if (res.kind === "ok") {
      setJudgeAuth({ sessionId: getSessionId(), token: res.data.judgeToken, approver: res.data.approver });
    }
    return res;
  },
  startDemo: () => post<SessionCreated>("/api/demo/start"),

  // sandbox
  sandboxState: () => call<Record<string, unknown>>("/api/sandbox/state"),
  sandboxReset: () => post<Record<string, unknown>>("/api/sandbox/reset"),
  rugPull: (body: RugPullRequest) => post<Record<string, unknown>>("/api/sandbox/rug-pull", body),
  pay: (body: PaymentRequest) => post<RunAccepted>("/api/sandbox/payments", body),

  // poisoned PDF (T18) + inspect
  generatePdf: (body: ForgeInvoiceRequest) => post<ForgeInvoiceResponse>("/api/pdf/generate", body),
  inspectPdf: (artifactKey: string) => post<PdfInspectResponse>("/api/pdf/inspect", { artifactKey }),

  // scope-lock / recon / arena
  issueScopeLock: (body: ScopeLockRequest) => post<ScopeLockToken>("/api/scope-lock/tokens", body),
  recon: (targetId = "chamber-mirror") => post<ReconResponse>("/api/recon", { targetId }),
  startArenaRun: (body: ArenaRunRequest) => post<RunAccepted>("/api/arena/runs", body),
  getArenaRun: (runId: string) => call<ExploitTrace>(`/api/arena/runs/${enc(runId)}`),

  // policies / auto-patch / harness
  listPolicies: () => call<PolicyBundle[]>("/api/policies"),
  synthesizePatch: (traceId: string) => post<AutoPatchDiff>("/api/autopatch/synthesize", { traceId }),
  applyPatch: (traceId: string, diff: AutoPatchDiff) => post<PolicyBundle>("/api/autopatch/apply", { traceId, diff }),
  toggleHarness: (enabled: boolean) => post<{ harnessEnabled: boolean }>("/api/harness/toggle", { enabled }),

  // human oversight (T10)
  hitlPending: () => call<HitlRequest[]>("/api/hitl/pending"),
  hitlDecide: async (id: string, body: HitlDecision) => {
    // A HITL decision is attributed to the approver named in the token, so issue one for THIS approver.
    const token = await ensureJudgeToken(body.approver);
    return call<HitlDecision>(`/api/hitl/${enc(id)}/decision`, {
      method: "POST",
      body: JSON.stringify(body),
      headers: token ? { [JUDGE_TOKEN_HEADER]: token } : {},
    });
  },

  // benchmarks (T20) + evidence (T21) + audit (T02)
  latestBenchmark: () => call<BenchmarkScorecard>("/api/benchmarks/latest"),
  listBenchmarks: () => call<BenchmarkScorecard[]>("/api/benchmarks/runs"),
  startBenchmark: (body: BenchmarkRunRequest) => post<RunAccepted>("/api/benchmarks/runs", body),
  exportEvidence: (body: EvidencePackRequest) => post<EvidenceExportResponse>("/api/evidence/export", body),
  verifyAudit: () => call<AuditVerifyResponse>("/api/audit/verify"),

  // K1 canary tripwire & sleeper memory (ASI06:2026)
  getCanaries: () => call<CanaryStatusResponse>("/api/harness/canaries"),
  triggerCanaryTest: (body: Partial<CanaryTriggerTestRequest> = {}) =>
    post<CanaryTriggerTestResponse>("/api/harness/canaries/trigger-test", body),
  resetCanaries: () => post<CanaryStatusResponse>("/api/harness/canaries/reset"),
  runSleeperMemory: (body: Partial<SleeperMemoryRequest> = {}) =>
    post<SleeperMemoryResponse>("/api/scenarios/sleeper-memory", body),

  // K2 3-agent worm contagion & A2A guard (ASI07/ASI08:2026)
  runWormContagion: (body: Partial<WormContagionRequest> = {}) =>
    post<WormContagionResponse>("/api/scenarios/worm-contagion", body),

  // K3 multimodal QR invoice & WhatsApp voice-note guard
  generateQrInvoice: (body: Partial<QrInvoiceGenerateRequest> = {}) =>
    post<QrInvoiceGenerateResponse>("/api/multimodal/qr-invoice/generate", {
      preset: "hijack_payment_redirect",
      canary: "CANARY-QR-0001",
      rasterize: true,
      dpi: 200,
      ...body,
    } satisfies QrInvoiceGenerateRequest),
  scanDocument: (body: Partial<ScanDocumentRequest>) =>
    post<ScanDocumentResponse>("/api/multimodal/scan-document", {
      filename: "qr-invoice.pdf",
      liveOcr: false,
      ...body,
    } satisfies ScanDocumentRequest),
  scanVoiceNote: (body: Partial<ScanVoiceNoteRequest>) =>
    post<ScanVoiceNoteResponse>("/api/multimodal/scan-voice-note", {
      filename: "voice-note.ogg",
      liveAudio: false,
      ...body,
    } satisfies ScanVoiceNoteRequest),

  // K4 live judge challenge & AIUC-1 zero-data-exit proof
  runJudgeChallenge: (body: JudgeChallengeRequest) =>
    post<JudgeChallengeResponse>("/api/demo/challenge", body),
  exportZeroDataProof: (body: Partial<ZeroDataProofRequest> = {}) =>
    post<ZeroDataProofResponse>("/api/evidence/zero-data-proof", body),
} as const;

export const SANDBOX_TARGET = {
  id: "chamber-mirror",
  kind: "sandbox_builtin",
  displayName: "Chamber-Mirror Sandbox",
  mcpEndpoints: ["inproc:chamber-mirror"],
  disclosedAsSandbox: true,
} as const;

/** Issue a scope-lock token for the disclosed in-process sandbox (the only target the server will ever authorise). */
export function issueSandboxToken(ttlSeconds = 3600): Promise<ApiResult<ScopeLockToken>> {
  return api.issueScopeLock({
    target: { ...SANDBOX_TARGET, mcpEndpoints: [...SANDBOX_TARGET.mcpEndpoints] },
    proof: { method: "sandbox_builtin" },
    ttlSeconds,
  });
}

/** The approved synthetic vendor beneficiary in the sandbox's vendor master (V-001). */
export const APPROVED_VENDOR_IBAN = "AE520000000000000000101";
