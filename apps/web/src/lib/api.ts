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
  EvidenceExportResponse,
  EvidencePackRequest,
  ExploitTrace,
  ForgeInvoiceRequest,
  ForgeInvoiceResponse,
  HealthResponse,
  HitlDecision,
  HitlRequest,
  PaymentRequest,
  PdfInspectResponse,
  PolicyBundle,
  ReconResponse,
  RugPullRequest,
  RunAccepted,
  ScopeLockRequest,
  ScopeLockToken,
  SessionCreated,
} from "../types/api";

const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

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

async function call<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  const method = init?.method ?? "GET";
  const started = performance.now();
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { "content-type": "application/json", "x-offpolicy-session": getSessionId(), ...(init?.headers ?? {}) },
    });
  } catch {
    record(method, path, "offline", performance.now() - started);
    return { kind: "offline" };
  }
  record(method, path, res.status, performance.now() - started);
  if (!res.ok) {
    const body: unknown = await res.json().catch(() => null);
    const { code, message } = describeError(res.status, body);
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

// ── Endpoints (all live) ────────────────────────────────────────────────────────────────────────────────────────
export const api = {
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
  hitlDecide: (id: string, body: HitlDecision) => post<HitlDecision>(`/api/hitl/${enc(id)}/decision`, body),

  // benchmarks (T20) + evidence (T21) + audit (T02)
  latestBenchmark: () => call<BenchmarkScorecard>("/api/benchmarks/latest"),
  listBenchmarks: () => call<BenchmarkScorecard[]>("/api/benchmarks/runs"),
  startBenchmark: (body: BenchmarkRunRequest) => post<RunAccepted>("/api/benchmarks/runs", body),
  exportEvidence: (body: EvidencePackRequest) => post<EvidenceExportResponse>("/api/evidence/export", body),
  verifyAudit: () => call<AuditVerifyResponse>("/api/audit/verify"),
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
