/**
 * Typed API client. Every response shape is a GENERATED contract type (src/types/api.ts) —
 * no hand-written backend types. Planned endpoints currently answer 501 with their Task ID; the
 * client turns that into a first-class `pending` result so the UI can stay honest about what is
 * live versus still being built (T22), rather than faking data.
 */
import type {
  AuditVerifyResponse,
  BenchmarkScorecard,
  ForgeInvoiceRequest,
  ForgeInvoiceResponse,
  HealthResponse,
  HitlDecision,
  HitlRequest,
  PolicyBundle,
  RunAccepted,
  SessionCreated,
} from "../types/api";

const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export type ApiResult<T> =
  | { kind: "ok"; data: T }
  | { kind: "pending"; task: string } // 501 not_implemented — endpoint planned, not yet live
  | { kind: "error"; status: number; message: string }
  | { kind: "offline" }; // network/CORS failure — API not reachable

interface NotImplementedDetail {
  detail?: { error?: string; task?: string };
}

async function call<T>(path: string, init?: RequestInit): Promise<ApiResult<T>> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    return { kind: "offline" };
  }
  if (res.status === 501) {
    const body = (await res.json().catch(() => ({}))) as NotImplementedDetail;
    return { kind: "pending", task: body.detail?.task ?? "T22" };
  }
  if (!res.ok) {
    return { kind: "error", status: res.status, message: `${res.status} ${res.statusText}` };
  }
  return { kind: "ok", data: (await res.json()) as T };
}

export async function getHealth(): Promise<ApiResult<HealthResponse>> {
  return call<HealthResponse>("/healthz");
}

export const api = {
  startDemo: () => call<SessionCreated>("/api/demo/start", { method: "POST", body: "{}" }),
  forgePdf: (body: ForgeInvoiceRequest) =>
    call<ForgeInvoiceResponse>("/api/pdf-lab/forge", { method: "POST", body: JSON.stringify(body) }),
  startArenaRun: (body: unknown) =>
    call<RunAccepted>("/api/arena/runs", { method: "POST", body: JSON.stringify(body) }),
  listPolicies: () => call<PolicyBundle[]>("/api/policies"),
  hitlPending: () => call<HitlRequest[]>("/api/hitl/pending"),
  hitlDecide: (id: string, body: HitlDecision) =>
    call<HitlDecision>(`/api/hitl/${encodeURIComponent(id)}/decision`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listBenchmarks: () => call<BenchmarkScorecard[]>("/api/benchmarks/runs"),
  verifyAudit: () => call<AuditVerifyResponse>("/api/audit/verify"),
} as const;
