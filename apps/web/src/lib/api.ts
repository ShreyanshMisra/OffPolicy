import type { HealthResponse } from "../types/api";

const BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export async function getHealth(): Promise<HealthResponse> {
  const r = await fetch(`${BASE}/healthz`);
  if (!r.ok) throw new Error(`healthz ${r.status}`);
  return (await r.json()) as HealthResponse;
}
