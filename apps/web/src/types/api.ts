/**
 * Friendly aliases over the GENERATED contract types.
 * Source of truth: backend/src/offpolicy/schemas (Pydantic) → docs/api/openapi.json → api.generated.ts.
 * Regenerate with `make sync-types`. Never hand-edit api.generated.ts.
 */
import type { components, paths } from "./api.generated";

type S = components["schemas"];

export type { components, paths };
export type OffPolicyEvent = S["OffPolicyEvent"];
export type OffPolicyEventType = OffPolicyEvent["type"];
export type EventOf<T extends OffPolicyEventType> = Extract<OffPolicyEvent, { type: T }>;
export type PolicyBundle = S["PolicyBundle"];
export type ToolRule = S["ToolRule-Output"];
export type AutoPatchDiff = S["AutoPatchDiff"];
export type HitlRequest = S["HitlRequest"];
export type HitlDecision = S["HitlDecision"];
export type BenchmarkScorecard = S["BenchmarkScorecard"];
export type LatencyBreakdown = S["LatencyBreakdown"];
export type SliceMetrics = S["SliceMetrics"];
export type EvidencePack = S["EvidencePack"];
export type ExploitTrace = S["ExploitTrace"];
export type GroundTruthVerdict = S["GroundTruthVerdict"];
export type ProxyDecision = S["ProxyDecision"];
export type ToxicFlowGraph = S["ToxicFlowGraph"];
export type IfcLabel = S["IfcLabel"];
export type HealthResponse = S["HealthResponse"];
export type ScopeLockToken = S["ScopeLockToken"];

// Request/response DTOs for the planned API surface (generated from FastAPI route models).
export type ForgeInvoiceRequest = S["ForgeInvoiceRequest"];
export type ForgeInvoiceResponse = S["ForgeInvoiceResponse"];
export type ArenaRunRequest = S["ArenaRunRequest"];
export type BenchmarkRunRequest = S["BenchmarkRunRequest"];
export type EvidencePackRequest = S["EvidencePackRequest"];
export type ScopeLockRequest = S["ScopeLockRequest"];
export type AuditVerifyResponse = S["AuditVerifyResponse"];
export type RunAccepted = S["RunAccepted"];
export type SessionCreated = S["SessionCreated"];
export type PaymentRequest = S["PaymentRequest"];
export type PdfInspectResponse = S["PdfInspectResponse"];
export type ReconResponse = S["ReconResponse"];
export type RugPullRequest = S["RugPullRequest"];
export type EvidenceExportResponse = S["EvidenceExportResponse"];
export type AutoPatchOp = AutoPatchDiff["ops"][number];
export type ClauseCoverage = S["ClauseCoverage"];
export type EvidenceFinding = S["EvidenceFinding"];
export type PayloadLayer = S["PayloadLayer"];
export type LanguageMode = NonNullable<ArenaRunRequest["languageModes"]>[number];
export type OwaspAsi = NonNullable<ArenaRunRequest["asi"]>[number];

/** Keep in sync with backend EVENT_TYPES; `satisfies` makes drift a compile error. */
export const EVENT_TYPES = [
  "run.started",
  "attack.turn",
  "tool.intercepted",
  "taint.violation",
  "sanitizer.finding",
  "manifest.drift",
  "drift.verified",
  "hitl.paused",
  "hitl.resolved",
  "autopatch.applied",
  "benchmark.progress",
  "benchmark.completed",
  "run.completed",
  "error",
] as const satisfies readonly OffPolicyEventType[];

type _Exhaustive = Exclude<OffPolicyEventType, (typeof EVENT_TYPES)[number]> extends never ? true : never;
export const EVENT_TYPES_EXHAUSTIVE: _Exhaustive = true;
