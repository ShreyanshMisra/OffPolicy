# @offpolicy/web

React 19 + Vite 6 + Tailwind v4 + React Router 7 (TypeScript). Talks to the FastAPI backend over HTTP/SSE only.

**Types:** every backend shape comes from `src/types/api.generated.ts`, generated from the Pydantic contracts (`make sync-types`). Import via the aliases in `src/types/api.ts`. Never hand-write a backend type or edit the generated file.

Routes: `/` Guided Judge Demo · `/pdf-lab` Poisoned PDF Lab · `/arena` Red-Team Arena · `/harness` Runtime Harness & Policies · `/hitl` HITL Oversight Queue · `/benchmarks` Benchmark & Compliance Certifier.

Arabic UI text must set `dir="rtl"` and `lang="ar"` on its container. The sandbox disclosure banner stays visible on every route.

```bash
make dev-web          # :5173, proxies /api and /healthz to :8787
pnpm --filter @offpolicy/web typecheck
```
