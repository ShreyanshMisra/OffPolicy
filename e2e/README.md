# OffPolicy E2E Playwright Suite (`T24`)

## Prerequisites
1. Install Playwright in `e2e/`:
   ```bash
   pnpm --dir e2e install
   pnpm --dir e2e exec playwright install chromium
   ```
2. Boot the zero-key FastAPI backend (`LLM_PROVIDER=none`) on `:8787` and Vite dev/preview server on `:5173`:
   ```bash
   LLM_PROVIDER=none uv run --directory backend uvicorn offpolicy.api.main:create_app --factory --port 8787
   pnpm --filter @offpolicy/web dev
   ```
3. Run the E2E smoke test:
   ```bash
   pnpm --dir e2e test:e2e
   ```
