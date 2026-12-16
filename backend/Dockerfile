# OffPolicy API (Railway). Build from the REPO ROOT:  docker build -f backend/Dockerfile .
#
# Single worker is mandatory: session freeze (K1 canary LRU), HITL queue, rate-limit windows, judge tokens and the
# SQLite ledger are process-local. Scaling out needs shared durable revocation/state first (see AUDIT_W5_ASTRA.md).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    LLM_PROVIDER=none \
    STORAGE_LOCAL_DIR=/app/.storage \
    DATABASE_URL=sqlite:////app/.storage/offpolicy.db \
    PATH="/app/backend/.venv/bin:${PATH}"

WORKDIR /app

RUN pip install --no-cache-dir "uv==0.13.7" \
    && groupadd --system --gid 10001 offpolicy \
    && useradd --system --uid 10001 --gid offpolicy --home-dir /app --shell /usr/sbin/nologin offpolicy

COPY backend/pyproject.toml backend/uv.lock /app/backend/
RUN cd /app/backend && uv sync --frozen --no-dev --no-install-project

COPY backend/ /app/backend/
COPY datasets/ /app/datasets/
COPY docs/benchmarks/ /app/docs/benchmarks/

RUN cd /app/backend && uv sync --frozen --no-dev \
    && mkdir -p /app/.storage \
    && chown -R offpolicy:offpolicy /app/.storage

USER offpolicy
WORKDIR /app/backend
EXPOSE 8787

# Railway also probes /healthz via its own healthcheckPath setting; this covers plain Docker hosts.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PORT','8787')}/healthz\", timeout=4)" || exit 1

# --proxy-headers takes the client IP from X-Forwarded-For ONLY for peers in $FORWARDED_ALLOW_IPS (uvicorn reads it;
# default 127.0.0.1,::1). Per-IP rate limits and session binding depend on this: see .env.example before deploying.
# Calls the venv's uvicorn directly (no `uv run`), so the non-root user never needs write access to the venv.
CMD ["sh", "-c", "exec uvicorn offpolicy.api.app:app --host 0.0.0.0 --port \"${PORT:-8787}\" --workers 1 --proxy-headers"]
