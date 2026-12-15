"""FastAPI application factory + `offpolicy-api` entrypoint."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from offpolicy import __version__

from .db.session import init_db
from .routes import planned, system
from .security import HardeningMiddleware
from .settings import get_settings


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


def create_app(*, with_lifespan: bool = True) -> FastAPI:
    app = FastAPI(
        title="OffPolicy API",
        version=__version__,
        description="Bilingual agent red-teaming, deterministic MCP runtime firewall, UAE readiness evidence.",
        lifespan=lifespan if with_lifespan else None,
    )
    # Starlette applies the LAST-added middleware outermost. Hardening goes first (inner) and CORS last (outer), so even
    # a 413 from the hardening layer carries CORS headers and a browser reports 413 rather than a bare CORS error.
    app.add_middleware(HardeningMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_settings().cors_origins,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(system.router)
    app.include_router(planned.router)
    return app


app = create_app()


def run() -> None:
    import uvicorn

    s = get_settings()
    uvicorn.run("offpolicy.api.main:app", host=s.api_host, port=s.api_port, reload=s.env == "development")
