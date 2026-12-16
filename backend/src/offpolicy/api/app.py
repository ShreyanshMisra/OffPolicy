"""Compatibility ASGI export (`uvicorn offpolicy.api.app:app`)."""

from __future__ import annotations

from .main import app, create_app

__all__ = ["app", "create_app"]
