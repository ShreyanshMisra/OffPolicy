"""Deterministic Tier 0–3 runtime firewall + MCP security proxy.

Lifecycle: docs/architecture/SYSTEM_DESIGN.md §3. Every stub raises
``StubNotImplementedError("Txx")``; the proxy MUST treat any exception as DENY (Invariant I4).
"""
