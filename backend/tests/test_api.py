from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from offpolicy.api.events import EventBus, format_sse
from offpolicy.api.export_openapi import build_openapi
from offpolicy.api.main import create_app

from .conftest import NOW


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(with_lifespan=False))


def test_healthz(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["ok"] is True and "schemasVersion" in r.json()


@pytest.mark.parametrize(
    ("method", "path", "check"),
    [
        ("post", "/api/demo/start", lambda body: "sessionId" in body),
        ("get", "/api/audit/verify", lambda body: body["ok"] is True and "headHash" in body),
        ("get", "/api/policies", lambda body: isinstance(body, list) and len(body) >= 1),
    ],
)
def test_previously_planned_routes_are_live(client: TestClient, method: str, path: str, check) -> None:
    # T22: every planned route is wired to the live engines — no 501s remain.
    r = getattr(client, method)(path)
    assert r.status_code == 200, r.text
    assert check(r.json())


def test_implemented_hitl_pending_returns_200(client: TestClient) -> None:
    r = client.get("/api/hitl/pending")
    assert r.status_code == 200
    assert isinstance(r.json(), list)


def test_planned_routes_validate_bodies_before_501(client: TestClient) -> None:
    r = client.post("/api/pdf-lab/forge", json={"layers": ["nope"]})
    assert r.status_code == 422


async def test_event_bus_replays_after_seq() -> None:
    bus = EventBus()
    for seq in range(3):
        bus.publish(
            {
                "id": f"ev_{seq}",
                "seq": seq,
                "ts": NOW.isoformat(),
                "sessionId": "s1",
                "runId": None,
                "type": "benchmark.progress",
                "completed": seq,
                "total": 3,
            }
        )
    it = bus.subscribe("s1", after_seq=0)
    first = await anext(it)
    assert first.root.seq == 1
    assert format_sse(first).startswith("id: 1\nevent: benchmark.progress\ndata: {")
    await it.aclose()


def test_openapi_exports_full_contract_surface() -> None:
    spec = build_openapi()
    schemas = spec["components"]["schemas"]
    for name in ("OffPolicyEvent", "PolicyBundle", "EvidencePack", "ExploitTrace", "IfcLabel", "ToxicFlowGraph"):
        assert name in schemas
    assert "/api/sessions/{session_id}/events" in spec["paths"]
