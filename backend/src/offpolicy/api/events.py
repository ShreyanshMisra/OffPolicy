"""In-process SSE event bus with a per-session ring buffer for Last-Event-ID resume.

Every event is validated as ``OffPolicyEvent`` before fan-out (contract enforcement).
"""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from collections.abc import AsyncIterator

from offpolicy.schemas import OffPolicyEvent

RING_SIZE = 500


class EventBus:
    def __init__(self) -> None:
        self._rings: dict[str, deque[OffPolicyEvent]] = defaultdict(lambda: deque(maxlen=RING_SIZE))
        self._subs: dict[str, set[asyncio.Queue[OffPolicyEvent]]] = defaultdict(set)

    def publish(self, event: OffPolicyEvent | dict[str, object]) -> OffPolicyEvent:
        ev = event if isinstance(event, OffPolicyEvent) else OffPolicyEvent.model_validate(event)
        sid = ev.root.session_id
        self._rings[sid].append(ev)
        for q in self._subs[sid]:
            q.put_nowait(ev)
        return ev

    async def subscribe(self, session_id: str, after_seq: int = -1) -> AsyncIterator[OffPolicyEvent]:
        q: asyncio.Queue[OffPolicyEvent] = asyncio.Queue()
        self._subs[session_id].add(q)
        try:
            for ev in list(self._rings[session_id]):
                if ev.root.seq > after_seq:
                    yield ev
            while True:
                yield await q.get()
        finally:
            self._subs[session_id].discard(q)


def format_sse(ev: OffPolicyEvent) -> str:
    return f"id: {ev.root.seq}\nevent: {ev.root.type}\ndata: {ev.model_dump_json(by_alias=True)}\n\n"


bus = EventBus()
