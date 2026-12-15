"""In-process SSE event bus with a per-session ring buffer for Last-Event-ID resume.

Every event is validated as ``OffPolicyEvent`` before fan-out (contract enforcement).
"""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from collections.abc import AsyncIterator

from offpolicy.schemas import OffPolicyEvent

RING_SIZE = 500
MAX_SESSIONS = 2000  # bound memory: ids are client-chosen, so the per-session tables must not grow forever


class EventBus:
    def __init__(self) -> None:
        self._rings: dict[str, deque[OffPolicyEvent]] = defaultdict(lambda: deque(maxlen=RING_SIZE))
        self._subs: dict[str, set[asyncio.Queue[OffPolicyEvent]]] = defaultdict(set)
        # T22: ONE central per-session monotonic allocator. Every publisher (T07 proxy,
        # T10 HITL queue, routes) goes through publish(), so seq never collides and
        # Last-Event-ID resume stays correct even when several producers share a session.
        self._seqs: dict[str, int] = defaultdict(int)

    def next_seq(self, session_id: str) -> int:
        """Reserve the next sequence number for a session (monotonic, starts at 0)."""
        n = self._seqs[session_id]
        self._seqs[session_id] = n + 1
        return n

    def _evict(self) -> None:
        """Drop the oldest sessions that have no live subscriber once the tables exceed MAX_SESSIONS."""
        if len(self._rings) <= MAX_SESSIONS:
            return
        for sid in list(self._rings):
            if len(self._rings) <= MAX_SESSIONS:
                break
            if not self._subs.get(sid):
                del self._rings[sid]
                self._seqs.pop(sid, None)
                self._subs.pop(sid, None)

    def publish(self, event: OffPolicyEvent | dict[str, object]) -> OffPolicyEvent:
        ev = event if isinstance(event, OffPolicyEvent) else OffPolicyEvent.model_validate(event)
        sid = ev.root.session_id
        ev.root.seq = self.next_seq(sid)  # central assignment; producer-local counters are ignored
        self._rings[sid].append(ev)
        for q in self._subs[sid]:
            q.put_nowait(ev)
        self._evict()
        return ev

    async def subscribe(self, session_id: str, after_seq: int = -1) -> AsyncIterator[OffPolicyEvent]:
        q: asyncio.Queue[OffPolicyEvent] = asyncio.Queue()
        self._subs[session_id].add(q)
        self._evict()
        try:
            for ev in list(self._rings.get(session_id, ())):
                if ev.root.seq > after_seq:
                    yield ev
            while True:
                yield await q.get()
        finally:
            self._subs[session_id].discard(q)


def format_sse(ev: OffPolicyEvent) -> str:
    return f"id: {ev.root.seq}\nevent: {ev.root.type}\ndata: {ev.model_dump_json(by_alias=True)}\n\n"


bus = EventBus()
