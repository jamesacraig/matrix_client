"""Async event bus for decoupling the sync loop from consumers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from matrix_client.models import Event


@dataclass
class _Subscription:
    event_type: str | None
    queue: asyncio.Queue[Event | None]


class EventBus:
    """Publish/subscribe bus for Matrix events.

    Frontends subscribe to events by type (or all events with type=None).
    The sync loop emits events which are fanned out to matching subscribers.
    """

    def __init__(self) -> None:
        self._subscriptions: list[_Subscription] = []

    def emit(self, event: Event) -> None:
        """Dispatch an event to all matching subscribers."""
        for sub in self._subscriptions:
            if sub.event_type is None or sub.event_type == event.type:
                sub.queue.put_nowait(event)

    @asynccontextmanager
    async def subscribe(
        self, event_type: str | None = None
    ) -> AsyncIterator[AsyncIterator[Event]]:
        """Context manager that yields an async iterator of matching events.

        Usage:
            async with bus.subscribe("m.room.message") as events:
                async for event in events:
                    print(event.body)
        """
        sub = _Subscription(event_type=event_type, queue=asyncio.Queue())
        self._subscriptions.append(sub)
        try:
            yield self._iter_queue(sub.queue)
        finally:
            self._subscriptions.remove(sub)
            # Signal the iterator to stop
            sub.queue.put_nowait(None)

    @staticmethod
    async def _iter_queue(
        queue: asyncio.Queue[Event | None],
    ) -> AsyncIterator[Event]:
        while True:
            item = await queue.get()
            if item is None:
                break
            yield item

    def close(self) -> None:
        """Signal all subscribers to stop."""
        for sub in self._subscriptions:
            sub.queue.put_nowait(None)
