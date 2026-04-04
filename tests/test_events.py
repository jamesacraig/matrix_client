"""Tests for matrix_client.events."""

import asyncio

import pytest
from matrix_client.events import EventBus
from matrix_client.models import Event


def _make_event(event_type: str = "m.room.message", body: str = "hi") -> Event:
    return Event(
        event_id="$1",
        type=event_type,
        sender="@a:x",
        room_id="!r:x",
        content={"body": body, "msgtype": "m.text"},
    )


class TestEventBus:
    async def test_subscribe_receives_emitted_events(self):
        bus = EventBus()
        received = []

        async def collect():
            async with bus.subscribe() as events:
                async for ev in events:
                    received.append(ev)
                    if len(received) >= 2:
                        break

        task = asyncio.create_task(collect())
        await asyncio.sleep(0.01)
        bus.emit(_make_event(body="one"))
        bus.emit(_make_event(body="two"))
        await asyncio.wait_for(task, timeout=1.0)
        assert len(received) == 2
        assert received[0].body == "one"
        assert received[1].body == "two"

    async def test_subscribe_filters_by_type(self):
        bus = EventBus()
        received = []

        async def collect():
            async with bus.subscribe("m.room.name") as events:
                async for ev in events:
                    received.append(ev)
                    break

        task = asyncio.create_task(collect())
        await asyncio.sleep(0.01)
        # This should be filtered out
        bus.emit(_make_event("m.room.message", "ignored"))
        # This should match
        bus.emit(_make_event("m.room.name", "matched"))
        await asyncio.wait_for(task, timeout=1.0)
        assert len(received) == 1
        assert received[0].type == "m.room.name"

    async def test_close_stops_subscribers(self):
        bus = EventBus()
        received = []

        async def collect():
            async with bus.subscribe() as events:
                async for ev in events:
                    received.append(ev)

        task = asyncio.create_task(collect())
        await asyncio.sleep(0.01)
        bus.emit(_make_event(body="before"))
        await asyncio.sleep(0.01)
        bus.close()
        await asyncio.wait_for(task, timeout=1.0)
        assert len(received) == 1

    async def test_multiple_subscribers(self):
        bus = EventBus()
        received_a = []
        received_b = []

        async def collect_a():
            async with bus.subscribe() as events:
                async for ev in events:
                    received_a.append(ev)
                    break

        async def collect_b():
            async with bus.subscribe() as events:
                async for ev in events:
                    received_b.append(ev)
                    break

        task_a = asyncio.create_task(collect_a())
        task_b = asyncio.create_task(collect_b())
        await asyncio.sleep(0.01)
        bus.emit(_make_event(body="broadcast"))
        await asyncio.wait_for(asyncio.gather(task_a, task_b), timeout=1.0)
        assert len(received_a) == 1
        assert len(received_b) == 1
