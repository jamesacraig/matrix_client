"""Tests for matrix_client.store."""

import pytest
from matrix_client.models import Event, Room
from matrix_client.store import MemoryStore, Store


@pytest.fixture
def store():
    return MemoryStore()


class TestMemoryStoreProtocol:
    def test_implements_store_protocol(self):
        assert isinstance(MemoryStore(), Store)


class TestSyncToken:
    async def test_initially_none(self, store):
        assert await store.get_sync_token() is None

    async def test_set_and_get(self, store):
        await store.set_sync_token("s_123")
        assert await store.get_sync_token() == "s_123"

    async def test_overwrite(self, store):
        await store.set_sync_token("s_1")
        await store.set_sync_token("s_2")
        assert await store.get_sync_token() == "s_2"


class TestRoomStorage:
    async def test_get_room_missing(self, store):
        assert await store.get_room("!missing:x") is None

    async def test_upsert_and_get(self, store):
        room = Room(room_id="!r:x")
        await store.upsert_room(room)
        got = await store.get_room("!r:x")
        assert got is not None
        assert got.room_id == "!r:x"

    async def test_get_all_rooms(self, store):
        await store.upsert_room(Room(room_id="!a:x"))
        await store.upsert_room(Room(room_id="!b:x"))
        rooms = await store.get_all_rooms()
        assert len(rooms) == 2
        assert "!a:x" in rooms
        assert "!b:x" in rooms


class TestStateAndTimeline:
    async def test_apply_state(self, store):
        ev = Event(
            event_id="$1", type="m.room.name", sender="@a:x",
            room_id="!r:x", content={"name": "Test"}, state_key="",
        )
        await store.apply_state("!r:x", ev)
        room = await store.get_room("!r:x")
        assert room is not None
        assert room.name == "Test"

    async def test_append_timeline(self, store):
        ev = Event(
            event_id="$1", type="m.room.message", sender="@a:x",
            room_id="!r:x", content={"body": "hello"},
        )
        await store.append_timeline("!r:x", ev)
        room = await store.get_room("!r:x")
        assert len(room.timeline) == 1
        assert room.timeline[0].body == "hello"

    async def test_state_not_applied_for_non_state_event(self, store):
        ev = Event(
            event_id="$1", type="m.room.message", sender="@a:x",
            room_id="!r:x", content={"body": "hi"},
        )
        await store.apply_state("!r:x", ev)
        room = await store.get_room("!r:x")
        assert len(room.state) == 0
