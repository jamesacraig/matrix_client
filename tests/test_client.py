"""Tests for matrix_client.client using a mock API."""

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from matrix_client.client import MatrixClient
from matrix_client.models import Event, LoginResponse, SyncResponse, RoomSyncData
from matrix_client.store import MemoryStore


@pytest.fixture
def mock_api():
    api = AsyncMock()
    api.login.return_value = LoginResponse(
        user_id="@bot:example.com",
        access_token="tok",
        device_id="DEV",
    )
    api.close = AsyncMock()
    api.logout = AsyncMock()
    return api


@pytest.fixture
def client(mock_api):
    c = MatrixClient("https://example.com", api=mock_api)
    return c


class TestLogin:
    async def test_login_sets_user_id(self, client, mock_api):
        resp = await client.login("bot", "pass")
        assert resp.user_id == "@bot:example.com"
        assert client.user_id == "@bot:example.com"
        assert client.logged_in

    async def test_set_access_token(self, client, mock_api):
        client.set_access_token("tok123", user_id="@u:x")
        assert client.user_id == "@u:x"
        mock_api.set_access_token.assert_called_once_with("tok123")


class TestSyncLoop:
    async def test_sync_processes_join_events(self, client, mock_api):
        msg_event = Event(
            event_id="$1", type="m.room.message", sender="@a:x",
            room_id="!r:x", content={"body": "hello", "msgtype": "m.text"},
        )
        sync_resp = SyncResponse(
            next_batch="s2",
            rooms_join=[RoomSyncData(
                room_id="!r:x",
                timeline_events=[msg_event],
            )],
        )

        call_count = 0

        async def fake_sync(**kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return sync_resp
            # Second call: cancel to stop the loop
            await asyncio.sleep(10)

        mock_api.sync = fake_sync

        received = []

        async def collect():
            async with client.events.subscribe("m.room.message") as events:
                async for ev in events:
                    received.append(ev)
                    break

        collector = asyncio.create_task(collect())
        await client.start_sync()
        await asyncio.wait_for(collector, timeout=2.0)
        await client.stop_sync()

        assert len(received) == 1
        assert received[0].body == "hello"

    async def test_sync_updates_store(self, client, mock_api):
        state_event = Event(
            event_id="$1", type="m.room.name", sender="@a:x",
            room_id="!r:x", content={"name": "Test Room"},
            state_key="",
        )
        sync_resp = SyncResponse(
            next_batch="s2",
            rooms_join=[RoomSyncData(
                room_id="!r:x",
                state_events=[state_event],
            )],
        )

        call_count = 0

        async def fake_sync(**kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return sync_resp
            await asyncio.sleep(10)

        mock_api.sync = fake_sync
        await client.start_sync()
        await asyncio.sleep(0.1)
        await client.stop_sync()

        room = await client.get_room("!r:x")
        assert room is not None
        assert room.name == "Test Room"


class TestMessaging:
    async def test_send_message(self, client, mock_api):
        mock_api.send_message.return_value = "$evt1"
        eid = await client.send_message("!r:x", "hello")
        assert eid == "$evt1"
        mock_api.send_message.assert_called_once_with(
            "!r:x", "hello", msgtype="m.text"
        )


class TestLifecycle:
    async def test_close(self, client, mock_api):
        await client.close()
        mock_api.close.assert_called_once()
