"""High-level Matrix client orchestrator."""

from __future__ import annotations

import asyncio
import logging

from matrix_client.events import EventBus
from matrix_client.models import LoginResponse, Room, RoomSyncData
from matrix_client.protocol import MatrixAPI
from matrix_client.store import MemoryStore, Store

logger = logging.getLogger(__name__)


class MatrixClient:
    """Async Matrix client that manages the sync loop, store, and event bus.

    This is the main entry point for consumers. Frontends interact with
    rooms and messages through this class, and subscribe to events via
    the `events` bus.
    """

    def __init__(
        self,
        homeserver: str,
        store: Store | None = None,
        api: MatrixAPI | None = None,
    ) -> None:
        self.homeserver = homeserver
        self.api = api or MatrixAPI(homeserver)
        self.store: Store = store or MemoryStore()
        self.events = EventBus()

        self._sync_task: asyncio.Task | None = None
        self._user_id: str | None = None
        self._device_id: str | None = None

    @property
    def user_id(self) -> str | None:
        return self._user_id

    @property
    def device_id(self) -> str | None:
        return self._device_id

    @property
    def logged_in(self) -> bool:
        return self._user_id is not None

    # -- Authentication --

    async def login(self, user: str, password: str) -> LoginResponse:
        resp = await self.api.login(user, password)
        self._user_id = resp.user_id
        self._device_id = resp.device_id
        return resp

    def set_access_token(self, token: str, user_id: str | None = None) -> None:
        """Set credentials directly (e.g. from a saved session)."""
        self.api.set_access_token(token)
        if user_id:
            self._user_id = user_id

    async def logout(self) -> None:
        await self.stop_sync()
        await self.api.logout()
        self._user_id = None
        self._device_id = None

    # -- Sync loop --

    async def start_sync(self, timeout_ms: int = 30_000) -> None:
        """Start the background sync loop."""
        if self._sync_task and not self._sync_task.done():
            return
        self._sync_task = asyncio.create_task(
            self._sync_loop(timeout_ms), name="matrix-sync"
        )

    async def stop_sync(self) -> None:
        """Stop the background sync loop."""
        if self._sync_task and not self._sync_task.done():
            self._sync_task.cancel()
            try:
                await self._sync_task
            except asyncio.CancelledError:
                pass
            self._sync_task = None

    async def _sync_loop(self, timeout_ms: int) -> None:
        since = await self.store.get_sync_token()
        while True:
            try:
                response = await self.api.sync(since=since, timeout_ms=timeout_ms)
                since = response.next_batch
                await self.store.set_sync_token(since)
                await self._process_sync(response)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Sync error, retrying in 5s")
                await asyncio.sleep(5)

    async def _process_sync(self, response) -> None:
        for room_data in response.rooms_join:
            await self._process_room_join(room_data)
        for room_data in response.rooms_invite:
            for ev in room_data.state_events:
                self.events.emit(ev)
        for room_data in response.rooms_leave:
            for ev in room_data.timeline_events:
                self.events.emit(ev)

    async def _process_room_join(self, room_data: RoomSyncData) -> None:
        store = self.store
        for ev in room_data.state_events:
            if isinstance(store, MemoryStore):
                await store.apply_state(room_data.room_id, ev)
            self.events.emit(ev)
        for ev in room_data.timeline_events:
            if isinstance(store, MemoryStore):
                if ev.is_state:
                    await store.apply_state(room_data.room_id, ev)
                await store.append_timeline(room_data.room_id, ev)
            self.events.emit(ev)

    # -- Messaging --

    async def send_message(
        self, room_id: str, body: str, msgtype: str = "m.text"
    ) -> str:
        return await self.api.send_message(room_id, body, msgtype=msgtype)

    async def send_event(
        self, room_id: str, event_type: str, content: dict
    ) -> str:
        return await self.api.send_event(room_id, event_type, content)

    # -- Room operations --

    async def join_room(self, room_id_or_alias: str) -> str:
        return await self.api.join_room(room_id_or_alias)

    async def leave_room(self, room_id: str) -> None:
        await self.api.leave_room(room_id)
        await self.store.remove_room(room_id)

    async def create_room(self, **kwargs) -> str:
        return await self.api.create_room(**kwargs)

    async def invite(self, room_id: str, user_id: str) -> None:
        await self.api.invite(room_id, user_id)

    # -- State access --

    async def get_room(self, room_id: str) -> Room | None:
        return await self.store.get_room(room_id)

    async def get_all_rooms(self) -> dict[str, Room]:
        return await self.store.get_all_rooms()

    # -- Lifecycle --

    async def close(self) -> None:
        await self.stop_sync()
        self.events.close()
        await self.api.close()
