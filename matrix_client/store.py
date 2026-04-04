"""Storage abstraction for Matrix client state."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from matrix_client.models import Event, Room


@runtime_checkable
class Store(Protocol):
    """Abstract storage interface for room state and sync tokens.

    Implement this protocol to provide persistent storage (e.g. SQLite).
    """

    async def get_sync_token(self) -> str | None: ...
    async def set_sync_token(self, token: str) -> None: ...
    async def get_room(self, room_id: str) -> Room | None: ...
    async def upsert_room(self, room: Room) -> None: ...
    async def get_all_rooms(self) -> dict[str, Room]: ...
    async def remove_room(self, room_id: str) -> None: ...


class MemoryStore:
    """In-memory store implementation. Data is lost on restart."""

    def __init__(self) -> None:
        self._sync_token: str | None = None
        self._rooms: dict[str, Room] = {}

    async def get_sync_token(self) -> str | None:
        return self._sync_token

    async def set_sync_token(self, token: str) -> None:
        self._sync_token = token

    async def get_room(self, room_id: str) -> Room | None:
        return self._rooms.get(room_id)

    async def upsert_room(self, room: Room) -> None:
        self._rooms[room.room_id] = room

    async def get_all_rooms(self) -> dict[str, Room]:
        return dict(self._rooms)

    async def remove_room(self, room_id: str) -> None:
        self._rooms.pop(room_id, None)

    def _get_or_create_room(self, room_id: str) -> Room:
        if room_id not in self._rooms:
            self._rooms[room_id] = Room(room_id=room_id)
        return self._rooms[room_id]

    async def apply_state(self, room_id: str, event: Event) -> None:
        room = self._get_or_create_room(room_id)
        if event.state_key is not None:
            room.state[(event.type, event.state_key)] = event

    async def append_timeline(self, room_id: str, event: Event) -> None:
        room = self._get_or_create_room(room_id)
        room.timeline.append(event)
