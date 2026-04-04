"""Blocking wrapper around MatrixClient for bot/script use."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from typing import Any

from matrix_client.client import MatrixClient
from matrix_client.models import Event, LoginResponse, Room
from matrix_client.store import Store


class SyncClient:
    """Synchronous (blocking) Matrix client for bots and scripts.

    Runs the async MatrixClient in a background thread. Bot authors
    never need to deal with async/await.

    Usage:
        client = SyncClient("https://matrix.example.com")
        client.login("bot", "password")
        client.on_message(lambda event: print(event.body))
        client.start_sync()  # blocks until close() is called
    """

    def __init__(
        self,
        homeserver: str,
        store: Store | None = None,
    ) -> None:
        self._homeserver = homeserver
        self._store = store
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._client: MatrixClient | None = None
        self._callbacks: list[tuple[str | None, Callable[[Event], Any]]] = []
        self._ready = threading.Event()

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None or self._loop.is_closed():
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(
                target=self._run_loop, daemon=True, name="matrix-sync-thread"
            )
            self._thread.start()
            self._ready.wait()
        return self._loop

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._client = MatrixClient(
            self._homeserver, store=self._store
        )
        self._ready.set()
        self._loop.run_forever()

    def _run_coro(self, coro):
        loop = self._ensure_loop()
        future = asyncio.run_coroutine_threadsafe(coro, loop)
        return future.result()

    def login(self, user: str, password: str) -> LoginResponse:
        return self._run_coro(self._client.login(user, password))

    def set_access_token(self, token: str, user_id: str | None = None) -> None:
        self._ensure_loop()
        self._client.set_access_token(token, user_id)

    def send_message(self, room_id: str, body: str, msgtype: str = "m.text") -> str:
        return self._run_coro(self._client.send_message(room_id, body, msgtype))

    def join_room(self, room_id_or_alias: str) -> str:
        return self._run_coro(self._client.join_room(room_id_or_alias))

    def leave_room(self, room_id: str) -> None:
        self._run_coro(self._client.leave_room(room_id))

    def create_room(self, **kwargs) -> str:
        return self._run_coro(self._client.create_room(**kwargs))

    def get_room(self, room_id: str) -> Room | None:
        return self._run_coro(self._client.get_room(room_id))

    def get_all_rooms(self) -> dict[str, Room]:
        return self._run_coro(self._client.get_all_rooms())

    def on_event(
        self, callback: Callable[[Event], Any], event_type: str | None = None
    ) -> None:
        """Register a callback for events. Call before start_sync()."""
        self._callbacks.append((event_type, callback))

    def on_message(self, callback: Callable[[Event], Any]) -> None:
        """Shortcut: register a callback for m.room.message events."""
        self.on_event(callback, "m.room.message")

    def start_sync(self, blocking: bool = True) -> None:
        """Start the sync loop.

        If blocking=True (default), this blocks the calling thread until
        close() is called from another thread or a callback.
        If blocking=False, sync runs in the background thread only.
        """
        loop = self._ensure_loop()

        # Start event dispatch coroutines for registered callbacks
        for event_type, callback in self._callbacks:
            asyncio.run_coroutine_threadsafe(
                self._dispatch_events(event_type, callback), loop
            )

        # Start the async sync loop
        asyncio.run_coroutine_threadsafe(self._client.start_sync(), loop)

        if blocking:
            try:
                self._thread.join()
            except KeyboardInterrupt:
                self.close()

    async def _dispatch_events(
        self, event_type: str | None, callback: Callable[[Event], Any]
    ) -> None:
        async with self._client.events.subscribe(event_type) as events:
            async for event in events:
                try:
                    result = callback(event)
                    # Support async callbacks too
                    if asyncio.iscoroutine(result):
                        await result
                except Exception:
                    import logging
                    logging.getLogger(__name__).exception(
                        "Error in event callback"
                    )

    def close(self) -> None:
        """Stop sync and shut down the background thread."""
        if self._client and self._loop and self._loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                self._client.close(), self._loop
            )
            future.result(timeout=10)
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
