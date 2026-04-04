"""A Python Matrix client with pluggable frontends."""

from matrix_client.models import Event, Room, LoginResponse, SyncResponse
from matrix_client.client import MatrixClient
from matrix_client.events import EventBus
from matrix_client.store import Store, MemoryStore
from matrix_client.sync_adapter import SyncClient
from matrix_client.bot import Bot

__all__ = [
    "Event",
    "Room",
    "LoginResponse",
    "SyncResponse",
    "MatrixClient",
    "EventBus",
    "Store",
    "MemoryStore",
    "SyncClient",
    "Bot",
]
