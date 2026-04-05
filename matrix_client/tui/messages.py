"""Custom Textual Message types for bridging Matrix events into the TUI."""

from __future__ import annotations

from textual.message import Message

from matrix_client.models import Event


class NewMatrixMessage(Message):
    """A new message event arrived from the sync loop."""

    def __init__(self, event: Event) -> None:
        super().__init__()
        self.event = event


class RoomStateChanged(Message):
    """A room state event arrived (name change, member join/leave, etc.)."""

    def __init__(self, event: Event) -> None:
        super().__init__()
        self.event = event


class RoomSelected(Message):
    """User selected a room in the room list."""

    def __init__(self, room_id: str) -> None:
        super().__init__()
        self.room_id = room_id


class MessageSubmitted(Message):
    """User submitted a message from the input bar."""

    def __init__(self, body: str, edit_event_id: str = "") -> None:
        super().__init__()
        self.body = body
        self.edit_event_id = edit_event_id
