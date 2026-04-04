"""TUI widgets for the Matrix client."""

from __future__ import annotations

from datetime import datetime, timezone

from textual.containers import VerticalScroll
from textual.widget import Widget
from textual.widgets import Input, Label, ListItem, ListView, Static

from matrix_client.models import Event, Room
from matrix_client.tui.messages import MessageSubmitted, RoomSelected

STATUS_ROOM_ID = "__status__"


class RoomList(ListView):
    """Sidebar list of joined rooms."""

    DEFAULT_CSS = """
    RoomList {
        width: 32;
        border-right: solid $accent;
        padding: 0;
    }
    RoomList > ListItem {
        padding: 0 1;
        height: 2;
    }
    RoomList > ListItem.--highlight {
        background: $accent-darken-2;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._room_ids: list[str] = []
        self._generation: int = 0

    async def set_rooms(self, rooms: dict[str, Room]) -> None:
        """Replace the room list with the given rooms."""
        self._room_ids.clear()
        self._generation += 1
        gen = self._generation
        await self.clear()
        # Status window is always first
        self._room_ids.append(STATUS_ROOM_ID)
        self.append(ListItem(
            Label("[Status]"),
            id=f"room-g{gen}-0",
        ))
        for room_id, room in sorted(
            rooms.items(), key=lambda r: (r[1].name or r[0]).lower()
        ):
            display_name = room.name or room_id
            # Show lock indicator for encrypted rooms
            is_encrypted = ("m.room.encryption", "") in room.state
            prefix = "[#50fa7b]* [/]" if is_encrypted else "  "
            self._room_ids.append(room_id)
            self.append(ListItem(
                Label(f"{prefix}{display_name}", markup=True),
                id=f"room-g{gen}-{len(self._room_ids) - 1}",
            ))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        # ID format: room-g{gen}-{index}
        item_id = event.item.id
        if item_id and item_id.startswith("room-"):
            try:
                idx = int(item_id.rsplit("-", 1)[1])
            except (ValueError, IndexError):
                return
            if idx < len(self._room_ids):
                self.post_message(RoomSelected(self._room_ids[idx]))


class MessageTimeline(VerticalScroll):
    """Scrollable message timeline for a room."""

    DEFAULT_CSS = """
    MessageTimeline {
        height: 1fr;
        padding: 0 1;
    }
    MessageTimeline .message {
        margin: 0;
        padding: 0;
    }
    MessageTimeline .message-sender {
        color: $accent;
        text-style: bold;
    }
    MessageTimeline .message-time {
        color: $text-muted;
    }
    """

    def clear_messages(self) -> None:
        """Remove all messages from the timeline."""
        self.remove_children()

    def append_message(self, event: Event) -> None:
        """Append a message event to the timeline."""
        # Handle undecryptable encrypted events
        if event.type == "m.room.encrypted":
            self.append_system("Unable to decrypt message")
            return

        sender = _short_sender(event.sender)
        time_str = _format_time(event.origin_server_ts)
        body = event.body or event.content.get("msgtype", "[no body]")

        # Show encryption badge for decrypted messages
        encrypted = event.unsigned.get("encrypted", False)
        badge = "[#50fa7b]*[/] " if encrypted else ""

        line = f"{badge}[bold]{sender}[/bold]  [dim]{time_str}[/dim]  {_escape_markup(body)}"
        static = Static(line, classes="message", markup=True)
        self.mount(static)
        self.scroll_end(animate=False)

    def append_system(self, text: str) -> None:
        """Append a local system/status message to the timeline."""
        line = f"[dim italic]*** {_escape_markup(text)}[/dim italic]"
        static = Static(line, classes="message", markup=True)
        self.mount(static)
        self.scroll_end(animate=False)

    def load_timeline(self, events: list[Event]) -> None:
        """Load a batch of timeline events (e.g. when switching rooms)."""
        self.clear_messages()
        for ev in events:
            if ev.type in ("m.room.message", "m.room.encrypted"):
                self.append_message(ev)


class RoomHeader(Static):
    """Header showing room name and topic."""

    DEFAULT_CSS = """
    RoomHeader {
        height: 2;
        padding: 0 1;
        border-bottom: solid $accent;
        background: $surface;
    }
    """

    def set_room(self, room: Room | None) -> None:
        if room:
            name = room.name or room.room_id
            topic = room.topic or ""
            is_encrypted = ("m.room.encryption", "") in room.state
            lock = " [#50fa7b]\\[encrypted][/]" if is_encrypted else ""
            self.update(
                f"[bold]{_escape_markup(name)}[/bold]{lock}  {_escape_markup(topic)}"
            )
        else:
            self.update("Select a room")


class MessageInput(Input):
    """Message input bar that emits MessageSubmitted on Enter."""

    DEFAULT_CSS = """
    MessageInput {
        dock: bottom;
        margin: 0;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(placeholder="Type a message...", **kwargs)

    def action_submit(self) -> None:
        body = self.value.strip()
        if body:
            self.post_message(MessageSubmitted(body))
            self.value = ""


class StatusBar(Static):
    """Bottom status bar showing connection state."""

    DEFAULT_CSS = """
    StatusBar {
        dock: bottom;
        height: 1;
        padding: 0 1;
        background: $surface;
        color: $text-muted;
    }
    """

    def set_status(self, text: str) -> None:
        self.update(f"[dim]{_escape_markup(text)}[/dim]")


def _short_sender(sender: str) -> str:
    """@user:server.com → @user"""
    if ":" in sender:
        return sender.split(":")[0]
    return sender


def _format_time(ts_ms: int) -> str:
    """Millisecond timestamp → HH:MM."""
    if ts_ms == 0:
        return "     "
    dt = datetime.fromtimestamp(ts_ms / 1000, tz=timezone.utc).astimezone()
    return dt.strftime("%H:%M")


def _escape_markup(text: str) -> str:
    """Escape Rich markup characters in user content."""
    return text.replace("[", r"\[")
