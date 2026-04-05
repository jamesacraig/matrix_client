"""TUI widgets for the Matrix client."""

from __future__ import annotations

from datetime import datetime, timezone

from textual.containers import VerticalScroll
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Input, Label, ListItem, ListView, Static

from matrix_client.models import Event, Room
from matrix_client.tui.messages import MessageSubmitted, RoomSelected

class ScrolledToTop(Message):
    """Emitted when the timeline scrolls to the top."""
    pass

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

    async def set_rooms(
        self, rooms: dict[str, Room], our_user_id: str = ""
    ) -> None:
        """Replace the room list with the given rooms."""
        self._room_ids.clear()
        self._generation += 1
        gen = self._generation
        await self.clear()
        # Status window is always first
        self._room_ids.append(STATUS_ROOM_ID)
        self.append(ListItem(
            Label("  Status", markup=True),
            id=f"room-g{gen}-0",
        ))
        for room_id, room in sorted(
            rooms.items(),
            key=lambda r: (r[1].display_name(our_user_id)).lower(),
        ):
            display_name = room.display_name(our_user_id)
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

    _loading_more: bool = False

    def on_scroll_up(self) -> None:
        """Detect scroll to top and emit event."""
        if self.scroll_y <= 0 and not self._loading_more:
            self._loading_more = True
            self.post_message(ScrolledToTop())

    def clear_messages(self) -> None:
        """Remove all messages from the timeline."""
        self._loading_more = False
        self.remove_children()

    def append_event(self, event: Event) -> None:
        """Append any event to the timeline with appropriate formatting."""
        if event.type == "m.room.encrypted":
            self.append_system("Unable to decrypt message")
            return

        # Handle edits: m.relates_to with rel_type "m.replace"
        relates_to = event.content.get("m.relates_to", {})
        if relates_to.get("rel_type") == "m.replace":
            # This is an edit — use the new content and skip rendering
            # as a new message. The timeline re-render from the store
            # will pick up the edited content.
            return

        if event.type == "m.room.message":
            self._render_message(event)
        elif event.type == "m.room.member":
            self._render_member_event(event)
        elif event.type == "m.reaction":
            self._render_reaction(event)
        elif event.type == "m.room.redaction":
            sender = _short_sender(event.sender)
            self.append_system(f"{sender} removed a message")
        else:
            # Unknown event type — skip silently
            return

    # Keep old name as alias for compatibility
    append_message = append_event

    def _render_message(self, event: Event) -> None:
        """Render an m.room.message event."""
        sender = _short_sender(event.sender)
        time_str = _format_time(event.origin_server_ts)
        # Use m.new_content if this event carries an edit
        content = event.content.get("m.new_content", event.content)
        msgtype = content.get("msgtype", "m.text")
        encrypted = event.unsigned.get("encrypted", False)
        badge = "[#50fa7b]*[/] " if encrypted else ""

        body = content.get("body", "")
        edited = " [dim](edited)[/dim]" if "m.new_content" in event.content else ""

        if msgtype == "m.emote":
            line = f"{badge}[dim]{time_str}[/dim]  [italic]* {sender} {_escape_markup(body)}[/italic]{edited}"
        elif msgtype in ("m.image", "m.file", "m.audio", "m.video"):
            filename = body or msgtype
            type_label = msgtype.split(".")[1]
            line = f"{badge}[bold]{sender}[/bold]  [dim]{time_str}[/dim]  [dim]\\[{type_label}: {_escape_markup(filename)}][/dim]"
        elif msgtype == "m.notice":
            line = f"{badge}[bold]{sender}[/bold]  [dim]{time_str}[/dim]  [dim]{_escape_markup(body)}[/dim]{edited}"
        else:
            body = body or "[no body]"
            line = f"{badge}[bold]{sender}[/bold]  [dim]{time_str}[/dim]  {_escape_markup(body)}{edited}"

        static = Static(line, classes="message", markup=True)
        self.mount(static)
        self.scroll_end(animate=False)

    def _render_member_event(self, event: Event) -> None:
        """Render a membership change."""
        membership = event.content.get("membership", "")
        displayname = event.content.get("displayname", "")
        sender = displayname or _short_sender(event.sender)
        prev = event.unsigned.get("prev_content", {})
        prev_membership = prev.get("membership", "")
        prev_name = prev.get("displayname", "")

        if membership == "join" and prev_membership != "join":
            self.append_system(f"{sender} joined the room")
        elif membership == "leave":
            if event.sender == event.state_key:
                self.append_system(f"{sender} left the room")
            else:
                self.append_system(f"{_short_sender(event.sender)} kicked {sender}")
        elif membership == "ban":
            self.append_system(f"{sender} was banned")
        elif membership == "invite":
            target = displayname or _short_sender(event.state_key or "")
            self.append_system(f"{_short_sender(event.sender)} invited {target}")
        elif membership == "join" and prev_name and prev_name != displayname:
            self.append_system(f"{prev_name} changed their name to {displayname}")

    def _render_reaction(self, event: Event) -> None:
        """Render a reaction event."""
        sender = _short_sender(event.sender)
        relates_to = event.content.get("m.relates_to", {})
        emoji = relates_to.get("key", "?")
        self.append_system(f"{sender} reacted: {emoji}")

    def append_system(self, text: str) -> None:
        """Append a local system/status message to the timeline."""
        line = f"[dim italic]*** {_escape_markup(text)}[/dim italic]"
        static = Static(line, classes="message", markup=True)
        self.mount(static)
        self.scroll_end(animate=False)

    def load_timeline(self, events: list[Event]) -> None:
        """Load a batch of timeline events (e.g. when switching rooms)."""
        self.clear_messages()
        _DISPLAYABLE = {
            "m.room.message", "m.room.encrypted", "m.room.member",
            "m.reaction", "m.room.redaction",
        }
        for ev in events:
            if ev.type in _DISPLAYABLE:
                self.append_event(ev)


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

    def set_room(self, room: Room | None, our_user_id: str = "") -> None:
        if room:
            name = room.display_name(our_user_id)
            topic = room.topic or ""
            is_encrypted = ("m.room.encryption", "") in room.state
            lock = " [#50fa7b]\\[encrypted][/]" if is_encrypted else ""
            self.update(
                f"[bold]{_escape_markup(name)}[/bold]{lock}  {_escape_markup(topic)}"
            )
        else:
            self.update("Select a room")


class MessageInput(Input):
    """Message input bar with history and edit support.

    Up/Down arrows cycle through sent message history.
    When editing a previous message, sends an edit event.
    """

    DEFAULT_CSS = """
    MessageInput {
        dock: bottom;
        margin: 0;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(placeholder="Type a message...", **kwargs)
        # History: list of (body, event_id) tuples
        self._history: list[tuple[str, str]] = []
        self._history_pos: int = -1  # -1 = not browsing history
        self._draft: str = ""  # Saved draft when browsing

    def record_sent(self, body: str, event_id: str) -> None:
        """Record a sent message for history/editing."""
        self._history.append((body, event_id))

    def action_submit(self) -> None:
        body = self.value.strip()
        if body:
            if self._history_pos >= 0:
                # Editing a previous message
                _, event_id = self._history[self._history_pos]
                self.post_message(MessageSubmitted(body, edit_event_id=event_id))
                # Update history entry
                self._history[self._history_pos] = (body, event_id)
            else:
                self.post_message(MessageSubmitted(body))
            self._history_pos = -1
            self._draft = ""
            self.value = ""

    def _on_key(self, event) -> None:
        if event.key == "up" and not self.value:
            # Browse history backwards
            if self._history:
                if self._history_pos == -1:
                    self._draft = self.value
                    self._history_pos = len(self._history) - 1
                elif self._history_pos > 0:
                    self._history_pos -= 1
                body, _ = self._history[self._history_pos]
                self.value = body
                self.cursor_position = len(body)
                self.placeholder = "Editing previous message..."
                event.prevent_default()
        elif event.key == "down" and self._history_pos >= 0:
            # Browse history forwards
            if self._history_pos < len(self._history) - 1:
                self._history_pos += 1
                body, _ = self._history[self._history_pos]
                self.value = body
                self.cursor_position = len(body)
            else:
                # Back to draft
                self._history_pos = -1
                self.value = self._draft
                self.cursor_position = len(self._draft)
                self.placeholder = "Type a message..."
            event.prevent_default()
        elif event.key == "escape" and self._history_pos >= 0:
            # Cancel editing
            self._history_pos = -1
            self.value = self._draft
            self.placeholder = "Type a message..."
            event.prevent_default()


class TypingIndicator(Static):
    """Shows who is currently typing."""

    DEFAULT_CSS = """
    TypingIndicator {
        height: 1;
        padding: 0 1;
        color: $text-muted;
    }
    """

    def set_typing(self, user_ids: list[str], our_user_id: str = "") -> None:
        typers = [_short_sender(u) for u in user_ids if u != our_user_id]
        if not typers:
            self.update("")
        elif len(typers) == 1:
            self.update(f"[dim italic]{typers[0]} is typing...[/dim italic]")
        elif len(typers) <= 3:
            names = ", ".join(typers)
            self.update(f"[dim italic]{names} are typing...[/dim italic]")
        else:
            self.update(f"[dim italic]Several people are typing...[/dim italic]")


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
