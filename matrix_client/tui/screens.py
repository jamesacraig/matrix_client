"""TUI screens: LoginScreen and MainScreen."""

from __future__ import annotations

import logging

from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import Button, Input, Label, Static

from matrix_client.models import Event
from matrix_client.tui.widgets import STATUS_ROOM_ID
from matrix_client.tui.messages import (
    MessageSubmitted,
    NewMatrixMessage,
    RoomSelected,
    RoomStateChanged,
)
from matrix_client.tui.widgets import (
    MessageInput,
    MessageTimeline,
    RoomHeader,
    RoomList,
    ScrolledToTop,
    StatusBar,
    TypingIndicator,
)

logger = logging.getLogger(__name__)


class LoadingScreen(Screen):
    """Simple loading screen shown during auto-login."""

    DEFAULT_CSS = """
    LoadingScreen {
        align: center middle;
    }
    #loading-box {
        width: 50;
        height: auto;
        padding: 2 4;
        border: solid $accent;
        background: $surface;
    }
    #loading-title {
        text-align: center;
        text-style: bold;
        width: 100%;
    }
    #loading-status {
        text-align: center;
        width: 100%;
        color: $text-muted;
    }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="loading-box"):
            yield Static("Matrix", id="loading-title")
            yield Label("Connecting...", id="loading-status")

    def set_status(self, text: str) -> None:
        try:
            self.query_one("#loading-status", Label).update(text)
        except Exception:
            pass


class LoginScreen(Screen):
    """Login form: homeserver, username, password."""

    DEFAULT_CSS = """
    LoginScreen {
        align: center middle;
    }
    #login-form {
        width: 60;
        height: auto;
        padding: 2 4;
        border: solid $accent;
        background: $surface;
    }
    #login-form > * {
        margin-bottom: 1;
    }
    #login-title {
        text-align: center;
        text-style: bold;
        width: 100%;
    }
    #login-error {
        color: $error;
        text-align: center;
        width: 100%;
        height: auto;
    }
    """

    def compose(self) -> ComposeResult:
        with Vertical(id="login-form"):
            yield Static("Matrix Login", id="login-title")
            yield Input(
                placeholder="Homeserver URL",
                value=self.app.default_homeserver,
                id="homeserver",
            )
            yield Input(placeholder="Username", id="username")
            yield Input(placeholder="Password", password=True, id="password")
            yield Button("Login", variant="primary", id="login-btn")
            yield Label("", id="login-error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "login-btn":
            self._do_login()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        # Allow Enter in any field to submit
        self._do_login()

    @work(exclusive=True)
    async def _do_login(self) -> None:
        homeserver = self.query_one("#homeserver", Input).value.strip()
        username = self.query_one("#username", Input).value.strip()
        password = self.query_one("#password", Input).value.strip()
        error_label = self.query_one("#login-error", Label)

        if not homeserver or not username or not password:
            error_label.update("All fields are required")
            return

        def _login_status(text: str) -> None:
            error_label.update(text)

        error_label.update("Connecting...")
        try:
            self.app.matrix_homeserver = homeserver
            await self.app.do_login(username, password, on_status=_login_status)
            self.app.push_screen(MainScreen())
        except Exception as e:
            logger.exception("Login failed")
            error_label.update(f"Login failed: {e}")


class MainScreen(Screen):
    """Main chat view: room list + timeline + input."""

    DEFAULT_CSS = """
    MainScreen {
        layout: horizontal;
    }
    #chat-panel {
        width: 1fr;
    }
    """

    BINDINGS = [
        ("pageup", "scroll_up", "Page Up"),
        ("pagedown", "scroll_down", "Page Down"),
        ("escape", "focus_input", "Focus Input"),
    ]

    def action_scroll_up(self) -> None:
        timeline = self.query_one("#timeline", MessageTimeline)
        timeline.scroll_page_up(animate=False)

    def action_scroll_down(self) -> None:
        timeline = self.query_one("#timeline", MessageTimeline)
        timeline.scroll_page_down(animate=False)

    def action_focus_input(self) -> None:
        self.query_one("#msg-input", MessageInput).focus()

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._current_room_id: str = STATUS_ROOM_ID
        # Pagination: {room_id: prev_batch token}
        self._prev_batch: dict[str, str] = {}
        self._last_invite: str | None = None

    def compose(self) -> ComposeResult:
        yield RoomList(id="room-list")
        with Vertical(id="chat-panel"):
            yield RoomHeader(id="room-header")
            yield MessageTimeline(id="timeline")
            yield TypingIndicator(id="typing", markup=True)
            yield MessageInput(id="msg-input")
        yield StatusBar(id="status-bar")

    async def on_mount(self) -> None:
        # Wire protocol status callback to the status bar
        self._set_status("Syncing...")
        if self.app.matrix and self.app.matrix.api:
            self.app.matrix.api._on_status = self._set_status
        # Wire callbacks
        if self.app.matrix:
            self.app.matrix.on_verification_event = self._on_verification_event
            self.app.matrix.on_typing = self._on_typing
        # Populate room list from initial sync state
        await self._refresh_room_list()
        # Show status view by default
        header = self.query_one("#room-header", RoomHeader)
        header.update("[bold]Status[/bold]")
        await self._show_status_view(self.query_one("#timeline", MessageTimeline))
        self._set_status("Connected")
        # Start sync loop
        await self.app.matrix.start_sync()
        # Start event listener
        self._listen_events()

    @work(exclusive=True, group="event-listener")
    async def _listen_events(self) -> None:
        _TIMELINE_TYPES = {
            "m.room.message", "m.room.encrypted", "m.room.member",
            "m.reaction", "m.room.redaction",
        }
        async with self.app.matrix.events.subscribe(None) as events:
            async for event in events:
                if event.type in _TIMELINE_TYPES:
                    if event.type == "m.room.member":
                        membership = event.content.get("membership", "")
                        if membership == "invite":
                            self._last_invite = event.room_id
                            self._system(
                                f"Invite from {event.sender} to "
                                f"room {event.room_id}\n"
                                f"  Type /accept to join"
                            )
                    self.post_message(NewMatrixMessage(event))
                    # Member events are also state changes
                    if event.is_state:
                        self.post_message(RoomStateChanged(event))
                elif event.is_state:
                    self.post_message(RoomStateChanged(event))

    async def _refresh_room_list(self) -> None:
        rooms = await self.app.matrix.get_all_rooms()
        room_list = self.query_one("#room-list", RoomList)
        uid = self.app.matrix.user_id or ""
        await room_list.set_rooms(rooms, our_user_id=uid)

    # -- Event handlers --

    async def on_room_selected(self, message: RoomSelected) -> None:
        self._current_room_id = message.room_id
        header = self.query_one("#room-header", RoomHeader)
        timeline = self.query_one("#timeline", MessageTimeline)

        if message.room_id == STATUS_ROOM_ID:
            header.update("[bold]Status[/bold]")
            await self._show_status_view(timeline)
        else:
            room = await self.app.matrix.get_room(message.room_id)
            uid = self.app.matrix.user_id or ""
            header.set_room(room, our_user_id=uid)
            if room:
                timeline.load_timeline(room.timeline)
                # Auto-load more if the timeline doesn't fill the screen
                displayable = {"m.room.message", "m.room.encrypted",
                               "m.room.member", "m.reaction", "m.room.redaction"}
                visible = sum(1 for ev in room.timeline if ev.type in displayable)
                if visible < 30:
                    await self._load_more_messages(silent=True)
            else:
                timeline.clear_messages()
        # Focus the input
        self.query_one("#msg-input", MessageInput).focus()

    async def on_scrolled_to_top(self, message: ScrolledToTop) -> None:
        """Auto-load older messages when scrolling to top."""
        if self._current_room_id == STATUS_ROOM_ID:
            return
        await self._load_more_messages(silent=True)

    async def _show_status_view(self, timeline: MessageTimeline) -> None:
        """Populate the timeline with status info."""
        timeline.clear_messages()
        client = self.app.matrix
        rooms = await client.get_all_rooms()
        lines = [
            f"Logged in as {client.user_id}",
            f"Homeserver: {self.app.matrix_homeserver}",
            f"Device ID: {client.device_id}",
            f"Rooms joined: {len(rooms)}",
        ]
        if client.crypto:
            fp = _format_fingerprint(client.crypto.account.ed25519_key)
            lines += [
                "",
                "E2EE: enabled",
                f"Ed25519 fingerprint: {fp}",
            ]
        lines += [
            "",
            "Type /help for available commands.",
            "Type /join <room> to join a room.",
            "Select a room from the sidebar to start chatting.",
        ]
        for line in lines:
            timeline.append_system(line)

    async def on_new_matrix_message(self, message: NewMatrixMessage) -> None:
        event = message.event
        if event.room_id == self._current_room_id:
            # Re-render the full timeline from the store. This handles:
            # - Normal new messages (appended at the end)
            # - Re-decrypted messages (replacing "Unable to decrypt" placeholders)
            room = await self.app.matrix.get_room(self._current_room_id)
            if room:
                timeline = self.query_one("#timeline", MessageTimeline)
                timeline.load_timeline(room.timeline)

    async def on_room_state_changed(self, message: RoomStateChanged) -> None:
        await self._refresh_room_list()
        # Update header if the current room's state changed
        if message.event.room_id == self._current_room_id:
            room = await self.app.matrix.get_room(self._current_room_id)
            uid = self.app.matrix.user_id or ""
            self.query_one("#room-header", RoomHeader).set_room(room, our_user_id=uid)

    async def on_message_submitted(self, message: MessageSubmitted) -> None:
        body = message.body

        # Slash commands
        if body.startswith("/"):
            await self._handle_command(body)
            return

        if self._current_room_id == STATUS_ROOM_ID:
            self._system("Select a room to send messages, or use /help for commands.")
            return
        try:
            if message.edit_event_id:
                # Editing a previous message
                await self.app.matrix.send_edit(
                    self._current_room_id, message.edit_event_id, body
                )
            else:
                event_id = await self.app.matrix.send_message(
                    self._current_room_id, body
                )
                # Record in input history for future editing
                msg_input = self.query_one("#msg-input", MessageInput)
                msg_input.record_sent(body, event_id)
        except Exception as e:
            logger.exception("Failed to send message")
            self._system(f"Failed to send: {e}")

    # -- Slash commands --

    async def _handle_command(self, text: str) -> None:
        parts = text[1:].split(None, 1)
        cmd = parts[0].lower() if parts else ""
        arg = parts[1].strip() if len(parts) > 1 else ""

        handler = self._commands().get(cmd)
        if handler:
            await handler(arg)
        else:
            self._system(f"Unknown command: /{cmd}  — Type /help for available commands.")

    def _commands(self) -> dict[str, ...]:
        return {
            "quit": self._cmd_quit,
            "q": self._cmd_quit,
            "join": self._cmd_join,
            "j": self._cmd_join,
            "accept": self._cmd_accept,
            "leave": self._cmd_leave,
            "part": self._cmd_leave,
            "invite": self._cmd_invite,
            "topic": self._cmd_topic,
            "me": self._cmd_me,
            "rooms": self._cmd_rooms,
            "nick": self._cmd_nick,
            "msg": self._cmd_msg,
            "fingerprint": self._cmd_fingerprint,
            "fp": self._cmd_fingerprint,
            "verify": self._cmd_verify,
            "confirm": self._cmd_confirm,
            "cancel": self._cmd_cancel,
            "trust": self._cmd_trust,
            "recover": self._cmd_recover,
            "more": self._cmd_more,
            "devices": self._cmd_devices,
            "cleanup": self._cmd_cleanup_devices,
            "help": self._cmd_help,
        }

    async def _cmd_quit(self, arg: str) -> None:
        await self.app.action_quit()

    async def _cmd_accept(self, arg: str) -> None:
        """Accept a room invite. Defaults to the most recent invite."""
        room_id = arg.strip() if arg else self._last_invite
        if not room_id:
            self._system("No pending invite. Usage: /accept [room_id]")
            return
        await self._cmd_join(room_id)

    async def _cmd_join(self, arg: str) -> None:
        if not arg:
            self._system("Usage: /join <room_id_or_alias>")
            return
        try:
            room_id = await self.app.matrix.join_room(arg)
            self._system(f"Joined {room_id}")
            await self._refresh_room_list()
        except Exception as e:
            self._system(f"Failed to join: {e}")

    async def _cmd_leave(self, arg: str) -> None:
        room_id = arg or self._current_room_id
        if not room_id:
            self._system("Usage: /leave [room_id]  (defaults to current room)")
            return
        try:
            await self.app.matrix.leave_room(room_id)
            self._system(f"Left {room_id}")
            if room_id == self._current_room_id:
                self._current_room_id = STATUS_ROOM_ID
                header = self.query_one("#room-header", RoomHeader)
                header.update("[bold]Status[/bold]")
                timeline = self.query_one("#timeline", MessageTimeline)
                await self._show_status_view(timeline)
            await self._refresh_room_list()
        except Exception as e:
            self._system(f"Failed to leave: {e}")

    async def _cmd_invite(self, arg: str) -> None:
        if not arg:
            self._system("Usage: /invite <user_id>")
            return
        if not self._current_room_id:
            self._system("Select a room first.")
            return
        try:
            await self.app.matrix.invite(self._current_room_id, arg)
            self._system(f"Invited {arg}")
        except Exception as e:
            self._system(f"Failed to invite: {e}")

    async def _cmd_topic(self, arg: str) -> None:
        if not self._current_room_id:
            self._system("Select a room first.")
            return
        if not arg:
            # Show current topic
            room = await self.app.matrix.get_room(self._current_room_id)
            topic = room.topic if room else None
            self._system(f"Topic: {topic or '(none)'}")
        else:
            try:
                await self.app.matrix.api.set_state_event(
                    self._current_room_id, "m.room.topic",
                    {"topic": arg},
                )
                self._system(f"Topic set to: {arg}")
            except Exception as e:
                self._system(f"Failed to set topic: {e}")

    async def _cmd_me(self, arg: str) -> None:
        if not self._current_room_id:
            self._system("Select a room first.")
            return
        if not arg:
            self._system("Usage: /me <action>")
            return
        try:
            await self.app.matrix.send_message(
                self._current_room_id, arg, msgtype="m.emote",
            )
        except Exception as e:
            self._system(f"Failed to send: {e}")

    async def _cmd_rooms(self, arg: str) -> None:
        rooms = await self.app.matrix.get_all_rooms()
        if not rooms:
            self._system("Not in any rooms.")
            return
        lines = ["Joined rooms:"]
        for room_id, room in rooms.items():
            name = room.name or room_id
            encrypted = ("m.room.encryption", "") in room.state
            lock = " [encrypted]" if encrypted else ""
            marker = " ← (current)" if room_id == self._current_room_id else ""
            lines.append(f"  {name}{lock}  [{room_id}]{marker}")
        self._system("\n".join(lines))

    async def _cmd_fingerprint(self, arg: str) -> None:
        client = self.app.matrix
        if not client.crypto:
            self._system("E2EE not enabled.")
            return
        fp = _format_fingerprint(client.crypto.account.ed25519_key)
        lines = [
            f"Device ID:  {client.device_id}",
            f"Ed25519:    {fp}",
            f"Curve25519: {client.crypto.account.curve25519_key}",
        ]
        self._system("\n".join(lines))

    async def _cmd_verify(self, arg: str) -> None:
        """Start SAS verification with a user's device."""
        client = self.app.matrix
        if not client.crypto:
            self._system("E2EE not enabled.")
            return
        if not arg:
            self._system("Usage: /verify @user:server")
            return

        # Find their devices
        user_id = arg.strip()
        devices = client.crypto.get_devices_for_user(user_id)
        if not devices:
            # Query first
            try:
                resp = await client.api.query_keys([user_id])
                client.crypto.update_device_cache(resp)
                devices = client.crypto.get_devices_for_user(user_id)
            except Exception as e:
                self._system(f"Failed to query devices: {e}")
                return

        if not devices:
            self._system(f"No devices found for {user_id}")
            return

        # Pick first device
        dev_id = list(devices.keys())[0]
        self._system(f"Starting verification with {user_id} device {dev_id}...")

        # Set up verification event callback
        def on_verify_event(event_type, sas):
            if event_type == "emoji_ready" and sas and sas.emoji:
                emoji_str = "  ".join(
                    f"{e} {name}" for e, name in sas.emoji
                )
                self._system(f"Verify emoji:\n  {emoji_str}")
                self._system(f"If these match, type /confirm {sas.transaction_id}")
                self._system(f"If they don't match, type /cancel {sas.transaction_id}")
            elif event_type == "done":
                self._system(f"Verification complete! {user_id} is now verified.")
            elif event_type == "cancelled":
                self._system("Verification cancelled.")
            elif event_type == "mac_failed":
                self._system("Verification failed: MAC mismatch.")
            elif event_type == "accepted" and sas and sas.emoji:
                emoji_str = "  ".join(
                    f"{e} {name}" for e, name in sas.emoji
                )
                self._system(f"Verification request from {user_id}:")
                self._system(f"Verify emoji:\n  {emoji_str}")
                self._system(f"Type /confirm {sas.transaction_id} or /cancel {sas.transaction_id}")

        client.on_verification_event = on_verify_event

        try:
            sas = await client.start_verification(user_id, dev_id)
            self._system(f"Verification started (txn: {sas.transaction_id[:16]}...)")
            self._system("Waiting for other device to accept...")
        except Exception as e:
            self._system(f"Failed to start verification: {e}")

    async def _cmd_confirm(self, arg: str) -> None:
        """Confirm emoji match for a verification."""
        client = self.app.matrix
        if not arg:
            # Find the active verification
            txns = list(client._verifications.keys())
            if not txns:
                self._system("No active verification. Use /verify first.")
                return
            arg = txns[0]
        try:
            await client.confirm_verification(arg.strip())
            self._system("Confirmed. Waiting for other device...")
        except Exception as e:
            self._system(f"Failed to confirm: {e}")

    async def _cmd_cancel(self, arg: str) -> None:
        """Cancel an active verification."""
        client = self.app.matrix
        if not arg:
            txns = list(client._verifications.keys())
            if not txns:
                self._system("No active verification.")
                return
            arg = txns[0]
        try:
            await client.cancel_verification(arg.strip())
            self._system("Verification cancelled.")
        except Exception as e:
            self._system(f"Failed to cancel: {e}")

    async def _cmd_trust(self, arg: str) -> None:
        """Show trust state for devices."""
        client = self.app.matrix
        if not client.crypto:
            self._system("E2EE not enabled.")
            return

        user_id = arg.strip() if arg else client.user_id
        devices = client.crypto.get_devices_for_user(user_id)
        if not devices:
            self._system(f"No known devices for {user_id}")
            return

        lines = [f"Devices for {user_id}:"]
        for dev_id, dev in devices.items():
            verified = client.crypto.is_device_verified(user_id, dev_id)
            status = "verified" if verified else "UNVERIFIED"
            fp = _format_fingerprint(dev.ed25519_key)
            lines.append(f"  {dev_id}: [{status}] {fp[:23]}...")
        self._system("\n".join(lines))

    async def _cmd_more(self, arg: str) -> None:
        """Load older messages from the server."""
        count = int(arg) if arg and arg.isdigit() else 50
        await self._load_more_messages(count=count, silent=False)

    async def _load_more_messages(
        self, count: int = 50, silent: bool = False
    ) -> None:
        """Load older messages. If silent, no system messages shown."""
        if self._current_room_id == STATUS_ROOM_ID:
            if not silent:
                self._system("Select a room first.")
            return

        room_id = self._current_room_id
        client = self.app.matrix

        prev_batch = self._prev_batch.get(room_id)
        if not prev_batch:
            room = await client.get_room(room_id)
            if not room:
                return
            prev_batch = await client.store.get_sync_token()
            if not prev_batch:
                return

        try:
            from matrix_client.models import Event as EventModel
            resp = await client.api.get_messages(
                room_id, from_token=prev_batch, direction="b", limit=count
            )
            events = resp.get("chunk", [])
            end_token = resp.get("end", "")

            if not events:
                if not silent:
                    self._system("No older messages.")
                return

            if end_token:
                self._prev_batch[room_id] = end_token

            from matrix_client.store import MemoryStore
            room = await client.get_room(room_id)
            if not room:
                return

            # Deduplicate: collect existing event IDs
            existing_ids = {ev.event_id for ev in room.timeline}

            new_events = []
            for ev_data in reversed(events):
                ev = EventModel.from_dict(ev_data, room_id)
                if ev.event_id in existing_ids:
                    continue  # Skip duplicates
                ev = client._try_decrypt(ev)
                new_events.append(ev)

            # Prepend all new events at once
            if new_events and isinstance(client.store, MemoryStore):
                room.timeline[:0] = new_events

            timeline = self.query_one("#timeline", MessageTimeline)
            timeline.load_timeline(room.timeline)
            # Reset loading flag so scroll-to-top can trigger again
            timeline._loading_more = False

            if not silent:
                self._system(f"Loaded {len(events)} older messages.")
        except Exception as e:
            if not silent:
                self._system(f"Failed to load messages: {e}")
            # Reset loading flag on error too
            try:
                self.query_one("#timeline", MessageTimeline)._loading_more = False
            except Exception:
                pass

    async def _cmd_devices(self, arg: str) -> None:
        """List all devices for our account."""
        try:
            devices = await self.app.matrix.api.get_devices()
            current = self.app.matrix.device_id
            lines = [f"Devices ({len(devices)}):"]
            for dev in devices:
                did = dev.get("device_id", "?")
                name = dev.get("display_name", "")
                last_seen = dev.get("last_seen_ts", 0)
                marker = " ← current" if did == current else ""
                name_str = f" ({name})" if name else ""
                lines.append(f"  {did}{name_str}{marker}")
            self._system("\n".join(lines))
        except Exception as e:
            self._system(f"Failed to list devices: {e}")

    async def _cmd_cleanup_devices(self, arg: str) -> None:
        """Remove all devices except the current one."""
        client = self.app.matrix
        current = client.device_id

        try:
            devices = await client.api.get_devices()
            stale = [
                d["device_id"] for d in devices
                if d.get("device_id") != current
            ]

            if not stale:
                self._system("No stale devices to clean up.")
                return

            self._system(
                f"Removing {len(stale)} stale device(s), keeping {current}..."
            )

            # Bulk delete requires UIA — try with password auth
            try:
                await client.api.delete_devices(stale)
            except Exception:
                # Likely needs UIA — retry with password
                if client._crypto_password:
                    auth = {
                        "type": "m.login.password",
                        "identifier": {
                            "type": "m.id.user",
                            "user": client.user_id,
                        },
                        "password": client._crypto_password,
                    }
                    await client.api.delete_devices(stale, auth=auth)
                else:
                    raise

            self._system(f"Removed {len(stale)} device(s). Only {current} remains.")
        except Exception as e:
            self._system(f"Failed to clean up devices: {e}")

    async def _cmd_recover(self, arg: str) -> None:
        """Recover Megolm sessions from server-side key backup."""
        if not arg:
            self._system("Usage: /recover <recovery_key>")
            self._system("The recovery key is the base58 string from Element/Cinny settings.")
            return
        self._system("Recovering sessions from backup...")
        try:
            from matrix_client.crypto.key_backup import recover_from_backup
            count = await recover_from_backup(self.app.matrix, arg)
            self._system(f"Recovered {count} session(s) from backup.")
            if count > 0:
                self._system("Historical messages should now be decryptable.")
        except Exception as e:
            self._system(f"Recovery failed: {e}")

    async def _cmd_nick(self, arg: str) -> None:
        if not arg:
            self._system("Usage: /nick <display_name>")
            return
        try:
            await self.app.matrix.api._request(
                "PUT",
                f"/profile/{self.app.matrix.user_id}/displayname",
                json={"displayname": arg},
            )
            self._system(f"Display name set to: {arg}")
        except Exception as e:
            self._system(f"Failed to set display name: {e}")

    async def _cmd_msg(self, arg: str) -> None:
        parts = arg.split(None, 1)
        if len(parts) < 2:
            self._system("Usage: /msg <room_id> <message>")
            return
        room_id, body = parts
        try:
            await self.app.matrix.send_message(room_id, body)
            self._system(f"Message sent to {room_id}")
        except Exception as e:
            self._system(f"Failed to send: {e}")

    async def _cmd_help(self, arg: str) -> None:
        self._system(
            "Available commands:\n"
            "  /join <room>      — Join a room by ID or alias\n"
            "  /accept <room>    — Accept a room invite\n"
            "  /leave [room]     — Leave current room (or specified room)\n"
            "  /part [room]      — Alias for /leave\n"
            "  /invite <user>    — Invite a user to the current room\n"
            "  /topic [text]     — Show or set the room topic\n"
            "  /me <action>      — Send an emote\n"
            "  /msg <room> <msg> — Send a message to a specific room\n"
            "  /nick <name>      — Set your display name\n"
            "  /rooms            — List joined rooms\n"
            "  /fingerprint      — Show device keys and fingerprint\n"
            "  /verify <user>    — Start SAS emoji verification\n"
            "  /confirm [txn]    — Confirm emoji match\n"
            "  /cancel [txn]     — Cancel verification\n"
            "  /trust [user]     — Show device trust state\n"
            "  /recover <key>    — Recover sessions from key backup\n"
            "  /more [count]     — Load older messages (default 50)\n"
            "  /devices          — List all devices on this account\n"
            "  /cleanup          — Remove all devices except current\n"
            "  /quit             — Quit the client\n"
            "  /help             — Show this help\n"
            "\n"
            "  Ctrl+Q also quits.\n"
            "\n"
            "  * next to rooms/messages indicates encryption."
        )

    def _system(self, text: str) -> None:
        """Show a local system message in the timeline."""
        timeline = self.query_one("#timeline", MessageTimeline)
        timeline.append_system(text)

    def _on_typing(self, room_id: str, user_ids: list[str]) -> None:
        """Handle typing indicator updates."""
        if room_id != self._current_room_id:
            return
        try:
            uid = self.app.matrix.user_id or ""
            self.query_one("#typing", TypingIndicator).set_typing(
                user_ids, our_user_id=uid
            )
        except Exception:
            pass

    def _set_status(self, text: str) -> None:
        """Update the status bar text."""
        try:
            self.query_one("#status-bar", StatusBar).set_status(text)
        except Exception:
            pass  # Status bar might not be mounted yet

    def _on_verification_event(self, event_type: str, sas) -> None:
        """Handle verification events from the client."""
        if event_type == "emoji_ready" and sas and sas.emoji:
            emoji_str = "  ".join(f"{e} {name}" for e, name in sas.emoji)
            self._system(f"Verify emoji:\n  {emoji_str}")
            self._system(
                f"Type /confirm {sas.transaction_id} to confirm, "
                f"or /cancel {sas.transaction_id} to deny"
            )
        elif event_type == "accepted" and sas and sas.emoji:
            emoji_str = "  ".join(f"{e} {name}" for e, name in sas.emoji)
            self._system(
                f"Incoming verification from {sas.their_user_id}:"
            )
            self._system(f"Verify emoji:\n  {emoji_str}")
            self._system(
                f"Type /confirm {sas.transaction_id} or "
                f"/cancel {sas.transaction_id}"
            )
        elif event_type == "done":
            self._system("Verification complete! Device verified.")
        elif event_type == "cancelled":
            self._system("Verification cancelled by other side.")
        elif event_type == "mac_failed":
            self._system("Verification failed: MAC mismatch.")


def _format_fingerprint(key_b64: str) -> str:
    """Format a base64 key as a human-readable fingerprint with colons."""
    from matrix_client.crypto._keys import _b64decode
    raw = _b64decode(key_b64)
    return ":".join(f"{b:02x}" for b in raw)
