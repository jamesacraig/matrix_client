"""Simple bot framework built on top of MatrixClient."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from typing import Any

from matrix_client.client import MatrixClient
from matrix_client.models import Event
from matrix_client.store import Store

logger = logging.getLogger(__name__)

# A handler is either sync or async, taking (bot, event) and optional args
CommandHandler = Callable[..., Any]


@dataclass
class Command:
    """A registered bot command."""

    name: str
    handler: CommandHandler
    help_text: str = ""


class Bot:
    """A Matrix bot with decorator-based command registration.

    Usage:
        bot = Bot("https://matrix.example.com", prefix="!")
        bot.login("user", "pass")

        @bot.command("echo")
        async def echo(bot, event, args):
            await bot.send(event.room_id, " ".join(args))

        @bot.on_message
        async def log_all(bot, event):
            print(f"{event.sender}: {event.body}")

        bot.run()
    """

    def __init__(
        self,
        homeserver: str,
        prefix: str = "!",
        store: Store | None = None,
        ignore_own: bool = True,
    ) -> None:
        self.homeserver = homeserver
        self.prefix = prefix
        self.ignore_own = ignore_own
        self._client = MatrixClient(homeserver, store=store)
        self._commands: dict[str, Command] = {}
        self._message_handlers: list[CommandHandler] = []
        self._event_handlers: list[tuple[str | None, CommandHandler]] = []
        self._started = asyncio.Event()

    @property
    def client(self) -> MatrixClient:
        """Access the underlying MatrixClient for advanced operations."""
        return self._client

    @property
    def user_id(self) -> str | None:
        return self._client.user_id

    # -- Authentication --

    async def login(self, user: str, password: str) -> None:
        await self._client.login(user, password)
        logger.info("Logged in as %s", self._client.user_id)

    def set_access_token(self, token: str, user_id: str | None = None) -> None:
        self._client.set_access_token(token, user_id)

    # -- Command registration --

    def command(
        self, name: str, *, help_text: str = ""
    ) -> Callable[[CommandHandler], CommandHandler]:
        """Decorator to register a command handler.

        The handler receives (bot, event, args) where args is a list of
        whitespace-split tokens after the command name.

            @bot.command("echo", help_text="Echo back the message")
            async def echo(bot, event, args):
                await bot.send(event.room_id, " ".join(args))
        """
        def decorator(func: CommandHandler) -> CommandHandler:
            self._commands[name] = Command(
                name=name, handler=func, help_text=help_text,
            )
            return func
        return decorator

    def on_message(self, func: CommandHandler) -> CommandHandler:
        """Decorator to register a handler for all messages.

        Called for every m.room.message event (after own-message filtering).
        Receives (bot, event).
        """
        self._message_handlers.append(func)
        return func

    def on_event(
        self, event_type: str | None = None
    ) -> Callable[[CommandHandler], CommandHandler]:
        """Decorator to register a handler for arbitrary event types.

            @bot.on_event("m.room.member")
            async def member_change(bot, event):
                ...
        """
        def decorator(func: CommandHandler) -> CommandHandler:
            self._event_handlers.append((event_type, func))
            return func
        return decorator

    # -- Sending --

    async def send(self, room_id: str, body: str, msgtype: str = "m.text") -> str:
        return await self._client.send_message(room_id, body, msgtype)

    async def reply(self, event: Event, body: str) -> str:
        """Send a reply to the room the event came from."""
        return await self.send(event.room_id, body)

    # -- Room operations --

    async def join(self, room_id_or_alias: str) -> str:
        return await self._client.join_room(room_id_or_alias)

    # -- Running --

    def run(self) -> None:
        """Start the bot (blocking). Runs the async event loop."""
        try:
            asyncio.run(self.start())
        except KeyboardInterrupt:
            logger.info("Bot stopped by keyboard interrupt")

    async def start(self) -> None:
        """Start the bot (async). Runs until cancelled."""
        # Register the built-in help command if not overridden
        if "help" not in self._commands:
            self._register_help_command()

        # Start event dispatch
        dispatch_task = asyncio.create_task(
            self._dispatch_loop(), name="bot-dispatch"
        )

        # Start raw event handlers
        handler_tasks = []
        for event_type, handler in self._event_handlers:
            task = asyncio.create_task(
                self._raw_event_loop(event_type, handler),
                name=f"bot-handler-{event_type or 'all'}",
            )
            handler_tasks.append(task)

        # Start sync
        await self._client.start_sync()
        self._started.set()
        logger.info("Bot is running")

        try:
            await dispatch_task
        except asyncio.CancelledError:
            pass
        finally:
            for t in handler_tasks:
                t.cancel()
            await self._client.close()

    async def _dispatch_loop(self) -> None:
        """Listen for messages and dispatch to commands/handlers."""
        async with self._client.events.subscribe("m.room.message") as events:
            async for event in events:
                if self.ignore_own and event.sender == self._client.user_id:
                    continue
                await self._handle_message(event)

    async def _raw_event_loop(
        self, event_type: str | None, handler: CommandHandler
    ) -> None:
        async with self._client.events.subscribe(event_type) as events:
            async for event in events:
                if self.ignore_own and event.sender == self._client.user_id:
                    continue
                await self._call_handler(handler, event)

    async def _handle_message(self, event: Event) -> None:
        body = event.body or ""

        # Check for command prefix
        if body.startswith(self.prefix):
            parts = body[len(self.prefix):].split()
            if parts:
                cmd_name = parts[0].lower()
                args = parts[1:]
                if cmd_name in self._commands:
                    cmd = self._commands[cmd_name]
                    try:
                        await self._call_handler(cmd.handler, event, args)
                    except Exception:
                        logger.exception("Error in command handler '%s'", cmd_name)
                    return

        # Call general message handlers
        for handler in self._message_handlers:
            try:
                await self._call_handler(handler, event)
            except Exception:
                logger.exception("Error in message handler")

    async def _call_handler(
        self, handler: CommandHandler, event: Event, args: list[str] | None = None
    ) -> None:
        if args is not None:
            result = handler(self, event, args)
        else:
            result = handler(self, event)
        if asyncio.iscoroutine(result):
            await result

    def _register_help_command(self) -> None:
        async def help_handler(bot: Bot, event: Event, args: list[str]) -> None:
            if args and args[0] in self._commands:
                cmd = self._commands[args[0]]
                text = f"`{self.prefix}{cmd.name}`: {cmd.help_text or 'No description'}"
            else:
                lines = [f"**Available commands** (prefix: `{self.prefix}`)", ""]
                for cmd in sorted(self._commands.values(), key=lambda c: c.name):
                    desc = f" — {cmd.help_text}" if cmd.help_text else ""
                    lines.append(f"- `{self.prefix}{cmd.name}`{desc}")
                text = "\n".join(lines)
            await bot.reply(event, text)

        self._commands["help"] = Command(
            name="help", handler=help_handler, help_text="Show available commands",
        )
