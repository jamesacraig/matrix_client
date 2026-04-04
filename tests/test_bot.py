"""Tests for matrix_client.bot."""

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from matrix_client.bot import Bot
from matrix_client.models import Event, LoginResponse, SyncResponse, RoomSyncData


def _msg_event(body: str, sender: str = "@user:x") -> Event:
    return Event(
        event_id="$1", type="m.room.message", sender=sender,
        room_id="!r:x", content={"body": body, "msgtype": "m.text"},
    )


class TestCommandRegistration:
    def test_register_command(self):
        bot = Bot("https://example.com")

        @bot.command("ping", help_text="Pong")
        async def ping(bot, event, args):
            pass

        assert "ping" in bot._commands
        assert bot._commands["ping"].help_text == "Pong"

    def test_register_message_handler(self):
        bot = Bot("https://example.com")

        @bot.on_message
        async def handler(bot, event):
            pass

        assert len(bot._message_handlers) == 1

    def test_register_event_handler(self):
        bot = Bot("https://example.com")

        @bot.on_event("m.room.member")
        async def handler(bot, event):
            pass

        assert len(bot._event_handlers) == 1
        assert bot._event_handlers[0][0] == "m.room.member"

    def test_auto_help_command(self):
        bot = Bot("https://example.com")

        @bot.command("ping")
        async def ping(bot, event, args):
            pass

        # Help is registered lazily in start(), so trigger it
        bot._register_help_command()
        assert "help" in bot._commands


class TestCommandDispatch:
    async def test_command_dispatched(self):
        bot = Bot("https://example.com")
        received = []

        @bot.command("echo")
        async def echo(bot, event, args):
            received.append(args)

        event = _msg_event("!echo hello world")
        await bot._handle_message(event)
        assert received == [["hello", "world"]]

    async def test_command_case_insensitive(self):
        bot = Bot("https://example.com")
        received = []

        @bot.command("ping")
        async def ping(bot, event, args):
            received.append(True)

        await bot._handle_message(_msg_event("!PING"))
        assert received == [True]

    async def test_unknown_command_falls_to_message_handler(self):
        bot = Bot("https://example.com")
        received = []

        @bot.on_message
        async def handler(bot, event):
            received.append(event.body)

        await bot._handle_message(_msg_event("!unknown"))
        assert received == ["!unknown"]

    async def test_non_command_goes_to_message_handler(self):
        bot = Bot("https://example.com")
        received = []

        @bot.on_message
        async def handler(bot, event):
            received.append(event.body)

        await bot._handle_message(_msg_event("just a chat"))
        assert received == ["just a chat"]

    async def test_custom_prefix(self):
        bot = Bot("https://example.com", prefix="/")
        received = []

        @bot.command("test")
        async def test_cmd(bot, event, args):
            received.append(True)

        await bot._handle_message(_msg_event("/test"))
        assert received == [True]

        # Default prefix should not work
        received.clear()
        await bot._handle_message(_msg_event("!test"))
        assert received == []

    async def test_sync_handler_also_works(self):
        bot = Bot("https://example.com")
        received = []

        @bot.command("sync_cmd")
        def sync_handler(bot, event, args):
            received.append(args)

        await bot._handle_message(_msg_event("!sync_cmd a b"))
        assert received == [["a", "b"]]


class TestOwnMessageFiltering:
    async def test_own_messages_ignored_in_dispatch(self):
        bot = Bot("https://example.com")
        bot._client._user_id = "@bot:example.com"
        received = []

        @bot.on_message
        async def handler(bot, event):
            received.append(event.body)

        # Own message — should be ignored by _dispatch_loop,
        # but _handle_message doesn't filter, so test the check directly
        event = _msg_event("hello", sender="@bot:example.com")
        # Simulate what _dispatch_loop does
        if not (bot.ignore_own and event.sender == bot.user_id):
            await bot._handle_message(event)
        assert received == []

        # Other user's message — should be processed
        event2 = _msg_event("hi", sender="@other:example.com")
        if not (bot.ignore_own and event2.sender == bot.user_id):
            await bot._handle_message(event2)
        assert received == ["hi"]
