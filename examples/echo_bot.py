#!/usr/bin/env python3
"""Example echo bot for matrix.darkdevices.com.

Configure via environment variables:
    MATRIX_HOMESERVER  (default: https://matrix.darkdevices.com)
    MATRIX_USER
    MATRIX_PASSWORD

Usage:
    export MATRIX_USER=mybot
    export MATRIX_PASSWORD=secret
    python examples/echo_bot.py
"""

import logging
import os
import sys

from matrix_client.bot import Bot

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s: %(message)s",
)

homeserver = os.environ.get("MATRIX_HOMESERVER", "https://matrix.darkdevices.com")
user = os.environ.get("MATRIX_USER")
password = os.environ.get("MATRIX_PASSWORD")

if not user or not password:
    print("Set MATRIX_USER and MATRIX_PASSWORD environment variables", file=sys.stderr)
    sys.exit(1)

bot = Bot(homeserver, prefix="!")


@bot.command("echo", help_text="Echo back your message")
async def echo(bot, event, args):
    if args:
        await bot.reply(event, " ".join(args))
    else:
        await bot.reply(event, "Usage: !echo <message>")


@bot.command("ping", help_text="Check if the bot is alive")
async def ping(bot, event, args):
    await bot.reply(event, "pong!")


@bot.command("rooms", help_text="List rooms the bot is in")
async def rooms(bot, event, args):
    all_rooms = await bot.client.get_all_rooms()
    if not all_rooms:
        await bot.reply(event, "Not in any rooms yet.")
        return
    lines = []
    for room_id, room in all_rooms.items():
        name = room.name or room_id
        lines.append(f"- {name}")
    await bot.reply(event, "\n".join(lines))


@bot.command("join", help_text="Join a room by alias or ID")
async def join_room(bot, event, args):
    if not args:
        await bot.reply(event, "Usage: !join <room_id_or_alias>")
        return
    try:
        room_id = await bot.join(args[0])
        await bot.reply(event, f"Joined {room_id}")
    except Exception as e:
        await bot.reply(event, f"Failed to join: {e}")


import asyncio

async def main():
    await bot.login(user, password)
    await bot.start()

asyncio.run(main())
