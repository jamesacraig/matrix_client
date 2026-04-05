# matrix-client

A vibe-coded Python Matrix client with pluggable frontends and pure-Python E2EE. All Claude's work, not mine!

## Features

- **Pure-Python Olm/Megolm** — no Rust toolchain needed, interoperable with Element/Cinny/vodozemac/libolm
- **TUI** — terminal interface with Textual (rooms, messages, typing indicators, reactions, edits, scrollback)
- **Bot framework** — decorator-based command registration
- **E2EE** — device keys, Megolm session sharing, key backup recovery, cross-signing, SAS verification
- **Session persistence** — encrypted state file survives restarts

## Quick Start

```bash
pip install -e ".[tui,crypto]"

# TUI client
MATRIX_USER=myuser MATRIX_PASSWORD=mypass python -m matrix_client.tui

# Or with login screen
python -m matrix_client.tui
```

## Bot Example

```python
from matrix_client.bot import Bot

bot = Bot("https://matrix.example.com", prefix="!")

@bot.command("echo", help_text="Echo back the message")
async def echo(bot, event, args):
    await bot.reply(event, " ".join(args))

@bot.command("ping")
async def ping(bot, event, args):
    await bot.reply(event, "pong!")

import asyncio
async def main():
    await bot.login("botuser", "password")
    await bot.start()
asyncio.run(main())
```

## TUI Commands

| Command | Description |
|---|---|
| `/join <room>` | Join a room by ID or alias |
| `/accept [room]` | Accept a room invite |
| `/leave [room]` | Leave current or specified room |
| `/invite <user>` | Invite a user to the current room |
| `/topic [text]` | Show or set the room topic |
| `/me <action>` | Send an emote |
| `/msg <room> <msg>` | Send to a specific room |
| `/nick <name>` | Set display name |
| `/rooms` | List joined rooms |
| `/more [count]` | Load older messages |
| `/recover <key>` | Recover sessions from key backup |
| `/verify <user>` | Start SAS emoji verification |
| `/confirm` | Confirm emoji match |
| `/trust [user]` | Show device trust state |
| `/fingerprint` | Show device keys |
| `/devices` | List all devices |
| `/cleanup` | Remove stale devices |
| `/help` | Show all commands |

**Keyboard:** Page Up/Down scrolls timeline, Escape returns to input, Up arrow recalls sent messages for editing, Ctrl+Q quits.

## Architecture

```
matrix_client/
  models.py          Event, Room, SyncResponse
  protocol.py        Async HTTP layer (httpx)
  store.py           Room state persistence
  events.py          Async pub/sub EventBus
  client.py          Orchestrator: sync, E2EE, send/receive
  bot.py             Bot framework
  sync_adapter.py    Blocking wrapper for scripts
  crypto_manager.py  E2EE session management
  crypto_store.py    Encrypted state persistence
  crypto/
    _keys.py         X25519/Ed25519 wrappers
    _cipher.py       AES-CBC, HMAC-SHA-256, HKDF
    _olm_ratchet.py  Double Ratchet
    _olm_session.py  Olm 1:1 sessions
    _olm_account.py  Device key management
    _megolm_*.py     Group encryption
    cross_signing.py  Trust chain
    sas.py           Emoji verification
    key_backup.py    Server-side backup
  tui/
    app.py           Textual application
    screens.py       Login, Loading, Main screens
    widgets.py       Room list, timeline, input
```

## Dependencies

- **Core:** `httpx` (async HTTP)
- **TUI:** `textual` (terminal UI)
- **E2EE:** `cryptography` (crypto primitives)

All have prebuilt wheels — no compilation needed.

## License

MIT
