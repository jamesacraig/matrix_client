"""Matrix TUI application."""

from __future__ import annotations

import logging
import os

from textual import work
from textual.app import App

from matrix_client.client import MatrixClient
from matrix_client.tui.screens import LoadingScreen, LoginScreen, MainScreen

_LOG_FILE = os.environ.get("MATRIX_LOG", "matrix_tui.log")

# Set up file logging before anything else
logging.basicConfig(
    filename=_LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(name)s %(levelname)s: %(message)s",
)

logger = logging.getLogger(__name__)


class MatrixTUI(App):
    """Terminal UI for the Matrix client."""

    TITLE = "Matrix"
    CSS = """
    Screen {
        background: $background;
    }
    """

    BINDINGS = [
        ("ctrl+q", "quit", "Quit"),
    ]

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        logger.info("TUI starting, log file: %s", _LOG_FILE)
        self.matrix: MatrixClient | None = None
        self.matrix_homeserver: str = ""
        self.default_homeserver = os.environ.get(
            "MATRIX_HOMESERVER", "https://matrix.darkdevices.com"
        )

    async def on_mount(self) -> None:
        # Check for env var auto-login
        user = os.environ.get("MATRIX_USER")
        password = os.environ.get("MATRIX_PASSWORD")
        homeserver = self.default_homeserver

        if user and password:
            loading = LoadingScreen()
            self.push_screen(loading)
            self.matrix_homeserver = homeserver
            self._auto_login(user, password, loading)
            return

        self.push_screen(LoginScreen())

    @work(exclusive=True)
    async def _auto_login(
        self, user: str, password: str, loading: LoadingScreen
    ) -> None:
        """Run auto-login in a worker so the loading screen can render."""
        try:
            await self.do_login(user, password, on_status=loading.set_status)
            self.pop_screen()
            self.push_screen(MainScreen())
        except Exception:
            logger.exception("Auto-login from env vars failed")
            self.pop_screen()
            self.push_screen(LoginScreen())

    async def do_login(
        self,
        username: str,
        password: str,
        on_status: "Callable[[str], None] | None" = None,
    ) -> None:
        """Create the MatrixClient, log in, and run an initial sync."""
        _status = on_status or (lambda s: None)
        _status("Logging in...")
        self.matrix = MatrixClient(self.matrix_homeserver, enable_e2ee=True)
        # Wire status callback to protocol layer for 429 feedback
        self.matrix.api._on_status = on_status
        await self.matrix.login(username, password)
        _status("Syncing...")
        # Initial sync to populate room list (short timeout, no long-poll)
        resp = await self.matrix.api.sync(timeout_ms=0)
        await self.matrix.store.set_sync_token(resp.next_batch)
        _status("Processing...")
        await self.matrix._process_sync(resp)
        logger.info("Logged in as %s, %d rooms", self.matrix.user_id, len(resp.rooms_join))

    async def action_quit(self) -> None:
        if self.matrix:
            await self.matrix.close()
        self.exit()
