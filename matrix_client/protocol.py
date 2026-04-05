"""Thin async HTTP layer for the Matrix Client-Server API."""

from __future__ import annotations

import urllib.parse
import uuid

import httpx

from matrix_client.models import Event, LoginResponse, SyncResponse


class MatrixAPIError(Exception):
    """Raised when the Matrix homeserver returns an error."""

    def __init__(self, status_code: int, errcode: str, error: str) -> None:
        self.status_code = status_code
        self.errcode = errcode
        self.error = error
        super().__init__(f"{errcode}: {error} (HTTP {status_code})")

    @classmethod
    def from_response(cls, response: httpx.Response) -> MatrixAPIError:
        try:
            data = response.json()
        except Exception:
            data = {}
        return cls(
            status_code=response.status_code,
            errcode=data.get("errcode", "M_UNKNOWN"),
            error=data.get("error", response.text),
        )


API_PREFIX = "/_matrix/client/v3"


class MatrixAPI:
    """Stateless, async HTTP interface to a Matrix homeserver.

    Does not manage tokens or retry logic — just maps HTTP calls to models.
    """

    def __init__(
        self,
        homeserver: str,
        http_client: httpx.AsyncClient | None = None,
        on_status: "Callable[[str], None] | None" = None,
    ) -> None:
        self.homeserver = homeserver.rstrip("/")
        self._client = http_client or httpx.AsyncClient()
        self._access_token: str | None = None
        self._on_status = on_status

    def _url(self, path: str) -> str:
        return f"{self.homeserver}{API_PREFIX}{path}"

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._access_token:
            headers["Authorization"] = f"Bearer {self._access_token}"
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict | None = None,
        params: dict | None = None,
        timeout: float = 60.0,
    ) -> dict:
        import asyncio as _asyncio

        backoff = 5
        while True:
            response = await self._client.request(
                method,
                self._url(path),
                headers=self._headers(),
                json=json,
                params=params,
                timeout=timeout,
            )
            if response.status_code == 429:
                try:
                    server_ms = response.json().get("retry_after_ms", 0)
                except Exception:
                    server_ms = 0
                # Use server hint if reasonable, otherwise progressive backoff
                server_secs = server_ms / 1000
                if 1 <= server_secs <= 60:
                    retry_secs = server_secs
                else:
                    retry_secs = backoff
                # Countdown so the user sees progress
                remaining = int(retry_secs)
                while remaining > 0:
                    if self._on_status:
                        self._on_status(f"Rate limited (retrying in {remaining}s)")
                    await _asyncio.sleep(1)
                    remaining -= 1
                if self._on_status:
                    self._on_status("Reconnecting...")
                # Progressive backoff: 5, 10, 20, 40, 60, 60, ...
                backoff = min(backoff * 2, 60)
                continue
            # Reset backoff on success
            backoff = 5
            if response.status_code >= 400:
                raise MatrixAPIError.from_response(response)
            return response.json()

    # -- Authentication --

    async def login(
        self, user: str, password: str, device_id: str | None = None
    ) -> LoginResponse:
        body = {
            "type": "m.login.password",
            "identifier": {"type": "m.id.user", "user": user},
            "password": password,
        }
        if device_id:
            body["device_id"] = device_id
        data = await self._request("POST", "/login", json=body)
        resp = LoginResponse.from_dict(data)
        self._access_token = resp.access_token
        return resp

    def set_access_token(self, token: str) -> None:
        self._access_token = token

    async def logout(self) -> None:
        await self._request("POST", "/logout")
        self._access_token = None

    # -- Sync --

    async def sync(
        self,
        since: str | None = None,
        timeout_ms: int = 30_000,
        filter: dict | None = None,
    ) -> SyncResponse:
        params: dict[str, str] = {"timeout": str(timeout_ms)}
        if since:
            params["since"] = since
        if filter:
            import json as _json
            params["filter"] = _json.dumps(filter)
        # Long-poll: server holds up to timeout_ms, plus network buffer
        data = await self._request(
            "GET", "/sync",
            params=params,
            timeout=timeout_ms / 1000 + 30,
        )
        return SyncResponse.from_dict(data)

    # -- Messaging --

    async def send_message(
        self,
        room_id: str,
        body: str,
        msgtype: str = "m.text",
        txn_id: str | None = None,
    ) -> str:
        txn_id = txn_id or uuid.uuid4().hex
        data = await self._request(
            "PUT",
            f"/rooms/{room_id}/send/m.room.message/{txn_id}",
            json={"msgtype": msgtype, "body": body},
        )
        return data["event_id"]

    async def send_event(
        self,
        room_id: str,
        event_type: str,
        content: dict,
        txn_id: str | None = None,
    ) -> str:
        txn_id = txn_id or uuid.uuid4().hex
        data = await self._request(
            "PUT",
            f"/rooms/{room_id}/send/{event_type}/{txn_id}",
            json=content,
        )
        return data["event_id"]

    # -- Room operations --

    async def join_room(self, room_id_or_alias: str) -> str:
        encoded = urllib.parse.quote(room_id_or_alias, safe="")
        data = await self._request("POST", f"/join/{encoded}")
        return data["room_id"]

    async def leave_room(self, room_id: str) -> None:
        await self._request("POST", f"/rooms/{room_id}/leave")

    async def create_room(
        self,
        *,
        name: str | None = None,
        topic: str | None = None,
        invite: list[str] | None = None,
        is_direct: bool = False,
        visibility: str = "private",
    ) -> str:
        body: dict = {"visibility": visibility}
        if name:
            body["name"] = name
        if topic:
            body["topic"] = topic
        if invite:
            body["invite"] = invite
        if is_direct:
            body["is_direct"] = True
        data = await self._request("POST", "/createRoom", json=body)
        return data["room_id"]

    async def invite(self, room_id: str, user_id: str) -> None:
        await self._request(
            "POST", f"/rooms/{room_id}/invite",
            json={"user_id": user_id},
        )

    # -- Room state --

    async def get_room_state(self, room_id: str) -> list[Event]:
        data = await self._request("GET", f"/rooms/{room_id}/state")
        return [Event.from_dict(e, room_id) for e in data]

    async def get_state_event(
        self, room_id: str, event_type: str, state_key: str = ""
    ) -> dict:
        return await self._request(
            "GET", f"/rooms/{room_id}/state/{event_type}/{state_key}"
        )

    async def set_state_event(
        self, room_id: str, event_type: str, content: dict, state_key: str = ""
    ) -> str:
        data = await self._request(
            "PUT", f"/rooms/{room_id}/state/{event_type}/{state_key}",
            json=content,
        )
        return data["event_id"]

    # -- E2EE: Key management --

    async def upload_keys(
        self,
        device_keys: dict | None = None,
        one_time_keys: dict | None = None,
    ) -> dict:
        """Upload device identity keys and/or one-time keys."""
        body: dict = {}
        if device_keys is not None:
            body["device_keys"] = device_keys
        if one_time_keys is not None:
            body["one_time_keys"] = one_time_keys
        return await self._request("POST", "/keys/upload", json=body)

    async def query_keys(
        self,
        user_ids: list[str],
        timeout_ms: int = 10_000,
    ) -> dict:
        """Query device keys for a set of users."""
        device_keys_query = {uid: [] for uid in user_ids}
        return await self._request("POST", "/keys/query", json={
            "timeout": timeout_ms,
            "device_keys": device_keys_query,
        })

    async def claim_keys(
        self,
        user_devices: dict[str, dict[str, str]],
        timeout_ms: int = 10_000,
    ) -> dict:
        """Claim one-time keys for establishing Olm sessions.

        user_devices: {user_id: {device_id: algorithm}} e.g.
            {"@alice:x": {"DEVID": "signed_curve25519"}}
        """
        return await self._request("POST", "/keys/claim", json={
            "timeout": timeout_ms,
            "one_time_keys": user_devices,
        })

    async def send_to_device(
        self,
        event_type: str,
        messages: dict[str, dict[str, dict]],
        txn_id: str | None = None,
    ) -> None:
        """Send to-device events.

        messages: {user_id: {device_id: content}}
        """
        txn_id = txn_id or uuid.uuid4().hex
        await self._request(
            "PUT",
            f"/sendToDevice/{event_type}/{txn_id}",
            json={"messages": messages},
        )

    # -- Device management --

    async def get_devices(self) -> list[dict]:
        """List all devices for the current user."""
        data = await self._request("GET", "/devices")
        return data.get("devices", [])

    async def delete_devices(
        self, device_ids: list[str], auth: dict | None = None
    ) -> None:
        """Delete multiple devices. May require UIA."""
        body: dict = {"devices": device_ids}
        if auth:
            body["auth"] = auth
        await self._request("POST", "/delete_devices", json=body)

    # -- E2EE: Cross-signing --

    # -- Message pagination --

    async def get_messages(
        self,
        room_id: str,
        from_token: str,
        direction: str = "b",
        limit: int = 50,
    ) -> dict:
        """Fetch messages from a room (pagination).

        direction: "b" for backwards (older), "f" for forwards (newer)
        Returns {"chunk": [...events...], "start": "...", "end": "..."}
        """
        params = {"from": from_token, "dir": direction, "limit": str(limit)}
        return await self._request(
            "GET", f"/rooms/{room_id}/messages", params=params
        )

    # -- Account data --

    async def get_account_data(self, user_id: str, event_type: str) -> dict:
        """Get account data for a user."""
        return await self._request(
            "GET", f"/user/{user_id}/account_data/{event_type}"
        )

    # -- Key backup --

    async def get_backup_version(self) -> dict:
        """Get the current key backup version."""
        return await self._request("GET", "/room_keys/version")

    async def get_backup_keys(self, version: str) -> dict:
        """Download all backed-up session keys."""
        return await self._request(
            "GET", "/room_keys/keys", params={"version": version}
        )

    # -- E2EE: Cross-signing --

    async def upload_signing_keys(
        self,
        keys: dict,
        auth: dict | None = None,
    ) -> dict:
        """Upload cross-signing keys (master, self-signing, user-signing).

        May require UIA (User-Interactive Authentication).
        """
        body = dict(keys)
        if auth:
            body["auth"] = auth
        return await self._request(
            "POST", "/keys/device_signing/upload", json=body
        )

    async def upload_signatures(self, signatures: dict) -> dict:
        """Upload key signatures (cross-signing a device or user).

        signatures: {user_id: {key_id_or_device_id: {signed_key_object}}}
        """
        return await self._request(
            "POST", "/keys/signatures/upload", json=signatures
        )

    # -- Lifecycle --

    async def close(self) -> None:
        await self._client.aclose()
