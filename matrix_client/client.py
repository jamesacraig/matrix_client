"""High-level Matrix client orchestrator."""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable

from matrix_client.events import EventBus
from matrix_client.models import Event, LoginResponse, Room, RoomSyncData
from matrix_client.protocol import MatrixAPI
from matrix_client.store import MemoryStore, Store

logger = logging.getLogger(__name__)

# Number of one-time keys to maintain on the server
_OTK_TARGET = 50


class MatrixClient:
    """Async Matrix client that manages the sync loop, store, and event bus.

    This is the main entry point for consumers. Frontends interact with
    rooms and messages through this class, and subscribe to events via
    the `events` bus.

    Pass enable_e2ee=True to enable end-to-end encryption support.
    """

    def __init__(
        self,
        homeserver: str,
        store: Store | None = None,
        api: MatrixAPI | None = None,
        enable_e2ee: bool = False,
    ) -> None:
        self.homeserver = homeserver
        self.api = api or MatrixAPI(homeserver)
        self.store: Store = store or MemoryStore()
        self.events = EventBus()

        self._sync_task: asyncio.Task | None = None
        self._user_id: str | None = None
        self._device_id: str | None = None
        self._enable_e2ee = enable_e2ee
        self._crypto = None  # CryptoManager, created after login if enabled
        self._crypto_password: str | None = None  # For state persistence
        # Pending undecryptable events: {session_id: [Event, ...]}
        self._pending_decrypt: dict[str, list[Event]] = {}
        # Session IDs we've already requested keys for: {session_id: timestamp}
        self._requested_keys: dict[str, float] = {}
        self._key_request_retry_secs: float = 60  # Retry after 60s
        # M1: Track emitted event IDs to prevent duplicate emission
        self._emitted_event_ids: set[str] = set()
        # Active SAS verification: {transaction_id: (SASVerification, timestamp)}
        self._verifications: dict[str, object] = {}
        self._verification_ttl: float = 600  # 10 minutes
        # Callback for verification events (set by TUI)
        self.on_verification_event: Callable | None = None
        # Callback for typing events: (room_id, [user_ids])
        self.on_typing: Callable | None = None
        # Key backup: cached version, public key, and private key (after /recover)
        self._backup_version: str | None = None
        self._backup_public_key: bytes | None = None
        self._backup_private_key_cached: bytes | None = None

    @property
    def user_id(self) -> str | None:
        return self._user_id

    @property
    def device_id(self) -> str | None:
        return self._device_id

    @property
    def logged_in(self) -> bool:
        return self._user_id is not None

    # -- Authentication --

    @property
    def crypto(self):
        """Access the CryptoManager (None if E2EE not enabled)."""
        return self._crypto

    async def login(self, user: str, password: str) -> LoginResponse:
        self._crypto_password = password

        # Try to restore crypto state (reuse device identity)
        if self._enable_e2ee:
            restored = self._try_restore_crypto(user, password)
            if restored:
                # Login with the saved device_id so the server reuses
                # the same device (and access token is valid for it)
                saved_device_id = restored["device_id"]
                resp = await self.api.login(user, password, device_id=saved_device_id)
                self._user_id = resp.user_id
                self._device_id = resp.device_id  # Should match saved_device_id
                self._crypto = restored["crypto"]
                self._backup_private_key_cached = restored.get("backup_private_key")
                if self._backup_private_key_cached:
                    logger.info("Restored backup private key from state")
                logger.info(
                    "Restored crypto state, device %s", self._device_id
                )
                # Always re-upload device keys so other clients can find us
                device_keys = self._crypto.get_device_keys_payload()
                await self.api.upload_keys(device_keys=device_keys)
                logger.info("Re-uploaded device keys")
                return resp

        resp = await self.api.login(user, password)
        self._user_id = resp.user_id
        self._device_id = resp.device_id
        if self._enable_e2ee:
            await self._setup_crypto()
        return resp

    def set_access_token(self, token: str, user_id: str | None = None) -> None:
        """Set credentials directly (e.g. from a saved session)."""
        self.api.set_access_token(token)
        if user_id:
            self._user_id = user_id

    async def logout(self) -> None:
        await self.stop_sync()
        await self.api.logout()
        self._user_id = None
        self._device_id = None

    # -- Sync loop --

    async def start_sync(self, timeout_ms: int = 30_000) -> None:
        """Start the background sync loop."""
        if self._sync_task and not self._sync_task.done():
            return
        self._sync_task = asyncio.create_task(
            self._sync_loop(timeout_ms), name="matrix-sync"
        )

    async def stop_sync(self) -> None:
        """Stop the background sync loop."""
        if self._sync_task and not self._sync_task.done():
            self._sync_task.cancel()
            try:
                await self._sync_task
            except asyncio.CancelledError:
                pass
            self._sync_task = None

    async def _sync_loop(self, timeout_ms: int) -> None:
        since = await self.store.get_sync_token()
        while True:
            try:
                response = await self.api.sync(since=since, timeout_ms=timeout_ms)
                since = response.next_batch
                await self.store.set_sync_token(since)
                await self._process_sync(response)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Sync error, retrying in 5s")
                await asyncio.sleep(5)

    async def _process_sync(self, response) -> None:
        # Handle to-device events (E2EE key sharing)
        if self._crypto and response.to_device_events:
            await self._process_to_device(response.to_device_events)

        # N7: Replenish one-time keys if running low
        if self._crypto and hasattr(response, 'device_one_time_keys_count'):
            await self._replenish_otks(response.device_one_time_keys_count)

        # Handle device list changes — re-query keys for changed users
        # and invalidate outbound Megolm sessions so keys get re-shared
        if self._crypto and response.device_lists_changed:
            await self._handle_device_list_changes(response.device_lists_changed)

        for room_data in response.rooms_join:
            await self._process_room_join(room_data)
        for room_data in response.rooms_invite:
            for ev in room_data.state_events:
                self.events.emit(ev)
        for room_data in response.rooms_leave:
            for ev in room_data.timeline_events:
                self.events.emit(ev)

    async def _process_room_join(self, room_data: RoomSyncData) -> None:
        store = self.store
        for ev in room_data.state_events:
            if isinstance(store, MemoryStore):
                await store.apply_state(room_data.room_id, ev)
            self.events.emit(ev)
        for ev in room_data.timeline_events:
            was_encrypted = ev.type == "m.room.encrypted"
            ev = self._try_decrypt(ev)
            if was_encrypted and ev.type != "m.room.encrypted":
                logger.info("Decrypted event %s → %s", ev.event_id, ev.type)
            # Handle edits: update the original event in the timeline
            relates_to = ev.content.get("m.relates_to", {})
            is_edit = relates_to.get("rel_type") == "m.replace"

            if isinstance(store, MemoryStore):
                if is_edit:
                    # Find and update the original event
                    orig_id = relates_to.get("event_id", "")
                    room = await store.get_room(room_data.room_id)
                    if room and orig_id:
                        for i, old_ev in enumerate(room.timeline):
                            if old_ev.event_id == orig_id:
                                # Build new content from m.new_content,
                                # keeping the flag but removing m.relates_to
                                # so append_event doesn't skip it
                                new_content = dict(
                                    ev.content.get("m.new_content", ev.content)
                                )
                                new_content["m.new_content"] = new_content.copy()
                                room.timeline[i] = Event(
                                    event_id=old_ev.event_id,
                                    type=old_ev.type,
                                    sender=old_ev.sender,
                                    room_id=old_ev.room_id,
                                    content=new_content,
                                    origin_server_ts=old_ev.origin_server_ts,
                                    state_key=old_ev.state_key,
                                    unsigned=old_ev.unsigned,
                                )
                                break
                else:
                    if ev.is_state:
                        await store.apply_state(room_data.room_id, ev)
                    await store.append_timeline(room_data.room_id, ev)
            self.events.emit(ev)

        # Process ephemeral events (typing, receipts)
        for eph in room_data.ephemeral_events:
            etype = eph.get("type", "")
            if etype == "m.typing" and self.on_typing:
                user_ids = eph.get("content", {}).get("user_ids", [])
                self.on_typing(room_data.room_id, user_ids)

    # -- Messaging --

    async def send_message(
        self, room_id: str, body: str, msgtype: str = "m.text"
    ) -> str:
        # Check if room is encrypted and we have E2EE enabled
        if self._crypto and await self._room_is_encrypted(room_id):
            return await self.send_message_encrypted(
                room_id, {"msgtype": msgtype, "body": body}
            )
        return await self.api.send_message(room_id, body, msgtype=msgtype)

    async def send_edit(
        self, room_id: str, event_id: str, new_body: str
    ) -> str:
        """Send an edit for a previously sent message."""
        content = {
            "msgtype": "m.text",
            "body": f"* {new_body}",
            "m.new_content": {
                "msgtype": "m.text",
                "body": new_body,
            },
            "m.relates_to": {
                "rel_type": "m.replace",
                "event_id": event_id,
            },
        }
        if self._crypto and await self._room_is_encrypted(room_id):
            return await self.send_message_encrypted(room_id, content)
        return await self.api.send_event(room_id, "m.room.message", content)

    async def send_message_encrypted(
        self, room_id: str, content: dict
    ) -> str:
        """Send an encrypted message to a room.

        Handles Megolm session creation, key sharing with room members,
        and encrypting the content.
        """
        if not self._crypto:
            raise RuntimeError("E2EE not enabled")

        # Ensure room members' devices are known
        await self._ensure_room_devices(room_id)

        # Ensure Megolm session exists and is shared
        await self._ensure_session_shared(room_id)

        # Encrypt
        encrypted_content = self._crypto.encrypt_room_message(room_id, content)

        # Duplicate m.relates_to in the outer content so the server
        # can handle aggregation (edits, reactions) without decrypting
        if "m.relates_to" in content:
            encrypted_content["m.relates_to"] = content["m.relates_to"]

        return await self.api.send_event(
            room_id, "m.room.encrypted", encrypted_content
        )

    async def send_event(
        self, room_id: str, event_type: str, content: dict
    ) -> str:
        return await self.api.send_event(room_id, event_type, content)

    # -- Room operations --

    async def join_room(self, room_id_or_alias: str) -> str:
        return await self.api.join_room(room_id_or_alias)

    async def leave_room(self, room_id: str) -> None:
        await self.api.leave_room(room_id)
        await self.store.remove_room(room_id)

    async def create_room(self, **kwargs) -> str:
        return await self.api.create_room(**kwargs)

    async def invite(self, room_id: str, user_id: str) -> None:
        await self.api.invite(room_id, user_id)

    # -- State access --

    async def get_room(self, room_id: str) -> Room | None:
        return await self.store.get_room(room_id)

    async def get_all_rooms(self) -> dict[str, Room]:
        return await self.store.get_all_rooms()

    # -- E2EE internals --

    def _try_restore_crypto(self, user: str, password: str) -> dict | None:
        """Try to restore crypto state from disk."""
        try:
            from matrix_client.crypto_store import load_crypto_state, restore_crypto_manager
            from matrix_client.crypto._keys import _b64decode
            # Construct a user_id to look up state (before login, we don't have it)
            # Try common forms: @user:homeserver
            import urllib.parse
            host = urllib.parse.urlparse(self.homeserver).hostname or ""
            user_id = f"@{user}:{host}" if not user.startswith("@") else user
            state = load_crypto_state(user_id, password)
            if state is None:
                return None
            cm = restore_crypto_manager(state)
            # Restore backup private key if previously cached
            backup_key_b64 = state.get("backup_private_key")
            backup_key = _b64decode(backup_key_b64) if backup_key_b64 else None
            return {
                "crypto": cm,
                "device_id": state["device_id"],
                "sync_token": state.get("sync_token"),
                "backup_private_key": backup_key,
            }
        except Exception:
            logger.warning("Failed to restore crypto state", exc_info=True)
            return None

    async def _recover_or_request_key(self, event: Event) -> None:
        """Try to recover a session from backup, then fall back to key request."""
        session_id = event.content.get("session_id", "")
        room_id = event.room_id

        # Try backup first (fast, no round-trip to other devices)
        if await self._try_recover_session_from_backup(room_id, session_id):
            await self._retry_pending(session_id)
            return

        # Fall back to key request
        await self._request_room_key(event)

    async def _request_room_key(self, event: Event) -> None:
        """Send m.room_key_request to our own devices for a missing session."""
        if not self._crypto or not self._user_id:
            return
        session_id = event.content.get("session_id", "")
        sender_key = event.content.get("sender_key", "")
        algorithm = event.content.get("algorithm", "")
        room_id = event.room_id

        if not session_id or not algorithm:
            return

        request_content = {
            "action": "request",
            "body": {
                "algorithm": algorithm,
                "room_id": room_id,
                "sender_key": sender_key,
                "session_id": session_id,
            },
            "request_id": f"req_{session_id[:16]}",
            "requesting_device_id": self._device_id,
        }

        # Send to our own devices AND the message sender's devices
        try:
            sender_user = event.sender
            target_users = {self._user_id}
            if sender_user and sender_user != self._user_id:
                target_users.add(sender_user)

            # Ensure we have device info for target users
            for uid in target_users:
                if not self._crypto.get_devices_for_user(uid):
                    resp = await self.api.query_keys([uid])
                    self._crypto.update_device_cache(resp)

            messages: dict[str, dict[str, dict]] = {}
            for uid in target_users:
                devices = self._crypto.get_devices_for_user(uid)
                for dev_id in devices:
                    if uid == self._user_id and dev_id == self._device_id:
                        continue  # Skip ourselves
                    messages.setdefault(uid, {})[dev_id] = request_content

            total = sum(len(d) for d in messages.values())
            if messages:
                await self.api.send_to_device("m.room_key_request", messages)
                logger.info(
                    "Sent key request for session %s to %d devices (%s)",
                    session_id[:20], total, list(messages.keys()),
                )
        except Exception:
            logger.warning("Failed to send key request", exc_info=True)

    async def _try_recover_session_from_backup(
        self, room_id: str, session_id: str
    ) -> bool:
        """Try to recover a specific session from the server-side key backup.

        Requires that /recover has been run at least once to cache the
        backup private key. Returns True if the session was recovered.
        """
        if not self._backup_private_key_cached:
            logger.debug("No backup private key cached, skipping auto-recovery")
            return False
        if not await self._ensure_backup_info():
            logger.debug("No backup info available, skipping auto-recovery")
            return False
        logger.info("Attempting auto-recovery for session %s in %s", session_id[:20], room_id)
        try:
            from matrix_client.crypto.key_backup import decrypt_backup_session

            resp = await self.api._request(
                "GET",
                f"/room_keys/keys/{room_id}/{session_id}",
                params={"version": self._backup_version},
            )
            session_data = resp.get("session_data", {})
            if not session_data:
                return False

            decrypted = decrypt_backup_session(
                self._backup_private_key_cached, session_data
            )
            session_key = decrypted.get("session_key", "")
            sender_key = decrypted.get("sender_key", "")
            if session_key:
                self._crypto.add_inbound_group_session(
                    room_id, session_key, sender_key
                )
                logger.info(
                    "Auto-recovered session %s from backup", session_id[:20]
                )
                await self._save_crypto_state()
                return True
        except Exception:
            logger.debug("Auto-recovery from backup failed", exc_info=True)
        return False

    async def _save_crypto_state(self) -> None:
        """Save crypto state to disk."""
        if not self._crypto or not self._crypto_password:
            return
        try:
            from matrix_client.crypto_store import save_crypto_state
            sync_token = await self.store.get_sync_token()
            save_crypto_state(
                self._crypto, self._device_id, sync_token, self._crypto_password,
                backup_private_key=self._backup_private_key_cached,
            )
        except Exception:
            logger.warning("Failed to save crypto state", exc_info=True)

    async def _setup_crypto(self) -> None:
        """Initialize E2EE after login: create account, upload keys."""
        from matrix_client.crypto_manager import CryptoManager

        self._crypto = CryptoManager(self._user_id, self._device_id)

        # Upload device keys
        device_keys = self._crypto.get_device_keys_payload()
        self._crypto.account.generate_one_time_keys(_OTK_TARGET)
        otk_payload = self._crypto.get_one_time_keys_payload()
        self._crypto.account.mark_keys_as_published()

        await self.api.upload_keys(
            device_keys=device_keys,
            one_time_keys=otk_payload,
        )
        logger.info("Uploaded device keys and %d one-time keys", _OTK_TARGET)

        # Set up cross-signing keys
        cs = self._crypto.setup_cross_signing()
        try:
            cs_payload = cs.get_upload_payload(self._user_id)
            await self.api.upload_signing_keys(cs_payload)
            logger.info("Uploaded cross-signing keys")
            # Sign our own device with the self-signing key
            device_sig = cs.sign_device_keys(self._user_id, device_keys)
            await self.api.upload_signatures(device_sig)
            logger.info("Self-signed device %s", self._device_id)
        except Exception:
            # Cross-signing upload may fail if keys already exist or UIA required
            logger.warning("Cross-signing setup failed (may need UIA)", exc_info=True)

        await self._save_crypto_state()

    def _try_decrypt(self, event: Event) -> Event:
        """Try to decrypt an m.room.encrypted event. Returns original on failure."""
        if event.type != "m.room.encrypted" or not self._crypto:
            return event
        try:
            content = dict(event.content)
            content["room_id"] = event.room_id
            # N3: Pass expected_room_id for cross-room validation
            decrypted = self._crypto.decrypt_room_event(
                content, expected_room_id=event.room_id
            )
            # Return a new Event with the decrypted content.
            # The plaintext format varies by implementation:
            #   Element: {"type", "room_id", "content": {"msgtype", "body"}}
            #   Ours:    {"type", "room_id", "msgtype", "body"}
            # Handle both by checking for a nested "content" key.
            event_type = decrypted.get("type", "m.room.message")
            if "content" in decrypted and isinstance(decrypted["content"], dict):
                event_content = decrypted["content"]
            else:
                event_content = {
                    k: v for k, v in decrypted.items()
                    if k not in ("type", "room_id")
                }
            return Event(
                event_id=event.event_id,
                type=event_type,
                sender=event.sender,
                room_id=event.room_id,
                content=event_content,
                origin_server_ts=event.origin_server_ts,
                state_key=event.state_key,
                unsigned={**event.unsigned, "encrypted": True},
            )
        except ValueError as e:
            logger.info("Cannot decrypt event %s: %s", event.event_id, e)
            # Queue key request for missing sessions
            import time as _time
            session_id = event.content.get("session_id", "")
            now = _time.monotonic()
            last_req = self._requested_keys.get(session_id, 0)
            if session_id and (now - last_req > self._key_request_retry_secs):
                self._pending_decrypt.setdefault(session_id, []).append(event)
                self._requested_keys[session_id] = now
                # Fire-and-forget: try backup recovery first, then key request
                asyncio.create_task(
                    self._recover_or_request_key(event), name="key-recover"
                )
            return event
        except Exception:
            # H7: Unexpected errors logged at warning to surface real bugs
            logger.warning("Unexpected error decrypting event %s", event.event_id, exc_info=True)
            return event

    async def _process_to_device(self, events: list[dict]) -> None:
        """Process to-device events (room key sharing, etc.)."""
        for event in events:
            etype = event.get("type", "")
            content = event.get("content", {})
            sender = event.get("sender", "")
            authenticated_sender_key = ""

            logger.info(
                "To-device event: type=%s sender=%s", etype, sender
            )

            if etype == "m.room.encrypted":
                try:
                    outer_sender_key = content.get("sender_key", "")
                    our_key = self._crypto.account.curve25519_key
                    ciphertext_map = content.get("ciphertext", {})

                    # Look up by our key — try exact match first,
                    # then try all keys in case of padding differences
                    ct_info = ciphertext_map.get(our_key)
                    if ct_info is None:
                        # Log available keys for debugging
                        logger.info(
                            "Ciphertext not keyed to us. Our key: %s, "
                            "available keys: %s",
                            our_key, list(ciphertext_map.keys()),
                        )
                        continue

                    from matrix_client.crypto._keys import _b64decode
                    import json
                    plaintext = self._crypto.receive_olm_message(
                        outer_sender_key,
                        ct_info["type"],
                        _b64decode(ct_info["body"]),
                    )
                    decrypted = json.loads(plaintext)
                    etype = decrypted.get("type", etype)
                    # The decrypted payload wraps content:
                    # {"type": "m.room_key", "content": {...actual fields...}}
                    content = decrypted.get("content", decrypted)
                    authenticated_sender_key = outer_sender_key
                    logger.info(
                        "Decrypted to-device: type=%s from=%s",
                        etype, sender,
                    )
                except Exception:
                    logger.warning(
                        "Failed to decrypt to-device event from %s",
                        sender, exc_info=True,
                    )
                    continue

            if etype == "m.room_key":
                room_id = content.get("room_id", "")
                session_key = content.get("session_key", "")
                algorithm = content.get("algorithm", "")
                session_id = content.get("session_id", "")
                logger.info(
                    "m.room_key: room=%s algo=%s session_id=%s "
                    "has_session_key=%s authenticated_sender=%s",
                    room_id, algorithm, session_id[:20] if session_id else "",
                    bool(session_key), bool(authenticated_sender_key),
                )
                if room_id and session_key and authenticated_sender_key:
                    self._crypto.add_inbound_group_session(
                        room_id, session_key, authenticated_sender_key
                    )
                    logger.info(
                        "Stored inbound group session %s for room %s",
                        session_id[:20] if session_id else "?", room_id,
                    )
                    await self._save_crypto_state()
                    # Upload to backup
                    await self._upload_session_to_backup(
                        room_id, session_id, session_key, authenticated_sender_key
                    )
                    # Retry any pending events for this session
                    await self._retry_pending(session_id)
                else:
                    logger.warning(
                        "Dropping m.room_key: room=%s session_key=%s sender_key=%s",
                        bool(room_id), bool(session_key), bool(authenticated_sender_key),
                    )

            elif etype == "m.forwarded_room_key":
                room_id = content.get("room_id", "")
                session_key = content.get("session_key", "")
                session_id = content.get("session_id", "")

                # H3: Only accept forwarded keys from our own user's devices,
                # and only for sessions we actually requested
                if sender != self._user_id:
                    logger.warning(
                        "Rejecting forwarded key from %s (not our user)", sender
                    )
                    continue
                if session_id not in self._requested_keys:
                    logger.warning(
                        "Rejecting unrequested forwarded key %s",
                        session_id[:20] if session_id else "?",
                    )
                    continue

                if room_id and session_key:
                    fwd_sender_key = content.get("sender_key", "")
                    self._crypto.add_inbound_group_session(
                        room_id, session_key, fwd_sender_key
                    )
                    logger.info(
                        "Received forwarded room key %s for %s",
                        session_id[:20] if session_id else "?", room_id,
                    )
                    await self._save_crypto_state()
                    await self._retry_pending(session_id)

            elif etype.startswith("m.key.verification."):
                await self._handle_verification_message(etype, content, sender)

    async def _retry_pending(self, session_id: str) -> None:
        """Retry decrypting pending events after receiving a session key."""
        pending = self._pending_decrypt.pop(session_id, [])
        if not pending:
            return
        logger.info("Retrying %d pending events for session %s", len(pending), session_id[:20])
        for event in pending:
            # M1: Skip if already emitted (e.g. by concurrent recovery)
            if event.event_id in self._emitted_event_ids:
                continue
            decrypted = self._try_decrypt(event)
            if decrypted.type != "m.room.encrypted":
                self._emitted_event_ids.add(event.event_id)
                self.events.emit(decrypted)
                # Update store
                if isinstance(self.store, MemoryStore):
                    await self.store.append_timeline(event.room_id, decrypted)

    async def _replenish_otks(self, counts: dict[str, int]) -> None:
        """N7: Upload more one-time keys if the server is running low."""
        current = counts.get("signed_curve25519", 0)
        if current < _OTK_TARGET // 2:
            to_generate = _OTK_TARGET - current
            self._crypto.account.generate_one_time_keys(to_generate)
            otk_payload = self._crypto.get_one_time_keys_payload()
            self._crypto.account.mark_keys_as_published()
            await self.api.upload_keys(one_time_keys=otk_payload)
            logger.info("Replenished %d one-time keys (was %d)", to_generate, current)

    async def _handle_device_list_changes(self, changed_users: list[str]) -> None:
        """Process device list changes from sync.

        When a user's device list changes, we re-query their keys and
        invalidate any outbound Megolm sessions for rooms they're in,
        so the next send will create a new session shared with all
        current devices.
        """
        if not changed_users:
            return

        # Re-query device keys for changed users
        try:
            resp = await self.api.query_keys(changed_users)
            self._crypto.update_device_cache(resp)
        except Exception:
            logger.warning("Failed to re-query keys for changed devices", exc_info=True)
            return

        # Invalidate outbound Megolm sessions for rooms containing these users
        rooms = await self.store.get_all_rooms()
        for room_id, room in rooms.items():
            if ("m.room.encryption", "") not in room.state:
                continue
            room_members = set(
                uid for uid, m in room.members.items() if m == "join"
            )
            if room_members.intersection(changed_users):
                # Invalidate: remove the outbound session so a new one
                # is created and shared on next send
                if room_id in self._crypto._outbound_group_sessions:
                    del self._crypto._outbound_group_sessions[room_id]
                    self._crypto._session_shared.pop(room_id, None)
                    logger.info(
                        "Invalidated Megolm session for %s (device list changed)",
                        room_id,
                    )

    async def _room_is_encrypted(self, room_id: str) -> bool:
        """Check if a room has encryption enabled."""
        room = await self.store.get_room(room_id)
        if room and ("m.room.encryption", "") in room.state:
            return True
        return False

    async def _ensure_room_devices(self, room_id: str) -> None:
        """Query and cache device keys for all members of a room."""
        room = await self.store.get_room(room_id)
        if not room:
            return
        member_ids = [
            uid for uid, membership in room.members.items()
            if membership == "join"
        ]
        if not member_ids:
            return

        # Query device keys
        response = await self.api.query_keys(member_ids)
        self._crypto.update_device_cache(response)

    async def _ensure_session_shared(self, room_id: str) -> None:
        """Ensure the Megolm session is shared with all room members' devices."""
        room = await self.store.get_room(room_id)
        if not room:
            return

        member_ids = [
            uid for uid, membership in room.members.items()
            if membership == "join"
        ]
        devices = self._crypto.get_all_devices_for_room_members(member_ids)
        session = self._crypto.get_or_create_outbound_session(room_id)

        # Upload our outbound session to backup
        await self._upload_session_to_backup(
            room_id, session.session_id,
            session.session_key, self._crypto.account.curve25519_key,
        )

        # Find devices that need the session key
        devices_to_share: list = []
        for dev in devices:
            if self._crypto.needs_session_share(room_id, dev.curve25519_key):
                devices_to_share.append(dev)

        if not devices_to_share:
            return

        # Claim one-time keys for devices without Olm sessions
        devices_needing_olm = [
            d for d in devices_to_share
            if self._crypto.get_olm_session(d.curve25519_key) is None
        ]

        if devices_needing_olm:
            claim_request = {}
            for dev in devices_needing_olm:
                claim_request.setdefault(dev.user_id, {})[dev.device_id] = (
                    "signed_curve25519"
                )
            claim_response = await self.api.claim_keys(claim_request)
            claimed_count = sum(
                len(dk) for dk in claim_response.get("one_time_keys", {}).values()
            )
            logger.info(
                "Claimed OTKs for %d/%d devices",
                claimed_count, len(devices_needing_olm),
            )

            for user_id, device_keys in claim_response.get("one_time_keys", {}).items():
                for device_id, key_data in device_keys.items():
                    # Find the device
                    dev = None
                    for d in devices_needing_olm:
                        if d.user_id == user_id and d.device_id == device_id:
                            dev = d
                            break
                    if not dev:
                        continue

                    # Extract and verify the one-time key
                    found_otk = False
                    for key_id, key_obj in key_data.items():
                        if key_id.startswith("signed_curve25519:"):
                            if not isinstance(key_obj, dict):
                                continue
                            otk = key_obj.get("key", "")
                            if not otk:
                                continue
                            # H5: Verify the OTK signature against the
                            # device's known Ed25519 key
                            from matrix_client.crypto_manager import (
                                _canonical_json,
                                _verify_device_signature,
                            )
                            from matrix_client.crypto._keys import (
                                Ed25519Keypair,
                                _b64decode,
                            )
                            sigs = key_obj.get("signatures", {})
                            dev_sigs = sigs.get(dev.user_id, {})
                            sig_b64 = dev_sigs.get(
                                f"ed25519:{dev.device_id}", ""
                            )
                            if sig_b64:
                                check_json = _canonical_json(key_obj)
                                if not Ed25519Keypair.verify(
                                    _b64decode(dev.ed25519_key),
                                    _b64decode(sig_b64),
                                    check_json.encode("utf-8"),
                                ):
                                    logger.warning(
                                        "Rejecting OTK from %s:%s — bad signature",
                                        dev.user_id, dev.device_id,
                                    )
                                    continue
                            else:
                                logger.warning(
                                    "Rejecting unsigned OTK from %s:%s",
                                    dev.user_id, dev.device_id,
                                )
                                continue
                            self._crypto.create_olm_session(
                                dev.curve25519_key, otk
                            )
                            found_otk = True
                            break
                    if not found_otk:
                        logger.info(
                            "No valid OTK for %s:%s, keys: %s",
                            user_id, device_id, list(key_data.keys()),
                        )

        # Share the Megolm session key with each device.
        room_key_fields = self._crypto.build_session_share_content(
            room_id, session
        )
        to_device_messages: dict[str, dict[str, dict]] = {}

        skipped = 0
        for dev in devices_to_share:
            olm_session = self._crypto.get_olm_session(dev.curve25519_key)
            if olm_session is None:
                skipped += 1
                continue

            # Per Matrix spec, the Olm plaintext must include sender/recipient
            # identity fields for Element to accept it
            room_key_payload = {
                "type": "m.room_key",
                "content": room_key_fields,
                "sender": self._user_id,
                "sender_device": self._device_id,
                "recipient": dev.user_id,
                "recipient_keys": {
                    "ed25519": dev.ed25519_key,
                },
                "keys": {
                    "ed25519": self._crypto.account.ed25519_key,
                },
            }

            try:
                encrypted = self._crypto.encrypt_for_device(dev, room_key_payload)
                to_device_messages.setdefault(dev.user_id, {})[dev.device_id] = encrypted
                self._crypto.mark_session_shared(room_id, dev.curve25519_key)
            except Exception:
                logger.exception(
                    "Failed to encrypt session key for %s:%s",
                    dev.user_id, dev.device_id,
                )

        shared_count = sum(len(d) for d in to_device_messages.values())
        if to_device_messages:
            await self.api.send_to_device("m.room.encrypted", to_device_messages)
        if shared_count or skipped:
            logger.info(
                "Megolm session for %s: shared with %d, skipped %d (no OTK)",
                room_id, shared_count, skipped,
            )

    # -- Lifecycle --

    # -- Key backup upload --

    async def _ensure_backup_info(self) -> bool:
        """Fetch and cache backup version + public key. Returns True if available."""
        if self._backup_version and self._backup_public_key:
            return True
        try:
            version_info = await self.api.get_backup_version()
            self._backup_version = version_info.get("version")
            auth_data = version_info.get("auth_data", {})
            pub_key_b64 = auth_data.get("public_key", "")
            if pub_key_b64 and self._backup_version:
                from matrix_client.crypto._keys import _b64decode
                self._backup_public_key = _b64decode(pub_key_b64)
                return True
        except Exception:
            pass
        return False

    async def _upload_session_to_backup(
        self, room_id: str, session_id: str, session_key: str, sender_key: str
    ) -> None:
        """Upload a Megolm session to server-side key backup."""
        if not await self._ensure_backup_info():
            return
        try:
            from matrix_client.crypto.key_backup import upload_session_to_backup
            await upload_session_to_backup(
                self, room_id, session_id, session_key, sender_key,
                self._backup_public_key, self._backup_version,
            )
            logger.debug("Uploaded session %s to backup", session_id[:20])
        except Exception:
            logger.debug("Failed to upload session to backup", exc_info=True)

    # -- Verification --

    async def start_verification(self, user_id: str, device_id: str) -> object:
        """Start a SAS verification with a specific device."""
        from matrix_client.crypto.sas import SASVerification

        txn_id = f"sas_{os.urandom(8).hex()}"
        sas = SASVerification(
            transaction_id=txn_id,
            our_user_id=self._user_id,
            our_device_id=self._device_id,
            their_user_id=user_id,
            their_device_id=device_id,
            our_ed25519_key=self._crypto.account.ed25519_key,
            our_curve25519_key=self._crypto.account.curve25519_key,
            is_initiator=True,
        )
        self._verifications[txn_id] = sas

        # Send start message
        start = sas.build_start()
        await self.api.send_to_device(
            "m.key.verification.start",
            {user_id: {device_id: start}},
        )
        logger.info("Started verification %s with %s:%s", txn_id, user_id, device_id)
        return sas

    async def _handle_verification_message(
        self, etype: str, content: dict, sender: str
    ) -> None:
        """Handle verification-related to-device messages."""
        import time
        from matrix_client.crypto.sas import SASVerification, SASState

        # M7: Expire old verification transactions
        now = time.monotonic()
        expired = [
            tid for tid, sas in self._verifications.items()
            if hasattr(sas, '_created_at')
            and now - sas._created_at > self._verification_ttl
        ]
        for tid in expired:
            del self._verifications[tid]

        txn_id = content.get("transaction_id", "")

        if etype == "m.key.verification.start":
            # Incoming verification request
            their_device = content.get("from_device", "")
            if content.get("method") != "m.sas.v1":
                return
            sas = SASVerification(
                transaction_id=txn_id,
                our_user_id=self._user_id,
                our_device_id=self._device_id,
                their_user_id=sender,
                their_device_id=their_device,
                our_ed25519_key=self._crypto.account.ed25519_key,
                our_curve25519_key=self._crypto.account.curve25519_key,
                is_initiator=False,
            )
            self._verifications[txn_id] = sas

            # Auto-accept: send accept + key
            accept = sas.build_accept(content)
            await self.api.send_to_device(
                "m.key.verification.accept",
                {sender: {their_device: accept}},
            )
            key_msg = sas.build_key()
            await self.api.send_to_device(
                "m.key.verification.key",
                {sender: {their_device: key_msg}},
            )
            logger.info("Accepted verification %s from %s:%s", txn_id, sender, their_device)
            if self.on_verification_event:
                self.on_verification_event("accepted", sas)

        elif etype == "m.key.verification.accept":
            sas = self._verifications.get(txn_id)
            if not sas:
                return
            # H4: Store their commitment for verification when we receive their key
            sas._commitment = content.get("commitment", "")
            # Send our key
            key_msg = sas.build_key()
            await self.api.send_to_device(
                "m.key.verification.key",
                {sas.their_user_id: {sas.their_device_id: key_msg}},
            )

        elif etype == "m.key.verification.key":
            sas = self._verifications.get(txn_id)
            if not sas:
                return
            sas.receive_key(content)
            logger.info("Verification %s: emoji ready", txn_id)
            if self.on_verification_event:
                self.on_verification_event("emoji_ready", sas)

        elif etype == "m.key.verification.mac":
            sas = self._verifications.get(txn_id)
            if not sas:
                return
            if sas.verify_mac(content):
                # Mark device as verified
                self._crypto.trust_store.mark_device_verified(
                    sas.their_user_id, sas.their_device_id
                )
                # H5: Store their ed25519 key from the device cache
                their_devices = self._crypto.get_devices_for_user(sas.their_user_id)
                their_dev = their_devices.get(sas.their_device_id)
                their_ed_key = their_dev.ed25519_key if their_dev else ""
                self._crypto.trust_store.mark_user_verified(
                    sas.their_user_id, their_ed_key
                )
                done = sas.build_done()
                await self.api.send_to_device(
                    "m.key.verification.done",
                    {sas.their_user_id: {sas.their_device_id: done}},
                )
                await self._save_crypto_state()
                logger.info("Verification %s: DONE, device verified", txn_id)
                if self.on_verification_event:
                    self.on_verification_event("done", sas)
            else:
                logger.warning("Verification %s: MAC mismatch", txn_id)
                if self.on_verification_event:
                    self.on_verification_event("mac_failed", sas)

        elif etype == "m.key.verification.cancel":
            sas = self._verifications.pop(txn_id, None)
            reason = content.get("reason", "Unknown")
            logger.info("Verification %s cancelled: %s", txn_id, reason)
            if self.on_verification_event:
                self.on_verification_event("cancelled", sas)

        elif etype == "m.key.verification.done":
            sas = self._verifications.get(txn_id)
            if sas:
                logger.info("Verification %s: confirmed by other side", txn_id)

    async def confirm_verification(self, txn_id: str) -> None:
        """Confirm emoji match for a verification."""
        sas = self._verifications.get(txn_id)
        if not sas:
            return
        mac = sas.build_mac()
        await self.api.send_to_device(
            "m.key.verification.mac",
            {sas.their_user_id: {sas.their_device_id: mac}},
        )

    async def cancel_verification(self, txn_id: str) -> None:
        """Cancel a verification."""
        from matrix_client.crypto.sas import SASVerification
        sas = self._verifications.pop(txn_id, None)
        if not sas:
            return
        cancel = SASVerification.build_cancel(
            txn_id, "m.user", "User cancelled"
        )
        await self.api.send_to_device(
            "m.key.verification.cancel",
            {sas.their_user_id: {sas.their_device_id: cancel}},
        )

    # -- Lifecycle --

    async def close(self) -> None:
        await self._save_crypto_state()
        await self.stop_sync()
        self.events.close()
        await self.api.close()
