"""Core data models for the Matrix client."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Event:
    """A Matrix event."""

    event_id: str
    type: str
    sender: str
    room_id: str
    content: dict
    origin_server_ts: int = 0
    state_key: str | None = None
    unsigned: dict = field(default_factory=dict)

    @property
    def is_state(self) -> bool:
        return self.state_key is not None

    @property
    def body(self) -> str | None:
        """Shortcut for message body content."""
        return self.content.get("body")

    @classmethod
    def from_dict(cls, data: dict, room_id: str = "") -> Event:
        return cls(
            event_id=data.get("event_id", ""),
            type=data.get("type", ""),
            sender=data.get("sender", ""),
            room_id=data.get("room_id", room_id),
            content=data.get("content", {}),
            origin_server_ts=data.get("origin_server_ts", 0),
            state_key=data.get("state_key"),
            unsigned=data.get("unsigned", {}),
        )


@dataclass
class Room:
    """A Matrix room with its state and timeline."""

    room_id: str
    state: dict[tuple[str, str], Event] = field(default_factory=dict)
    timeline: list[Event] = field(default_factory=list)

    @property
    def name(self) -> str | None:
        ev = self.state.get(("m.room.name", ""))
        return ev.content.get("name") if ev else None

    @property
    def topic(self) -> str | None:
        ev = self.state.get(("m.room.topic", ""))
        return ev.content.get("topic") if ev else None

    @property
    def members(self) -> dict[str, str]:
        """Returns {user_id: membership} for all member events."""
        result = {}
        for (etype, state_key), ev in self.state.items():
            if etype == "m.room.member":
                result[state_key] = ev.content.get("membership", "leave")
        return result

    def display_name(self, our_user_id: str = "") -> str:
        """Human-friendly room name, falling back to member names for DMs."""
        if self.name:
            return self.name
        # Derive name from members (for DMs and unnamed rooms)
        joined = [
            uid for uid, membership in self.members.items()
            if membership == "join" and uid != our_user_id
        ]
        if not joined:
            # Might be an invite — check invite members too
            joined = [
                uid for uid, membership in self.members.items()
                if membership in ("join", "invite") and uid != our_user_id
            ]
        if joined:
            # Use display names from member events if available
            names = []
            for uid in joined[:3]:
                ev = self.state.get(("m.room.member", uid))
                dname = ev.content.get("displayname") if ev else None
                names.append(dname or _short_user_id(uid))
            if len(joined) > 3:
                names.append(f"and {len(joined) - 3} others")
            return ", ".join(names)
        return self.room_id


def _short_user_id(user_id: str) -> str:
    """@user:server → user"""
    if user_id.startswith("@") and ":" in user_id:
        return user_id[1:].split(":")[0]
    return user_id


@dataclass(frozen=True)
class LoginResponse:
    """Response from /login."""

    user_id: str
    access_token: str
    device_id: str
    homeserver: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> LoginResponse:
        return cls(
            user_id=data["user_id"],
            access_token=data["access_token"],
            device_id=data["device_id"],
            homeserver=data.get("home_server", ""),
        )


@dataclass
class RoomSyncData:
    """Parsed sync data for a single room."""

    room_id: str
    state_events: list[Event] = field(default_factory=list)
    timeline_events: list[Event] = field(default_factory=list)
    ephemeral_events: list[dict] = field(default_factory=list)
    prev_batch: str = ""


@dataclass
class SyncResponse:
    """Parsed response from /sync."""

    next_batch: str
    rooms_join: list[RoomSyncData] = field(default_factory=list)
    rooms_invite: list[RoomSyncData] = field(default_factory=list)
    rooms_leave: list[RoomSyncData] = field(default_factory=list)
    to_device_events: list[dict] = field(default_factory=list)
    device_one_time_keys_count: dict[str, int] = field(default_factory=dict)
    device_lists_changed: list[str] = field(default_factory=list)
    device_lists_left: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> SyncResponse:
        rooms_join = []
        for room_id, room_data in data.get("rooms", {}).get("join", {}).items():
            state_events = [
                Event.from_dict(e, room_id)
                for e in room_data.get("state", {}).get("events", [])
            ]
            timeline_events = [
                Event.from_dict(e, room_id)
                for e in room_data.get("timeline", {}).get("events", [])
            ]
            ephemeral = [
                e for e in room_data.get("ephemeral", {}).get("events", [])
            ]
            rooms_join.append(RoomSyncData(
                room_id=room_id,
                state_events=state_events,
                timeline_events=timeline_events,
                ephemeral_events=ephemeral,
                prev_batch=room_data.get("timeline", {}).get("prev_batch", ""),
            ))

        rooms_invite = []
        for room_id, room_data in data.get("rooms", {}).get("invite", {}).items():
            state_events = [
                Event.from_dict(e, room_id)
                for e in room_data.get("invite_state", {}).get("events", [])
            ]
            rooms_invite.append(RoomSyncData(
                room_id=room_id,
                state_events=state_events,
            ))

        rooms_leave = []
        for room_id, room_data in data.get("rooms", {}).get("leave", {}).items():
            timeline_events = [
                Event.from_dict(e, room_id)
                for e in room_data.get("timeline", {}).get("events", [])
            ]
            rooms_leave.append(RoomSyncData(
                room_id=room_id,
                timeline_events=timeline_events,
            ))

        to_device = [
            e for e in data.get("to_device", {}).get("events", [])
        ]
        otk_counts = data.get("device_one_time_keys_count", {})
        dl_changed = data.get("device_lists", {}).get("changed", [])
        dl_left = data.get("device_lists", {}).get("left", [])

        return cls(
            next_batch=data["next_batch"],
            rooms_join=rooms_join,
            rooms_invite=rooms_invite,
            rooms_leave=rooms_leave,
            to_device_events=to_device,
            device_one_time_keys_count=otk_counts,
            device_lists_changed=dl_changed,
            device_lists_left=dl_left,
        )
