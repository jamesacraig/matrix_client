"""Tests for matrix_client.models."""

from matrix_client.models import Event, LoginResponse, Room, RoomSyncData, SyncResponse


class TestEvent:
    def test_from_dict_minimal(self):
        ev = Event.from_dict({"type": "m.room.message", "event_id": "$abc"})
        assert ev.type == "m.room.message"
        assert ev.event_id == "$abc"
        assert ev.sender == ""
        assert ev.room_id == ""

    def test_from_dict_with_room_id(self):
        ev = Event.from_dict(
            {"type": "m.room.message", "event_id": "$abc", "sender": "@a:b"},
            room_id="!room:b",
        )
        assert ev.room_id == "!room:b"
        assert ev.sender == "@a:b"

    def test_from_dict_state_event(self):
        ev = Event.from_dict({
            "type": "m.room.name",
            "event_id": "$xyz",
            "state_key": "",
            "content": {"name": "Test Room"},
            "sender": "@a:b",
        })
        assert ev.is_state
        assert ev.state_key == ""

    def test_is_state_false_for_non_state(self):
        ev = Event.from_dict({"type": "m.room.message", "event_id": "$1"})
        assert not ev.is_state

    def test_body_shortcut(self):
        ev = Event.from_dict({
            "type": "m.room.message",
            "event_id": "$1",
            "content": {"msgtype": "m.text", "body": "hello"},
        })
        assert ev.body == "hello"

    def test_body_none_when_missing(self):
        ev = Event.from_dict({"type": "m.room.message", "event_id": "$1"})
        assert ev.body is None

    def test_frozen(self):
        ev = Event.from_dict({"type": "m.room.message", "event_id": "$1"})
        try:
            ev.type = "other"
            assert False, "Should have raised"
        except AttributeError:
            pass


class TestRoom:
    def test_name_from_state(self):
        room = Room(room_id="!r:x")
        room.state[("m.room.name", "")] = Event(
            event_id="$1", type="m.room.name", sender="@a:x",
            room_id="!r:x", content={"name": "My Room"}, state_key="",
        )
        assert room.name == "My Room"

    def test_name_none_when_missing(self):
        room = Room(room_id="!r:x")
        assert room.name is None

    def test_topic_from_state(self):
        room = Room(room_id="!r:x")
        room.state[("m.room.topic", "")] = Event(
            event_id="$1", type="m.room.topic", sender="@a:x",
            room_id="!r:x", content={"topic": "Discussion"}, state_key="",
        )
        assert room.topic == "Discussion"

    def test_members(self):
        room = Room(room_id="!r:x")
        room.state[("m.room.member", "@a:x")] = Event(
            event_id="$1", type="m.room.member", sender="@a:x",
            room_id="!r:x", content={"membership": "join"}, state_key="@a:x",
        )
        room.state[("m.room.member", "@b:x")] = Event(
            event_id="$2", type="m.room.member", sender="@b:x",
            room_id="!r:x", content={"membership": "invite"}, state_key="@b:x",
        )
        members = room.members
        assert members["@a:x"] == "join"
        assert members["@b:x"] == "invite"


class TestLoginResponse:
    def test_from_dict(self):
        resp = LoginResponse.from_dict({
            "user_id": "@bot:example.com",
            "access_token": "tok123",
            "device_id": "DEV1",
            "home_server": "example.com",
        })
        assert resp.user_id == "@bot:example.com"
        assert resp.access_token == "tok123"
        assert resp.device_id == "DEV1"
        assert resp.homeserver == "example.com"


class TestSyncResponse:
    def test_from_dict_empty(self):
        resp = SyncResponse.from_dict({"next_batch": "s1"})
        assert resp.next_batch == "s1"
        assert resp.rooms_join == []
        assert resp.rooms_invite == []
        assert resp.rooms_leave == []

    def test_from_dict_with_join(self):
        data = {
            "next_batch": "s2",
            "rooms": {
                "join": {
                    "!room:x": {
                        "state": {"events": [
                            {"type": "m.room.name", "event_id": "$1",
                             "state_key": "", "sender": "@a:x",
                             "content": {"name": "Room"}},
                        ]},
                        "timeline": {
                            "events": [
                                {"type": "m.room.message", "event_id": "$2",
                                 "sender": "@a:x",
                                 "content": {"body": "hi", "msgtype": "m.text"}},
                            ],
                            "prev_batch": "p1",
                        },
                    }
                }
            },
        }
        resp = SyncResponse.from_dict(data)
        assert len(resp.rooms_join) == 1
        rj = resp.rooms_join[0]
        assert rj.room_id == "!room:x"
        assert len(rj.state_events) == 1
        assert rj.state_events[0].type == "m.room.name"
        assert len(rj.timeline_events) == 1
        assert rj.timeline_events[0].body == "hi"
        assert rj.prev_batch == "p1"

    def test_from_dict_with_invite(self):
        data = {
            "next_batch": "s3",
            "rooms": {
                "invite": {
                    "!inv:x": {
                        "invite_state": {"events": [
                            {"type": "m.room.member", "event_id": "$3",
                             "state_key": "@me:x", "sender": "@a:x",
                             "content": {"membership": "invite"}},
                        ]},
                    }
                }
            },
        }
        resp = SyncResponse.from_dict(data)
        assert len(resp.rooms_invite) == 1
        assert resp.rooms_invite[0].state_events[0].type == "m.room.member"
