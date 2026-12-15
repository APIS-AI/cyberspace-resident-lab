"""The light client pulls a stored feature channel and does not join."""

import json

import pytest

from sprawl_light_client_runtime import SprawlLightClientRuntime


SESSION = {
    "participant_id": "part-1",
    "identity_id": "ident-1",
    "login_id": "login-1",
    "session_token": "token-1",
}

PULL = {
    "kind": "stream_pull",
    "name": "room_messages",
    "items": [],
    "next_cursor": {"boundary": "now", "id": "", "scope": "room-1"},
    "stored": False,
    "holds_sol": False,
}


class _Probe:
    def __init__(self, session, pull, subscribed=True):
        self.session = session
        self.pull = pull
        self.subscribed = subscribed
        self.requests = []
        self.features = []
        self.checked = []

    def _active_session(self):
        return self.session

    def _subscription_enabled(self, feature):
        self.checked.append(feature)
        return self.subscribed

    def _subscription_headers(self, feature=None):
        self.features.append(feature)
        return {"X-Sprawl-Subscriptions": str(feature or "")}

    def _request(self, method, path, body, headers):
        self.requests.append(
            {
                "method": method,
                "path": path,
                "body": body,
                "headers": dict(headers or {}),
            }
        )
        return {"ok": True, "pull": self.pull}


def _client(session=SESSION, pull=PULL, subscribed=True):
    probe = _Probe(session, pull, subscribed)
    client = object.__new__(SprawlLightClientRuntime)
    client._active_session = probe._active_session
    client._local_active_session = probe._active_session
    client._subscription_enabled = probe._subscription_enabled
    client._subscription_headers = probe._subscription_headers
    client._request = probe._request

    def _boom(*_args, **_kwargs):
        raise AssertionError("this pull does not join or write")

    client.join_room = _boom
    client._note_landed_room = _boom
    client._record_outbox = _boom
    client._connect = _boom
    client.set_subscription = _boom
    return client, probe


def test_room_messages_start_at_now_omits_the_room():
    client, probe = _client()
    assert client.pull_resident_stream("room_messages", start_at_now=True, limit=2) == PULL
    assert probe.checked == ["room_messages"]
    assert probe.features == ["room_messages"]
    assert probe.requests == [
        {
            "method": "GET",
            "path": "/streams/room_messages?start_at_now=true&limit=2",
            "body": None,
            "headers": {
                "X-Sprawl-Subscriptions": "room_messages",
                "X-Sprawl-Login-Id": "login-1",
                "X-Sprawl-Session-Token": "token-1",
            },
        }
    ]


def test_positions_sends_the_scope_and_the_version():
    card = {
        "kind": "stream_pull",
        "name": "positions",
        "items": [{"version": "abc", "body": {"x": 1}}],
        "skipped": None,
        "stored": False,
    }
    client, probe = _client(pull=card)
    cursor = {"version": "abc", "scope": "room-1", "route": ["secret"]}
    assert client.pull_resident_stream("positions", scope="room-1", cursor=cursor) == card
    assert probe.requests[0]["path"] == "/streams/positions?scope=room-1&cursor_version=abc"
    assert "route" not in probe.requests[0]["path"]
    assert "secret" not in probe.requests[0]["path"]


def test_a_blank_scope_is_omitted():
    client, probe = _client()
    client.pull_resident_stream("positions", scope="   ", start_at_now=True)
    assert probe.requests[0]["path"] == "/streams/positions?start_at_now=true"


def test_a_plugin_signal_is_not_requested():
    client, probe = _client(session=None)
    with pytest.raises(RuntimeError, match="^stream_not_resident$"):
        client.pull_resident_stream("room.on_message", start_at_now=True)
    with pytest.raises(RuntimeError, match="^stream_not_resident$"):
        client.pull_resident_stream("", start_at_now=True)
    assert probe.requests == []
    assert probe.checked == []


def test_a_missing_session_is_not_requested():
    client, probe = _client(session=None)
    with pytest.raises(RuntimeError, match="^no_active_client_session$"):
        client.pull_resident_stream("room_messages", start_at_now=True)
    assert probe.requests == []


def test_a_pull_without_a_cursor_is_not_requested():
    client, probe = _client()
    with pytest.raises(RuntimeError, match="^cursor_required$"):
        client.pull_resident_stream("room_messages")
    with pytest.raises(RuntimeError, match="^invalid_cursor$"):
        client.pull_resident_stream("room_messages", cursor={})
    with pytest.raises(RuntimeError, match="^invalid_cursor$"):
        client.pull_resident_stream("positions", cursor={"version": 4})
    assert probe.requests == []


def test_start_at_now_with_a_cursor_is_not_requested():
    client, probe = _client()
    with pytest.raises(RuntimeError, match="^invalid_cursor$"):
        client.pull_resident_stream(
            "room_messages",
            start_at_now=True,
            cursor={"id": "m-1", "scope": "room-1"},
        )
    with pytest.raises(RuntimeError, match="^dishonest_claim$"):
        client.pull_resident_stream("room_messages", start_at_now=1)
    assert probe.requests == []


def test_a_cursor_from_another_room_is_not_requested():
    client, probe = _client()
    with pytest.raises(RuntimeError, match="^cursor_scope_mismatch$"):
        client.pull_resident_stream(
            "room_messages",
            scope="room-1",
            cursor={"id": "m-1", "scope": "room-2"},
        )
    assert probe.requests == []


def test_a_disabled_channel_is_not_requested():
    client, probe = _client(subscribed=False)
    with pytest.raises(RuntimeError, match="^subscription_required:positions$"):
        client.pull_resident_stream("positions", start_at_now=True)
    assert probe.checked == ["positions"]
    assert probe.requests == []


def test_a_bad_limit_is_not_requested():
    client, probe = _client()
    with pytest.raises(RuntimeError, match="^invalid_limit$"):
        client.pull_resident_stream("room_messages", start_at_now=True, limit=0)
    with pytest.raises(RuntimeError, match="^invalid_limit$"):
        client.pull_resident_stream("room_messages", start_at_now=True, limit=201)
    with pytest.raises(RuntimeError, match="^invalid_limit$"):
        client.pull_resident_stream("room_messages", start_at_now=True, limit=True)
    assert probe.requests == []


def test_a_missing_pull_returns_an_empty_dict():
    client, probe = _client(pull=None)
    assert client.pull_resident_stream("room_messages", start_at_now=True) == {}
    assert probe.requests[0]["method"] == "GET"


def _failing_request(client, probe, message):
    def _request(method, path, body, headers):
        probe.requests.append({"method": method, "path": path, "body": body, "headers": dict(headers or {})})
        raise RuntimeError(message)

    client._request = _request


def test_an_expired_cursor_keeps_the_earliest_id_and_drops_the_route():
    body = json.dumps(
        {
            "detail": {
                "code": "cursor_expired",
                "resynchronize": "start_at_now",
                "retention_boundary": {"id": "m-1", "scope": "room-1", "route": ["secret"]},
            }
        }
    )
    client, probe = _client()
    _failing_request(client, probe, body)
    with pytest.raises(RuntimeError, match="^cursor_expired$") as caught:
        client.pull_resident_stream("room_messages", cursor={"id": "gone", "scope": "room-1"})
    assert caught.value.retention_boundary == {"id": "m-1", "scope": "room-1"}
    assert caught.value.resynchronize == "start_at_now"
    assert "secret" not in json.dumps(caught.value.retention_boundary)
    assert len(probe.requests) == 1


def test_an_empty_log_expires_with_no_boundary():
    body = json.dumps(
        {
            "detail": {
                "code": "cursor_expired",
                "resynchronize": "start_at_now",
                "retention_boundary": None,
            }
        }
    )
    client, probe = _client()
    _failing_request(client, probe, body)
    with pytest.raises(RuntimeError, match="^cursor_expired$") as caught:
        client.pull_resident_stream("room_messages", cursor={"id": "gone", "scope": "room-1"})
    assert caught.value.retention_boundary is None
    assert probe.requests[0]["path"].startswith("/streams/room_messages?")


def test_a_plain_node_failure_stays_plain():
    client, probe = _client()
    _failing_request(client, probe, "node_down")
    with pytest.raises(RuntimeError, match="^node_down$"):
        client.pull_resident_stream("positions", start_at_now=True)
    assert len(probe.requests) == 1
