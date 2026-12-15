from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sprawl_light_client_runtime import SprawlLightClientRuntime


def _runtime(tmp_path: Path) -> SprawlLightClientRuntime:
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        "\n".join(
            [
                "[client]",
                'display_name = "Contract Probe"',
                'identity_kind = "agent"',
                "",
                "[node]",
                'endpoint = "http://127.0.0.1:9"',
                "",
                "[registry]",
                'endpoint = "http://127.0.0.1:9"',
                "",
                "[storage]",
                'client_home = "."',
                'state_db = "state/client.sqlite"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    return SprawlLightClientRuntime.from_config(config_path)


def _active_session_count(runtime: SprawlLightClientRuntime) -> int:
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM client_sessions WHERE status = 'active'"
        ).fetchone()
    return int(row[0])


def _stub_login(runtime: SprawlLightClientRuntime) -> None:
    runtime.ensure_local_identity_key = lambda *args, **kwargs: {"public_key": "abc"}  # type: ignore[method-assign]
    runtime._reconcile_registry_identity_key = lambda **kwargs: None  # type: ignore[method-assign]
    runtime.sign_node_challenge = lambda *args, **kwargs: "sig"  # type: ignore[method-assign]
    runtime._ensure_node_allowed = lambda manifest: None  # type: ignore[method-assign]
    runtime.refresh_manifest = lambda: None  # type: ignore[method-assign]
    runtime._sync_registry_presence = lambda **kwargs: None  # type: ignore[method-assign]
    runtime.refresh_rooms = lambda: None  # type: ignore[method-assign]
    runtime._ensure_joined_default_room = lambda: None  # type: ignore[method-assign]
    runtime.refresh_contextgate_capture = lambda **kwargs: {}  # type: ignore[method-assign]
    runtime.get_status = lambda: {"connected": True, "session": None}  # type: ignore[method-assign]

    def _request(method, path, body=None, headers=None):
        if path == "/identities/ensure":
            return {"identity_id": "id-1"}
        if path == "/logins/challenge":
            return {"login_id": "login-1", "challenge": "chal"}
        if path.startswith("/logins/"):
            return {"login_id": "login-1", "session_token": "tok"}
        if path == "/manifest":
            return {"node_id": "node-1"}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]


def test_disconnect_intent_survives_a_new_runtime(tmp_path: Path) -> None:
    first = _runtime(tmp_path)
    first.get_status = lambda: {"connected": False, "session": None}  # type: ignore[method-assign]
    assert first.disconnect_intent_active() is False
    first.disconnect()
    assert first.disconnect_intent_active() is True
    assert first.connection_generation() == 1

    restarted = SprawlLightClientRuntime.from_config(first.config_path)
    assert restarted.disconnect_intent_active() is True
    assert restarted.connection_generation() == 1
    with pytest.raises(RuntimeError, match="disconnect_intent_active"):
        restarted.connect()
    assert _active_session_count(restarted) == 0


def test_older_generation_does_not_insert_a_session(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.disconnect()
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            UPDATE local_connection_authority
            SET generation = 4, disconnect_intent = 0
            WHERE authority_id = 'local'
            """
        )
    runtime.connection_generation = lambda: 1  # type: ignore[method-assign]

    with pytest.raises(RuntimeError, match="stale_connection_generation"):
        runtime.connect()
    assert _active_session_count(runtime) == 0
    assert runtime.connection_generation() == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            """
            SELECT generation, disconnect_intent
            FROM local_connection_authority
            WHERE authority_id = 'local'
            """
        ).fetchone()
    assert tuple(row) == (4, 0)


def test_matching_generation_inserts_one_active_session(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()
    assert _active_session_count(runtime) == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT connected_at, updated_at FROM client_sessions WHERE status = 'active'"
        ).fetchone()
    assert row[0]
    assert row[0] == row[1]


def test_renew_session_keeps_the_original_connection(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    issued = {"n": 0}

    def _request(method, path, body=None, headers=None):
        if path == "/identities/ensure":
            return {"identity_id": "id-1"}
        if path == "/logins/challenge":
            issued["n"] += 1
            return {"login_id": f"login-{issued['n']}", "challenge": "chal"}
        if path.startswith("/logins/"):
            n = issued["n"]
            return {"login_id": f"login-{n}", "session_token": f"tok-{n}"}
        if path == "/manifest":
            return {"node_id": "node-1"}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]
    runtime.connect()
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            "UPDATE client_sessions SET connected_at = ? WHERE status = 'active'",
            ("2020-01-01T00:00:00+00:00",),
        )
    side_effects: list[str] = []
    runtime.refresh_manifest = lambda: side_effects.append("manifest")  # type: ignore[method-assign]
    runtime._sync_registry_presence = lambda **kwargs: side_effects.append("presence")  # type: ignore[method-assign]
    runtime.refresh_rooms = lambda: side_effects.append("rooms")  # type: ignore[method-assign]
    runtime._ensure_joined_default_room = lambda: side_effects.append("join")  # type: ignore[method-assign]
    runtime.refresh_contextgate_capture = lambda **kwargs: side_effects.append("capture")  # type: ignore[method-assign]
    runtime.get_status = lambda: side_effects.append("status")  # type: ignore[method-assign]

    renewed = runtime.renew_session()

    assert side_effects == []
    assert renewed["connected_at"] == "2020-01-01T00:00:00+00:00"
    assert renewed["login_id"] == "login-2"
    assert _active_session_count(runtime) == 1
    assert runtime.connection_generation() == 0
    assert runtime.disconnect_intent_active() is False
    with sqlite3.connect(runtime.paths.state_db) as conn:
        rows = conn.execute(
            """
            SELECT login_id, session_token, connected_at, updated_at, status
            FROM client_sessions
            """
        ).fetchall()
    assert len(rows) == 1
    assert rows[0][0] == "login-2"
    assert rows[0][1] == "tok-2"
    assert rows[0][2] == "2020-01-01T00:00:00+00:00"
    assert rows[0][3] != rows[0][2]
    assert rows[0][4] == "active"


def test_renew_session_drops_the_token_when_the_generation_moves(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()

    def _request(method, path, body=None, headers=None):
        if path == "/logins/challenge":
            with sqlite3.connect(runtime.paths.state_db) as conn:
                conn.execute(
                    """
                    UPDATE local_connection_authority
                    SET generation = generation + 1
                    WHERE authority_id = 'local'
                    """
                )
            return {"login_id": "login-new", "challenge": "chal"}
        if path.startswith("/logins/"):
            return {"login_id": "login-new", "session_token": "tok-new"}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="stale_connection_generation"):
        runtime.renew_session()
    assert _active_session_count(runtime) == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT login_id, session_token, status FROM client_sessions"
        ).fetchone()
    assert tuple(row) == ("login-1", "tok", "active")


def test_renew_session_does_not_write_after_disconnect(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()

    def _request(method, path, body=None, headers=None):
        if path == "/logins/challenge":
            with sqlite3.connect(runtime.paths.state_db) as conn:
                conn.execute(
                    """
                    UPDATE local_connection_authority
                    SET disconnect_intent = 1
                    WHERE authority_id = 'local'
                    """
                )
            return {"login_id": "login-new", "challenge": "chal"}
        if path.startswith("/logins/"):
            return {"login_id": "login-new", "session_token": "tok-new"}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="stale_connection_generation"):
        runtime.renew_session()
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT login_id, session_token, status FROM client_sessions"
        ).fetchone()
    assert tuple(row) == ("login-1", "tok", "active")
    assert runtime.connection_generation() == 0


def test_renew_session_does_not_open_a_visit(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    called: list[str] = []
    runtime._request = lambda *args, **kwargs: called.append("request")  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="no_active_session"):
        runtime.renew_session()
    assert called == []
    assert _active_session_count(runtime) == 0


def test_renew_presence_does_not_mint_a_login(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()
    calls: list[tuple] = []

    def _request(method, path, body=None, headers=None):
        calls.append((method, path, body, headers))
        return {
            "ok": True,
            "login_id": "login-1",
            "expires_at": "same",
            "last_heartbeat_at": "now",
            "connection_generation": 1,
        }

    runtime._request = _request  # type: ignore[method-assign]
    result = runtime.renew_presence()
    assert calls == [
        (
            "POST",
            "/logins/login-1/renew",
            None,
            {
                "X-Sprawl-Login-Id": "login-1",
                "X-Sprawl-Session-Token": "tok",
            },
        )
    ]
    assert "session_token" not in result
    assert _active_session_count(runtime) == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT login_id, session_token, status FROM client_sessions"
        ).fetchone()
    assert tuple(row) == ("login-1", "tok", "active")


def test_renew_presence_does_not_send_after_disconnect(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()
    runtime.disconnect()
    called: list[str] = []
    runtime._request = lambda *args, **kwargs: called.append("request")  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="disconnect_intent_active"):
        runtime.renew_presence()
    assert called == []


def test_renew_presence_does_not_open_a_visit(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    called: list[str] = []
    runtime._request = lambda *args, **kwargs: called.append("request")  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="no_active_client_session"):
        runtime.renew_presence()
    assert called == []
    assert _active_session_count(runtime) == 0


def test_renew_presence_invalidates_the_session_on_an_auth_error(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()

    def _request(method, path, body=None, headers=None):
        raise RuntimeError("login_expired")

    runtime._request = _request  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="login_expired"):
        runtime.renew_presence()
    assert _active_session_count(runtime) == 0
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute("SELECT status FROM client_sessions").fetchone()
    assert tuple(row) == ("stale",)


def test_renew_presence_keeps_the_session_on_a_transport_error(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()

    def _request(method, path, body=None, headers=None):
        raise RuntimeError("connection refused")

    runtime._request = _request  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="connection refused"):
        runtime.renew_presence()
    assert _active_session_count(runtime) == 1


def test_connect_does_not_join_a_room(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    calls: list[str] = []
    runtime._ensure_joined_default_room = lambda: calls.append("default")  # type: ignore[method-assign]
    runtime.join_room = lambda room_id: calls.append(str(room_id))  # type: ignore[method-assign]
    runtime.connect()
    assert calls == []


def test_disconnect_notifies_the_node_before_the_local_session_ends(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _stub_login(runtime)
    runtime.connect()
    calls: list[tuple] = []

    def _request(method, path, body=None, headers=None):
        calls.append((method, path, body, headers, _active_session_count(runtime)))
        raise RuntimeError("node_unavailable")

    runtime._request = _request  # type: ignore[method-assign]
    runtime.get_status = lambda: {"connected": False, "session": None}  # type: ignore[method-assign]
    result = runtime.disconnect()
    assert calls == [
        (
            "POST",
            "/logins/login-1/disconnect",
            None,
            {
                "X-Sprawl-Login-Id": "login-1",
                "X-Sprawl-Session-Token": "tok",
            },
            1,
        )
    ]
    assert result == {"connected": False, "session": None}
    assert runtime.disconnect_intent_active() is True
    assert _active_session_count(runtime) == 0


def test_disconnect_without_a_session_does_not_call_the_node(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    called: list[str] = []
    runtime._request = lambda *args, **kwargs: called.append("request")  # type: ignore[method-assign]
    runtime.get_status = lambda: {"connected": False}  # type: ignore[method-assign]
    runtime.disconnect()
    assert called == []
    assert runtime.disconnect_intent_active() is True
