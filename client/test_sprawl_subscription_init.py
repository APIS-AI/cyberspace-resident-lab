from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from sprawl_light_client_runtime import SprawlLightClientRuntime
from sprawl_subscription_init import initialize_subscriptions, marker_set


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE subscriptions (
            feature_channel TEXT PRIMARY KEY,
            enabled INTEGER NOT NULL DEFAULT 0,
            mode TEXT NOT NULL DEFAULT 'default',
            source TEXT NOT NULL DEFAULT 'core',
            updated_at TEXT NOT NULL
        )
        """
    )
    return conn


def _channels(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT feature_channel FROM subscriptions ORDER BY feature_channel"
    ).fetchall()
    return [str(row[0]) for row in rows]


def test_first_write_applies_defaults_and_a_second_call_does_not() -> None:
    conn = _conn()
    defaults = [("room_messages", True, "default", "default"), ("requests", False, "monitor", "default")]
    assert initialize_subscriptions(conn, defaults, now="t1") == "applied"
    assert marker_set(conn) is True
    assert _channels(conn) == ["requests", "room_messages"]
    conn.execute("DELETE FROM subscriptions")
    conn.commit()
    assert initialize_subscriptions(conn, defaults, now="t2") == "already"
    assert _channels(conn) == []


def test_an_existing_row_is_marked_without_filling_the_rest() -> None:
    conn = _conn()
    conn.execute(
        """
        INSERT INTO subscriptions (feature_channel, enabled, mode, source, updated_at)
        VALUES ('room_messages', 0, 'monitor', 'user', 't0')
        """
    )
    conn.commit()
    defaults = [("room_messages", True, "default", "default"), ("requests", True, "default", "default")]
    assert initialize_subscriptions(conn, defaults, now="t1") == "migrated"
    assert _channels(conn) == ["room_messages"]
    enabled = conn.execute(
        "SELECT enabled, mode FROM subscriptions WHERE feature_channel = 'room_messages'"
    ).fetchone()
    assert (int(enabled[0]), str(enabled[1])) == (0, "monitor")
    assert initialize_subscriptions(conn, defaults, now="t2") == "already"


def test_empty_defaults_wait_until_there_is_something_to_write() -> None:
    conn = _conn()
    assert initialize_subscriptions(conn, [], now="t1") == "waiting"
    assert marker_set(conn) is False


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


def test_runtime_marker_survives_a_cleared_set_and_a_later_manifest(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    assert runtime.initialize_subscription_defaults(
        {
            "room_messages": {"enabled": True, "mode": "default"},
            "requests": {"enabled": False, "mode": "default"},
        }
    ) == "applied"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute("DELETE FROM subscriptions")
        conn.commit()
    assert runtime.initialize_subscription_defaults(
        {"room_messages": {"enabled": True, "mode": "default"}}
    ) == "already"
    runtime._save_manifest(
        {
            "node": {"display_name": "n"},
            "plugins": [],
            "features": [
                {
                    "feature_channel": "room_messages",
                    "default_subscribed": True,
                    "source": "core",
                },
                {
                    "feature_channel": "voice_chat",
                    "default_subscribed": True,
                    "source": "core",
                },
            ],
        }
    )
    listed = {item["feature_channel"]: item for item in runtime.list_subscriptions()}
    assert listed["room_messages"]["enabled"] is False
    assert listed["voice_chat"]["enabled"] is False
    with sqlite3.connect(runtime.paths.state_db) as conn:
        count = conn.execute("SELECT COUNT(*) FROM subscriptions").fetchone()
    assert int(count[0]) == 0
    runtime.close()


def test_a_profile_with_a_session_does_not_receive_defaults(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    stamp = "2026-10-07T00:00:00+00:00"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO client_sessions (
                local_session_id, node_url, identity_id, login_id, session_token,
                participant_id, display_name, identity_kind, status, connected_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
            """,
            (
                "local-1",
                "http://127.0.0.1:9",
                "id-1",
                "login-1",
                "token-1",
                "participant-1",
                "Contract Probe",
                "agent",
                stamp,
                stamp,
            ),
        )
        conn.commit()
    assert runtime.initialize_subscription_defaults(
        {"room_messages": {"enabled": True, "mode": "default"}}
    ) == "migrated"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        count = conn.execute("SELECT COUNT(*) FROM subscriptions").fetchone()
    assert int(count[0]) == 0
    runtime.close()


def test_an_agent_holds_old_position_lines_until_positions_is_on(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    stamp = "2026-12-07T00:22:10+00:00"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO client_sessions (
                local_session_id, node_url, identity_id, login_id, session_token,
                participant_id, display_name, identity_kind, status, connected_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'agent', 'active', ?, ?)
            """,
            (
                "local-1", "http://127.0.0.1:9", "id-1", "login-1", "token-1",
                "participant-1", "Contract Probe", stamp, stamp,
            ),
        )
        conn.execute(
            """
            INSERT INTO subscriptions (feature_channel, enabled, mode, source, updated_at)
            VALUES ('room_messages', 1, 'monitor', 'default', ?)
            """,
            (stamp,),
        )
        conn.commit()
    position = {
        "message_id": "move-1",
        "message_kind": "topology",
        "sender_participant_id": "system",
        "sender_identity_id": "system",
        "timestamp": stamp,
        "body": json.dumps({"event_kind": "participant.position_changed", "payload": {}}),
    }
    said = {
        "message_id": "said-1",
        "message_kind": "chat",
        "sender_participant_id": "someone",
        "sender_identity_id": "someone",
        "timestamp": stamp,
        "body": "hello",
    }
    runtime._ensure_room_event_visibility = lambda room_id: {"room_id": room_id}
    runtime._invoke_node_action = lambda action, payload=None, **kwargs: {
        "room.participants": {"items": []},
        "room.messages": {"items": [position, said]},
    }[action]
    added = runtime.sync_room("room-1")
    assert added["messages"] == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.row_factory = sqlite3.Row
        rows = {
            str(row["source_id"]): row["consumed_at"]
            for row in conn.execute("SELECT source_id, consumed_at FROM inbox_events")
        }
    assert rows["move-1"] is not None
    assert rows["said-1"] is None
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO subscriptions (feature_channel, enabled, mode, source, updated_at)
            VALUES ('positions', 1, 'default', 'user', ?)
            """,
            (stamp,),
        )
        conn.commit()
    later = dict(position)
    later["message_id"] = "move-2"
    runtime._invoke_node_action = lambda action, payload=None, **kwargs: {
        "room.participants": {"items": []},
        "room.messages": {"items": [later]},
    }[action]
    assert runtime.sync_room("room-1")["messages"] == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        consumed = conn.execute(
            "SELECT consumed_at FROM inbox_events WHERE source_id = 'move-2'"
        ).fetchone()
    assert consumed[0] is None
    runtime.close()


def test_home_channels_fill_unless_the_profile_turned_one_off(tmp_path: Path) -> None:
    from sprawl_agent_client_api import DEFAULT_AGENT_SUBSCRIPTION_STATE

    runtime = _runtime(tmp_path)
    runtime._save_manifest(
        {
            "node": {"display_name": "n"},
            "plugins": [],
            "features": [
                {
                    "feature_channel": "room_messages",
                    "default_subscribed": False,
                    "source": "core",
                },
                {
                    "feature_channel": "room_presence",
                    "default_subscribed": True,
                    "source": "core",
                },
                {
                    "feature_channel": "requests",
                    "default_subscribed": True,
                    "source": "core",
                },
                {
                    "feature_channel": "identity_presentation",
                    "default_subscribed": False,
                    "source": "core",
                },
            ],
        }
    )
    assert runtime.ensure_agent_home_subscriptions(DEFAULT_AGENT_SUBSCRIPTION_STATE) == "updated"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.row_factory = sqlite3.Row
        rows = {
            str(row["feature_channel"]): row
            for row in conn.execute(
                "SELECT feature_channel, enabled, mode, source FROM subscriptions"
            )
        }
    assert not rows["room_presence"]["enabled"]
    assert rows["room_presence"]["mode"] == "default"
    runtime.set_subscription(feature_channel="room_presence", enabled=True, mode="monitor")
    assert runtime.ensure_agent_home_subscriptions(DEFAULT_AGENT_SUBSCRIPTION_STATE) == "kept"
    presence = next(r for r in runtime.list_subscriptions() if r["feature_channel"] == "room_presence")
    assert presence["enabled"] and presence["mode"] == "monitor"
    for name in ("room_messages", "requests"):
        assert int(rows[name]["enabled"]) == 1
        assert str(rows[name]["mode"]) == "monitor"
        assert str(rows[name]["source"]) == "default"
    identity = rows.get("identity_presentation")
    if identity is not None:
        assert int(identity["enabled"]) == 0
    runtime.set_subscription(feature_channel="room_messages", enabled=False, mode="default")
    assert runtime.ensure_agent_home_subscriptions(DEFAULT_AGENT_SUBSCRIPTION_STATE) == "kept"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            "SELECT enabled, source FROM subscriptions WHERE feature_channel = 'room_messages'"
        ).fetchone()
    assert int(row[0]) == 0
    assert str(row[1]) == "user"
    runtime.close()
