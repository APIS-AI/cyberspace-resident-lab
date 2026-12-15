from __future__ import annotations

import sqlite3

from sprawl_light_client_runtime import SprawlLightClientRuntime


def _runtime(tmp_path):
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        "\n".join(
            [
                "[client]",
                'display_name = "Explorer"',
                'identity_kind = "agent"',
                "",
                "[node]",
                'endpoint = "http://127.0.0.1:9001"',
                "",
                "[registry]",
                'endpoint = "http://127.0.0.1:9002"',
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


def _membership_state(runtime, room_id, participant_id):
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute(
            """
            SELECT membership_state
            FROM room_memberships
            WHERE room_id = ? AND participant_id = ?
            """,
            (room_id, participant_id),
        ).fetchone()
    assert row is not None
    return row[0]


SESSION = {"participant_id": "part-1", "identity_id": "id-1", "display_name": "Explorer"}


def test_landed_room_leaves_source_and_becomes_current(tmp_path):
    runtime = _runtime(tmp_path)
    runtime._note_joined_room(SESSION, "room-a")
    runtime._note_landed_room(SESSION, "room-b", "room-a")
    assert runtime._local_current_room(SESSION)[0] == "room-b"
    assert _membership_state(runtime, "room-a", "part-1") == "left"
    assert _membership_state(runtime, "room-b", "part-1") == "joined"


def test_landed_room_same_source_does_not_mark_left(tmp_path):
    runtime = _runtime(tmp_path)
    runtime._note_joined_room(SESSION, "room-a")
    runtime._note_landed_room(SESSION, "room-a", "room-a")
    assert runtime._local_current_room(SESSION)[0] == "room-a"
    assert _membership_state(runtime, "room-a", "part-1") == "joined"


def test_blank_destination_does_not_change_current_room(tmp_path):
    runtime = _runtime(tmp_path)
    runtime._note_joined_room(SESSION, "room-a")
    runtime._note_landed_room(SESSION, "", "room-b")
    assert runtime._local_current_room(SESSION)[0] == "room-a"
    assert _membership_state(runtime, "room-a", "part-1") == "joined"
