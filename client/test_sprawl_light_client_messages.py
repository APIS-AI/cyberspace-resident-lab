from __future__ import annotations

import json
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


def _insert(runtime, message_id: str, *, sender: str = "other") -> None:
    payload = {
        "message_id": message_id,
        "sender_participant_id": sender,
        "body": message_id,
        "timestamp": "2026-09-26T12:00:00Z",
    }
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO local_room_messages (
                room_id, message_id, message_created_at, payload_json, synced_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                "room-1",
                message_id,
                "2026-09-26T12:00:00Z",
                json.dumps(payload),
                "2026-09-26T12:00:02Z" if message_id == "msg-a" else "2026-09-26T12:00:01Z",
            ),
        )
        conn.commit()


def test_a_join_becomes_the_local_current_room(tmp_path):
    runtime = _runtime(tmp_path)
    session = {"participant_id": "part-1", "identity_id": "id-1", "display_name": "Explorer"}
    runtime._note_joined_room(session, "room-public")
    assert runtime._local_current_room(session)[0] == "room-public"
    runtime._note_joined_room(session, "room-next")
    assert runtime._local_current_room(session)[0] == "room-next"


def test_local_room_messages_keep_equal_timestamp_sibling(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-b")
    _insert(runtime, "msg-a")

    assert [item["message_id"] for item in runtime.list_room_messages("room-1")] == ["msg-a", "msg-b"]
    assert [item["message_id"] for item in runtime.list_room_messages("room-1", limit=1)] == ["msg-b"]
    assert [item["message_id"] for item in runtime.list_room_messages("room-1", limit=2)] == [
        "msg-a",
        "msg-b",
    ]
    followed = runtime.list_room_messages("room-1", after_message_id="msg-a")
    assert [item["message_id"] for item in followed] == ["msg-b"]
    again = runtime.list_room_messages("room-1", after_message_id="msg-a")
    assert [item["message_id"] for item in again] == ["msg-b"]
    assert runtime.list_room_messages("room-1", since="2026-09-26T12:00:00Z") == []


def test_after_message_id_returns_the_next_page(tmp_path):
    runtime = _runtime(tmp_path)
    for message_id in ("msg-1", "msg-2", "msg-3", "msg-4", "msg-5"):
        _insert(runtime, message_id)

    assert [item["message_id"] for item in runtime.list_room_messages("room-1", limit=2)] == [
        "msg-4",
        "msg-5",
    ]
    page = runtime.list_room_messages("room-1", after_message_id="msg-1", limit=2)
    assert [item["message_id"] for item in page] == ["msg-2", "msg-3"]
    again = runtime.list_room_messages("room-1", after_message_id="msg-1", limit=2)
    assert [item["message_id"] for item in again] == ["msg-2", "msg-3"]


def test_local_room_messages_after_own_keeps_same_timestamp_sibling(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-a", sender="self")
    _insert(runtime, "msg-b", sender="other")
    items = runtime.list_room_messages("room-1", after_own_participant_id="self")
    assert [item["message_id"] for item in items] == ["msg-a", "msg-b"]


def test_a_missing_cursor_is_invalid_and_another_room_mismatches(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-a")
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            UPDATE local_room_messages
            SET room_id = 'room-other'
            WHERE message_id = 'msg-a'
            """
        )
        conn.commit()
    try:
        runtime.list_room_messages("room-1", after_message_id="missing")
    except RuntimeError as exc:
        assert str(exc) == "invalid_cursor"
    else:
        raise AssertionError("missing cursor was accepted")
    try:
        runtime.list_room_messages("room-1", after_message_id="msg-a")
    except RuntimeError as exc:
        assert str(exc) == "cursor_scope_mismatch"
    else:
        raise AssertionError("other room cursor was accepted")
    runtime.close()


def test_pending_counts_do_not_clean_the_inbox(tmp_path):
    runtime = _runtime(tmp_path)
    runtime._active_session = lambda: None
    old = "2020-01-01T00:00:00+00:00"
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO inbox_events (
                event_id, room_id, event_kind, source_id, payload_json, created_at
            ) VALUES ('evt-old', 'room-1', 'room_message', 'msg-old', '{}', ?)
            """,
            (old,),
        )
        conn.commit()
    counts = runtime.get_pending_counts()
    assert counts["pending_total"] == 1
    with sqlite3.connect(runtime.paths.state_db) as conn:
        row = conn.execute("SELECT consumed_at FROM inbox_events WHERE event_id = 'evt-old'").fetchone()
    assert row[0] is None
    runtime.close()


def test_listing_direct_messages_drops_the_local_pairing(tmp_path):
    runtime = _runtime(tmp_path)
    pairing = {
        "message_id": "dm-1",
        "sender_participant_id": "eng-1",
        "recipient_participant_id": "reader-1",
        "body": "quiet-room-note",
        "timestamp": "2026-09-26T12:00:00Z",
    }
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute(
            """
            INSERT INTO local_direct_messages (
                room_id, message_id, message_created_at, payload_json, synced_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            ("room-1", "dm-1", "2026-09-26T12:00:00Z", json.dumps(pairing), "2026-09-26T12:00:01Z"),
        )
        conn.execute(
            """
            INSERT INTO inbox_events (
                event_id, room_id, event_kind, source_id, payload_json, created_at
            ) VALUES (?, ?, 'direct_message', ?, ?, ?)
            """,
            ("dm:dm-1", "room-1", "dm-1", json.dumps(pairing), "2026-09-26T12:00:01Z"),
        )
        conn.execute(
            """
            INSERT INTO outbox_events (
                event_id, action, payload_json, status, created_at
            ) VALUES (?, 'direct_message', ?, 'completed', ?)
            """,
            ("out-1", json.dumps(pairing), "2026-09-26T12:00:01Z"),
        )
        conn.commit()

    assert runtime.list_room_direct_messages("room-1") == []
    with sqlite3.connect(runtime.paths.state_db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM local_direct_messages").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM inbox_events WHERE event_kind = 'direct_message'"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM outbox_events WHERE action = 'direct_message'"
        ).fetchone()[0] == 0
        assert conn.execute("SELECT payload_json FROM local_direct_messages").fetchall() == []


def test_start_at_now_is_a_fixed_boundary_and_a_dropped_row_expires(tmp_path):
    runtime = _runtime(tmp_path)
    opened = runtime.page_local_room_messages("room-1", start_at_now=True)
    assert opened == {
        "items": [],
        "next_cursor": {"timestamp": "", "message_id": "", "boundary": "now"},
        "has_more": False,
    }
    held = runtime.page_local_room_messages("room-1", after_cursor=opened["next_cursor"])
    assert held["items"] == []
    assert held["next_cursor"] == opened["next_cursor"]
    _insert(runtime, "msg-a")
    visible = runtime.page_local_room_messages("room-1", after_cursor=opened["next_cursor"])
    assert [item["message_id"] for item in visible["items"]] == ["msg-a"]
    skipped = runtime.page_local_room_messages("room-1", start_at_now=True)
    assert skipped["items"] == []
    assert skipped["next_cursor"]["message_id"] == "msg-a"
    assert runtime.page_local_room_messages("room-1", after_cursor=skipped["next_cursor"])["items"] == []
    _insert(runtime, "msg-b")
    with sqlite3.connect(runtime.paths.state_db) as conn:
        conn.execute("DELETE FROM local_room_messages WHERE message_id = 'msg-a'")
        conn.commit()
    try:
        runtime.page_local_room_messages(
            "room-1",
            after_cursor={"timestamp": "2026-09-26T12:00:00Z", "message_id": "msg-a"},
        )
    except RuntimeError as exc:
        assert str(exc) == "cursor_expired"
        assert exc.resynchronize == "start_at_now"
        assert exc.retention_boundary == {
            "timestamp": "2026-09-26T12:00:00Z",
            "message_id": "msg-b",
        }
    else:
        raise AssertionError("dropped cursor was resumed")
    runtime.close()


def test_sync_reads_again_when_the_stored_message_cursor_is_gone(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-old")
    seen = []

    def invoke(action_id, *, payload=None, session=None):
        seen.append((action_id, dict(payload or {})))
        if action_id == "room.messages" and payload and payload.get("after_message_id"):
            raise RuntimeError(
                '{"detail":{"code":"cursor_expired","resynchronize":"start_at_now",'
                '"retention_boundary":{"timestamp":"2026-10-16T13:53:54+00:00","message_id":"kept"}}}'
            )
        if action_id == "room.messages":
            return {"items": [{"message_id": "kept", "body": "hi"}]}
        raise AssertionError(action_id)

    runtime._invoke_node_action = invoke
    assert runtime._pull_room_messages_for_sync("room-1") == [{"message_id": "kept", "body": "hi"}]
    assert seen[0][1]["after_message_id"] == "msg-old"
    assert seen[1][1] == {"room_id": "room-1"}
    runtime.close()


def test_sync_keeps_a_message_error_that_is_not_an_expired_cursor(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-old")

    def invoke(action_id, *, payload=None, session=None):
        raise RuntimeError("authentication_required")

    runtime._invoke_node_action = invoke
    try:
        runtime._pull_room_messages_for_sync("room-1")
    except RuntimeError as exc:
        assert str(exc) == "authentication_required"
    else:
        raise AssertionError("expected authentication_required")
    runtime.close()


def test_sender_name_refresh_preserves_message_and_read_state(tmp_path):
    runtime = _runtime(tmp_path)
    _insert(runtime, "msg-a")
    _insert(runtime, "msg-b")
    runtime._ensure_room_event_visibility = lambda room: None
    with sqlite3.connect(runtime.paths.state_db) as db:
        db.execute("""UPDATE local_room_messages SET payload_json =
                   json_set(payload_json, '$.sender_identity_id','reader', '$.sender_display_name','Original')""")
        db.execute("""INSERT INTO inbox_events(event_id,room_id,event_kind,source_id,payload_json,created_at,consumed_at)
                      SELECT message_id,room_id,'room_message',message_id,payload_json,synced_at,'read'
                      FROM local_room_messages""")
    def page(action, payload):
        assert action == "room.messages" and payload == {"room_id": "room-1", "limit": 60}
        return {"items": [dict(message_id=mid, sender_identity_id=uid, message_kind="chat",
                               body="changed", sender_display_name="👑 Reader APIS")
                          for mid, uid in [("msg-a", "reader"), ("msg-b", "someone-else")]]}
    runtime._invoke_node_action = page
    assert runtime.refresh_room_sender_names("room-1") == 1
    assert runtime.refresh_room_sender_names("room-1") == 0
    with sqlite3.connect(runtime.paths.state_db) as db:
        assert db.execute("""SELECT json_extract(payload_json,'$.sender_display_name'),
            json_extract(payload_json,'$.body'),consumed_at FROM inbox_events ORDER BY source_id""").fetchall() == [
            ("👑 Reader APIS", "msg-a", "read"), ("Original", "msg-b", "read")]
