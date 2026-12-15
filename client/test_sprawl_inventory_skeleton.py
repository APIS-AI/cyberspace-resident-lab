from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
from sprawl_light_client_runtime import SprawlLightClientRuntime
from sprawl_local_auth import RESIDENT_COMMANDS


OBJECT = {
    "name": "object",
    "path": "object",
    "parent_path": "",
    "system": True,
    "item_count": 0,
}

NOTES = {
    "name": "notes",
    "path": "object/notes",
    "parent_path": "object",
    "system": False,
    "item_count": 0,
}

LAMP = {
    "object_id": "obj-1",
    "display_name": "Lamp",
    "object_kind": "artifact",
    "copyable": False,
    "folder_path": "object",
}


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


def _session(runtime: SprawlLightClientRuntime) -> None:
    stamp = "2026-10-25T00:00:00+00:00"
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
                "Ada",
                "agent",
                stamp,
                stamp,
            ),
        )
    runtime._require_session = lambda: {  # type: ignore[method-assign]
        "identity_id": "id-1",
        "participant_id": "participant-1",
        "login_id": "login-1",
        "session_token": "token-1",
    }


def _rows(runtime: SprawlLightClientRuntime, sql: str):
    with sqlite3.connect(runtime.paths.state_db) as conn:
        return conn.execute(sql).fetchall()


def _walk(nodes: list[dict]) -> None:
    for node in nodes:
        assert "items" not in node
        _walk(node["children"])


def test_connect_stores_the_skeleton_and_not_the_items(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    calls: list[str] = []

    def _request(method, path, body=None, headers=None):
        calls.append(path)
        if path == "/identities/ensure":
            return {"identity_id": "id-1"}
        if path == "/logins/challenge":
            return {"login_id": "login-1", "challenge": "chal"}
        if path.startswith("/logins/"):
            return {"login_id": "login-1", "session_token": "tok"}
        if path == "/manifest":
            return {"node_id": "node-1"}
        if path == "/inventory/skeleton":
            return {
                "ok": True,
                "folders": [dict(OBJECT, item_count=4)],
                "tree": [dict(OBJECT, item_count=4, children=[])],
            }
        raise AssertionError(path)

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
    runtime._request = _request  # type: ignore[method-assign]
    runtime.join_room = lambda room_id: calls.append(f"join:{room_id}")  # type: ignore[method-assign]
    runtime.connect()
    assert "/inventory/list" not in calls
    assert "/inventory/skeleton" in calls
    assert not any(item.startswith("join:") for item in calls)
    folders = _rows(runtime, "SELECT path, item_count FROM inventory_folders WHERE identity_id = 'id-1'")
    assert folders == [("object", 4)]
    assert _rows(runtime, "SELECT COUNT(*) FROM inventory_items") == [(0,)]
    summary = runtime._contextgate_inventory_summary()
    assert summary["available"] is True
    assert summary["kind"] == "skeleton"
    assert summary["tree"][0]["path"] == "object"
    assert summary["tree"][0]["item_count"] == 4
    _walk(summary["tree"])


def test_a_failed_skeleton_fetch_still_connects_with_object(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)

    def _request(method, path, body=None, headers=None):
        if path == "/identities/ensure":
            return {"identity_id": "id-1"}
        if path == "/logins/challenge":
            return {"login_id": "login-1", "challenge": "chal"}
        if path.startswith("/logins/"):
            return {"login_id": "login-1", "session_token": "tok"}
        if path == "/manifest":
            return {"node_id": "node-1"}
        if path == "/inventory/skeleton":
            raise RuntimeError("down")
        raise AssertionError(path)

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
    runtime._request = _request  # type: ignore[method-assign]
    runtime.connect()
    folders = _rows(runtime, "SELECT path FROM inventory_folders WHERE identity_id = 'id-1'")
    assert folders == [("object",)]
    assert _rows(runtime, "SELECT COUNT(*) FROM inventory_items") == [(0,)]
    summary = runtime._contextgate_inventory_summary()
    assert summary["tree"][0]["path"] == "object"
    _walk(summary["tree"])


def test_a_fetched_folder_is_not_requested_again_until_the_count_changes(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _session(runtime)
    calls: list[str] = []
    counts = {"object": 0}

    def _request(method, path, body=None, headers=None):
        calls.append(path)
        if path == "/inventory/skeleton":
            folder = dict(OBJECT, item_count=counts["object"])
            return {"ok": True, "folders": [folder], "tree": []}
        if path == "/inventory/folder":
            return {"ok": True, "path": "object", "items": [dict(LAMP)]}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]
    runtime.sync_inventory_skeleton()
    first = runtime.inventory_folder(path="object")
    assert first["cached"] is False
    assert first["items"][0]["object_id"] == "obj-1"
    second = runtime.inventory_folder(path="object")
    assert second["cached"] is True
    assert calls.count("/inventory/folder") == 1
    counts["object"] = 1
    runtime.sync_inventory_skeleton()
    third = runtime.inventory_folder(path="object")
    assert third["cached"] is False
    assert calls.count("/inventory/folder") == 2
    assert "/inventory/list" not in calls


def test_create_move_and_copy_do_not_join_or_download_the_dump(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    _session(runtime)
    calls: list[str] = []
    joins: list[str] = []

    def _request(method, path, body=None, headers=None):
        calls.append(path)
        if path == "/inventory/folders":
            return {"ok": True, "folder": dict(NOTES), "folders": [OBJECT, NOTES]}
        if path == "/inventory/skeleton":
            return {"ok": True, "folders": [OBJECT, NOTES], "tree": []}
        if path == "/inventory/move":
            return {"ok": True, "item": {"object_id": body["object_id"], "folder_path": body["folder_path"]}}
        if path == "/inventory/copy_into":
            return {"ok": True, "item": {"object_id": "obj-2", "folder_path": body["folder_path"], "copyable": True}}
        if path == "/inventory/folder":
            return {"ok": True, "path": body["path"], "items": [dict(LAMP)]}
        raise AssertionError(path)

    runtime._request = _request  # type: ignore[method-assign]
    runtime.join_room = lambda room_id: joins.append(str(room_id))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="invalid_folder_name"):
        runtime.create_inventory_folder(parent_path="object", name=" ")
    created = runtime.create_inventory_folder(parent_path="object", name="notes")
    assert created["folder"]["path"] == "object/notes"
    moved = runtime.move_inventory_item(object_id="obj-1", folder_path="object/notes")
    assert moved["item"]["folder_path"] == "object/notes"
    copied = runtime.copy_inventory_into(object_id="obj-1", folder_path="object/notes")
    assert copied["item"]["object_id"] == "obj-2"
    assert "/inventory/list" not in calls
    assert joins == []
    runtime.sync_inventory_skeleton()
    runtime.inventory_folder(path="object")
    expanded = runtime._contextgate_expanded_inventory(["object", "object/missing"])
    assert [item["path"] for item in expanded] == ["object"]
    summary = runtime._contextgate_inventory_summary()
    _walk(summary["tree"])
    assert "items" not in summary


def test_inventory_commands_stay_resident_and_do_not_dump(tmp_path: Path) -> None:
    del tmp_path

    class Runtime:
        def __init__(self) -> None:
            self.calls: list[tuple] = []

        def list_inventory(self):
            self.calls.append(("dump",))
            return {"items": [{"object_id": "all"}]}

        def sync_inventory_skeleton(self):
            self.calls.append(("skeleton",))
            return {"folders": [dict(OBJECT)], "tree": []}

        def inventory_folder(self, *, path):
            self.calls.append(("folder", path))
            return {"path": path, "items": [], "cached": True}

        def create_inventory_folder(self, *, parent_path, name):
            self.calls.append(("create", parent_path, name))
            return {"folder": {"path": f"{parent_path}/{name}"}, "folders": [], "tree": []}

        def move_inventory_item(self, *, object_id, folder_path):
            self.calls.append(("move", object_id, folder_path))
            return {"item": {"object_id": object_id, "folder_path": folder_path}}

        def copy_inventory_into(self, *, object_id, folder_path):
            self.calls.append(("copy", object_id, folder_path))
            if object_id == "locked":
                raise RuntimeError("artifact_not_copyable")
            return {"item": {"object_id": "obj-2"}}

        def inventory_types(self):
            self.calls.append(("types",))
            return {"types": [{"plugin_id": "plugin.document", "name": "Document"}]}

        def create_inventory_item(self, *, plugin_id, folder_path):
            self.calls.append(("create_item", plugin_id, folder_path))
            return {"item": {"object_id": "item-1", "plugin_id": plugin_id, "folder_path": folder_path}}

        def edit_inventory_item(self, *, object_id, body):
            self.calls.append(("edit", object_id, body))
            if "extra" in body:
                raise RuntimeError("editor_field")
            return {"item": {"object_id": object_id}}

    runtime = Runtime()
    executor = SprawlAgentCommandExecutor(runtime)
    for name in (
        "inventory",
        "inventory_skeleton",
        "inventory_folder",
        "inventory_folder_create",
        "inventory_move",
        "inventory_copy_into",
        "inventory_types",
        "inventory_create",
        "inventory_edit",
        "inventory_read",
    ):
        assert name in SprawlAgentCommandExecutor.RESIDENT_COMMANDS
        assert name in RESIDENT_COMMANDS
        assert name not in SprawlAgentCommandExecutor.ADMIN_COMMANDS
    dumped = executor.execute("inventory", {})
    assert dumped["items"][0]["object_id"] == "all"
    opened = executor.execute("inventory_skeleton", {})
    assert opened["folders"][0]["path"] == "object"
    with pytest.raises(ResidentPathError) as missing_name:
        executor.execute("inventory_folder_create", {"parent_path": "object", "name": " "})
    assert missing_name.value.code == "invalid_folder_name"
    assert missing_name.value.hint == "Name the folder."
    executor.execute("inventory_folder", {"path": "object"})
    executor.execute("inventory_move", {"object_id": "obj-1", "folder_path": "object/notes"})
    with pytest.raises(ResidentPathError) as refused:
        executor.execute("inventory_copy_into", {"object_id": "locked", "folder_path": "object"})
    assert refused.value.code == "artifact_not_copyable"
    assert refused.value.hint == "A copy needs the copy permission."
    assert ("dump",) in runtime.calls
    assert ("copy", "locked", "object") in runtime.calls
    assert runtime.calls.count(("dump",)) == 1
    listed = executor.execute("inventory_types", {})
    assert "template" not in listed["types"][0]
    created = executor.execute(
        "inventory_create",
        {"plugin_id": "plugin.document", "folder_path": "object", "template": {"text": "no"}},
    )
    assert created["item"]["object_id"] == "item-1"
    assert ("create_item", "plugin.document", "object") in runtime.calls
    with pytest.raises(ResidentPathError) as missing_type:
        executor.execute("inventory_create", {"folder_path": "object", "template": {}})
    assert missing_type.value.code == "type_missing"
    edited = executor.execute("inventory_edit", {"object_id": "item-1", "body": {"text": "hello"}})
    assert edited["item"]["object_id"] == "item-1"
    assert ("edit", "item-1", {"text": "hello"}) in runtime.calls
    with pytest.raises(ResidentPathError) as extra:
        executor.execute("inventory_edit", {"object_id": "item-1", "body": {"text": "hello", "extra": 1}})
    assert extra.value.code == "editor_field"
    assert extra.value.hint == "That is not a field on this type."
