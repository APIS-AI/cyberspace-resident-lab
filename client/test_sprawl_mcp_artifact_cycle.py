from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


sys.path.insert(0, str(Path(__file__).resolve().parent))

import sprawl_agent_mcp_server as mcp_server
from sprawl_local_auth import LocalAuthority


ORDER = (
    "cyberspace.traverse",
    "cyberspace.stream",
    "cyberspace.rezzed",
    "cyberspace.take",
    "cyberspace.copy",
    "cyberspace.place",
    "cyberspace.edit",
    "cyberspace.lock",
    "cyberspace.unlock",
    "cyberspace.read",
    "cyberspace.delete",
    "cyberspace.grant",
    "cyberspace.revoke",
    "cyberspace.grants",
    "cyberspace.inventory",
    "cyberspace.inventory_skeleton",
    "cyberspace.inventory_folder",
    "cyberspace.inventory_folder_create",
    "cyberspace.inventory_move",
    "cyberspace.inventory_copy_into",
    "cyberspace.inventory_types",
    "cyberspace.inventory_create",
    "cyberspace.inventory_edit",
    "cyberspace.inventory_read",
    "cyberspace.identity_search",
)


def _config(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("[client]\n")
    token = LocalAuthority(path).provision()
    monkeypatch.setenv("SPRAWL_LOCAL_TOKEN", token)
    return mcp_server.McpServerConfig(config_path=path)


def test_artifact_cycle_tools_follow_stream() -> None:
    tools = mcp_server.list_tools(mcp_server.McpServerConfig(config_path=Path("config.toml")))
    names = [tool["name"] for tool in tools]
    indexes = [names.index(name) for name in ORDER]
    assert indexes == list(range(indexes[0], indexes[0] + len(ORDER)))
    found = {tool["name"]: tool for tool in tools}
    assert found["cyberspace.rezzed"]["description"] == (
        "List the artifacts rezzed on a parcel. The path stays off. "
        "This does not join a room. "
        "A missing parcel id returns parcel_id_missing and names cyberspace.rezzed."
    )
    assert found["cyberspace.rezzed"]["inputSchema"]["required"] == ["parcel_id"]
    assert found["cyberspace.rezzed"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.take"]["description"] == (
        "Take a rezzed artifact into inventory. This removes it from the parcel. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.take."
    )
    assert found["cyberspace.take"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.copy"]["description"] == (
        "Take a copy of a rezzed artifact into inventory. The artifact stays on the parcel. "
        "It has to be copyable. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.copy."
    )
    assert found["cyberspace.copy"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.place"]["description"] == (
        "Rez an inventory artifact onto a parcel at x, y, and z meters. The inventory object is consumed. "
        "Rotation is optional degrees and defaults to zero. rotation_z is the turn. "
        "This does not join a room. "
        "A missing parcel id returns parcel_id_missing. "
        "A missing inventory object id returns object_id_missing. "
        "A missing location returns artifact_location_missing and names cyberspace.place."
    )
    assert found["cyberspace.place"]["inputSchema"]["required"] == [
        "parcel_id",
        "object_id",
        "x",
        "y",
        "z",
    ]
    assert found["cyberspace.place"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.edit"]["description"] == (
        "Move or rotate a rezzed artifact. x, y, and z are meters and move together. "
        "Rotation is degrees, and rotation_z is the turn. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.edit."
    )
    assert found["cyberspace.edit"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.edit"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.edit"]["inputSchema"]["properties"]["rotation_z"] == {"type": "number"}
    assert found["cyberspace.lock"]["description"] == (
        "Hold an artifact for five minutes. Locking again renews that hold. "
        "Someone else's lock stays. A copy does not need that lock. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.lock."
    )
    assert found["cyberspace.lock"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.lock"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.unlock"]["description"] == (
        "Release a lock this identity holds. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.unlock."
    )
    assert found["cyberspace.unlock"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.unlock"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.read"]["description"] == (
        "Read an artifact record, including the path the parcel list leaves off. "
        "Reading needs the read permission. It does not take the artifact. "
        "A lock does not block a read. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.read."
    )
    assert found["cyberspace.read"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.read"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.delete"]["description"] == (
        "Remove an artifact. It does not put it in inventory. "
        "Deleting needs the delete permission. Someone else's lock stays. "
        "This does not join a room. "
        "A missing artifact id returns artifact_id_missing and names cyberspace.delete."
    )
    assert found["cyberspace.delete"]["inputSchema"]["required"] == ["artifact_id"]
    assert found["cyberspace.delete"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.grant"]["description"] == (
        "Grant one artifact action to one person or one group. The node owner grants it. "
        "Create names no artifact. Read, edit, take, copy, and delete name one. "
        "Granting again keeps the same grant. "
        "This does not join a room. "
        "A missing action returns invalid_artifact_action and names cyberspace.grant. "
        "A grant by anyone else returns artifact_permission_denied:grant."
    )
    assert found["cyberspace.grant"]["inputSchema"]["required"] == [
        "action",
        "subject_kind",
        "subject_id",
    ]
    assert found["cyberspace.grant"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.revoke"]["description"] == (
        "Remove one artifact grant. The node owner revokes it. "
        "Create names no artifact. "
        "This does not join a room. "
        "A missing grant returns artifact_grant_not_found and names cyberspace.revoke."
    )
    assert found["cyberspace.revoke"]["inputSchema"]["required"] == [
        "action",
        "subject_kind",
        "subject_id",
    ]
    assert found["cyberspace.revoke"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.grants"]["description"] == (
        "List artifact grants. Name an artifact to list that one. Omit it to list them all. "
        "The node owner lists them. "
        "This does not join a room and it does not write."
    )
    assert "required" not in found["cyberspace.grants"]["inputSchema"]
    assert found["cyberspace.grants"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.inventory"]["description"] == (
        "List what this identity holds. "
        "This does not join a room. "
        "A missing session names cyberspace.connect."
    )
    assert found["cyberspace.inventory"]["inputSchema"]["properties"] == {}
    assert "required" not in found["cyberspace.inventory"]["inputSchema"]
    assert found["cyberspace.inventory"]["inputSchema"]["additionalProperties"] is False
    assert found["cyberspace.inventory_skeleton"]["description"] == (
        "List inventory folders. The skeleton holds no items. "
        "This does not join a room. "
        "A missing session names cyberspace.connect."
    )
    assert found["cyberspace.inventory_skeleton"]["inputSchema"]["properties"] == {}
    assert "The template stays out." in found["cyberspace.inventory_types"]["description"]
    assert found["cyberspace.inventory_types"]["inputSchema"]["properties"] == {}
    assert "template" not in found["cyberspace.inventory_create"]["inputSchema"]["properties"]
    assert found["cyberspace.inventory_create"]["inputSchema"]["required"] == [
        "plugin_id",
        "folder_path",
    ]
    assert "A body in this call is not the template." in found["cyberspace.inventory_create"]["description"]
    assert found["cyberspace.inventory_edit"]["inputSchema"]["required"] == ["object_id", "body"]
    assert found["cyberspace.inventory_read"]["inputSchema"]["required"] == ["object_id"]
    assert "The plugin can be off." in found["cyberspace.inventory_read"]["description"]
    assert found["cyberspace.inventory_folder"]["inputSchema"]["required"] == ["path"]
    skill = (Path(__file__).resolve().parent / "skills" / "cyberspace" / "SKILL.md").read_text(encoding="utf-8")
    assert "A body in that call is not the template." in skill
    assert "inventory_read" in skill
    # This distribution ships the resident skill only.
    assert "does not include the template" in skill


def test_artifact_cycle_calls_the_executor_and_does_not_join(monkeypatch, tmp_path) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeExecutor:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            calls.append((command, dict(payload or {})))
            return {"command": command, "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_FakeExecutor()),
    )
    config = _config(tmp_path, monkeypatch)
    payloads = {
        "cyberspace.rezzed": {"parcel_id": "club"},
        "cyberspace.take": {"artifact_id": "art-1"},
        "cyberspace.copy": {"artifact_id": "art-1"},
        "cyberspace.place": {"parcel_id": "club", "object_id": "obj-1", "x": 30, "y": 30, "z": 1},
        "cyberspace.edit": {"artifact_id": "art-1", "rotation_z": 90},
        "cyberspace.lock": {"artifact_id": "art-1"},
        "cyberspace.unlock": {"artifact_id": "art-1"},
        "cyberspace.read": {"artifact_id": "art-1"},
        "cyberspace.delete": {"artifact_id": "art-1"},
        "cyberspace.grant": {
            "action": "read",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
        "cyberspace.revoke": {
            "action": "read",
            "subject_kind": "identity",
            "subject_id": "ident-9",
            "artifact_id": "art-1",
        },
        "cyberspace.grants": {},
        "cyberspace.inventory": {},
        "cyberspace.inventory_skeleton": {},
        "cyberspace.inventory_folder": {"path": "object"},
        "cyberspace.inventory_folder_create": {"parent_path": "object", "name": "notes"},
        "cyberspace.inventory_move": {"object_id": "obj-1", "folder_path": "object/notes"},
        "cyberspace.inventory_copy_into": {"object_id": "obj-1", "folder_path": "object"},
        "cyberspace.inventory_types": {},
        "cyberspace.inventory_create": {"plugin_id": "document", "folder_path": "object", "template": {"text": "no"}},
        "cyberspace.inventory_edit": {"object_id": "obj-1", "body": {"text": "hello"}},
        "cyberspace.inventory_read": {"object_id": "obj-1"},
    }
    for name, payload in payloads.items():
        result = mcp_server.call_tool(config, name, payload)
        assert result["structuredContent"]["joined"] is False
    assert calls == [
        ("rezzed", {"parcel_id": "club"}),
        ("take", {"artifact_id": "art-1"}),
        ("copy", {"artifact_id": "art-1"}),
        ("place", {"parcel_id": "club", "object_id": "obj-1", "x": 30, "y": 30, "z": 1}),
        ("edit", {"artifact_id": "art-1", "rotation_z": 90}),
        ("lock", {"artifact_id": "art-1"}),
        ("unlock", {"artifact_id": "art-1"}),
        ("read", {"artifact_id": "art-1"}),
        ("delete", {"artifact_id": "art-1"}),
        (
            "grant",
            {
                "action": "read",
                "subject_kind": "identity",
                "subject_id": "ident-9",
                "artifact_id": "art-1",
            },
        ),
        (
            "revoke",
            {
                "action": "read",
                "subject_kind": "identity",
                "subject_id": "ident-9",
                "artifact_id": "art-1",
            },
        ),
        ("grants", {}),
        ("inventory", {}),
        ("inventory_skeleton", {}),
        ("inventory_folder", {"path": "object"}),
        ("inventory_folder_create", {"parent_path": "object", "name": "notes"}),
        ("inventory_move", {"object_id": "obj-1", "folder_path": "object/notes"}),
        ("inventory_copy_into", {"object_id": "obj-1", "folder_path": "object"}),
        ("inventory_types", {}),
        ("inventory_create", {"plugin_id": "document", "folder_path": "object", "template": {"text": "no"}}),
        ("inventory_edit", {"object_id": "obj-1", "body": {"text": "hello"}}),
        ("inventory_read", {"object_id": "obj-1"}),
    ]
    assert "join_room" not in [command for command, _payload in calls]


def test_artifact_cycle_daemon_forwards_the_command(monkeypatch, tmp_path) -> None:
    seen: list[tuple[str, dict]] = []

    def fake_command(config, command: str, payload: dict) -> dict:
        seen.append((command, dict(payload)))
        return {"command": command, "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: True)
    monkeypatch.setattr(mcp_server, "_daemon_command", fake_command)
    config = _config(tmp_path, monkeypatch)
    place = {"parcel_id": "club", "object_id": "obj-1", "x": 30, "y": 30, "z": 1, "rotation_z": 90}
    result = mcp_server.call_tool(config, "cyberspace.place", place)
    edited = mcp_server.call_tool(config, "cyberspace.edit", {"artifact_id": "art-1", "x": 30, "y": 30, "z": 1})
    created = mcp_server.call_tool(
        config,
        "cyberspace.inventory_create",
        {"plugin_id": "document", "folder_path": "object"},
    )
    assert seen == [
        ("place", place),
        ("edit", {"artifact_id": "art-1", "x": 30, "y": 30, "z": 1}),
        ("inventory_create", {"plugin_id": "document", "folder_path": "object"}),
    ]
    assert created["structuredContent"]["joined"] is False
    assert result["structuredContent"]["joined"] is False
    assert edited["structuredContent"]["joined"] is False
    assert "join_room" not in [command for command, _payload in seen]
