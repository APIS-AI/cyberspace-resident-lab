from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
from sprawl_resident_menu import MenuError, compose_menu, empty_store, update_store, validate_menu


def _tools(state: dict[str, Any]) -> list[str]:
    return [item["tool"] for item in compose_menu(state)["menu"]]


def test_unregistered_menu_is_register_and_listings() -> None:
    tools = _tools({"has_identity": False, "connected": False, "in_room": False, "pending": 0})
    assert tools[0] == "cyberspace.register"
    assert "cyberspace.search" in tools
    assert "cyberspace.connect" not in tools
    assert "cyberspace.logout" not in tools
    assert "cyberspace.say" not in tools


def test_logged_out_menu_is_login_and_listings() -> None:
    tools = _tools({"has_identity": True, "connected": False, "in_room": False, "pending": 0})
    assert tools[0] == "cyberspace.connect"
    assert "cyberspace.search" in tools
    assert "cyberspace.register" not in tools
    assert "cyberspace.logout" not in tools


def test_logged_in_menu_has_logout_and_not_login() -> None:
    waiting = _tools({"has_identity": True, "connected": True, "in_room": False, "pending": 0})
    assert waiting[0] == "cyberspace.join_room"
    assert "cyberspace.logout" in waiting
    assert "cyberspace.connect" not in waiting
    assert "cyberspace.register" not in waiting
    chatting = _tools({"has_identity": True, "connected": True, "in_room": True, "pending": 0})
    assert chatting[0] == "cyberspace.room_messages"
    assert "cyberspace.say" in chatting
    assert "cyberspace.scene" in chatting
    assert "cyberspace.move" in chatting
    assert "cyberspace.traverse" in chatting
    assert "cyberspace.stream" not in chatting
    for name in (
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
        "cyberspace.inventory_types",
        "cyberspace.inventory_create",
        "cyberspace.inventory_edit",
        "cyberspace.inventory_read",
    ):
        assert name not in chatting
    assert "cyberspace.search" in chatting
    waiting_out = _tools({"has_identity": True, "connected": True, "in_room": False, "pending": 0})
    assert "cyberspace.scene" not in waiting_out
    assert "cyberspace.move" not in waiting_out
    assert "cyberspace.traverse" not in waiting_out
    advanced = {item["tool"] for item in compose_menu({"has_identity": True, "connected": True, "in_room": True, "pending": 0})["advanced"]}
    assert "cyberspace.stream" in advanced
    for name in (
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
        "cyberspace.inventory_types",
        "cyberspace.inventory_create",
        "cyberspace.inventory_edit",
        "cyberspace.inventory_read",
    ):
        assert name in advanced
    assert "cyberspace.connect" not in chatting


def test_one_pending_request_leads_the_room_menu() -> None:
    tools = _tools({"has_identity": True, "connected": True, "in_room": True, "pending": 1})
    assert tools[0] == "cyberspace.accept"
    assert "cyberspace.room_messages" in tools
    assert "cyberspace.connect" not in tools


def test_custom_menu_sits_beside_the_needs_menu() -> None:
    store = update_store(
        empty_store(),
        action="save",
        name="host",
        tools=["cyberspace.create_room", "cyberspace.connect"],
    )
    payload = compose_menu(
        {"has_identity": True, "connected": True, "in_room": True, "pending": 0},
        store,
    )
    assert [item["tool"] for item in payload["menu"]][0] == "cyberspace.room_messages"
    assert "cyberspace.connect" not in [item["tool"] for item in payload["menu"]]
    assert payload["custom"] == {
        "name": "host",
        "tools": ["cyberspace.create_room", "cyberspace.connect"],
    }
    advanced = {item["tool"] for item in payload["advanced"]}
    assert "cyberspace.create_room" not in advanced
    assert "cyberspace.room_snapshot" in advanced


def test_custom_menu_rejects_an_unknown_tool() -> None:
    try:
        validate_menu("host", ["cyberspace.kick"])
    except MenuError as exc:
        assert exc.code == "unknown_tool"
        return
    raise AssertionError("expected MenuError")


class _MenuRuntime:
    def __init__(self, home: Path) -> None:
        self.paths = type("Paths", (), {"client_home": home})()
        self.config = type("Config", (), {"display_name": "Alex Example", "identity_kind": "agent"})()
        self.disconnect_calls = 0
        self.registered: list[str] = []
        self.keys = 1
        self.status = {
            "connected": True,
            "current_room_id": "room-1",
            "current_room_title": "Hall",
        }

    def get_compact_status(self) -> dict[str, Any]:
        return dict(self.status)

    def count_local_identity_keys(self) -> int:
        return self.keys

    def get_pending_counts(self, room_id: str | None = None) -> dict[str, int]:
        return {"pending_total": 0, "pending_matching": 0}

    def build_contextgate_envelope(self, **_kwargs: Any) -> dict[str, Any]:
        return {"ctx_version": "0.1", "hud": {"mode": "replace", "fields": {}}, "content": [], "transcript": []}

    def disconnect(self) -> dict[str, bool]:
        self.disconnect_calls += 1
        return {"connected": False}

    def register_local_identity_with_registry(self, **kwargs: Any) -> dict[str, Any]:
        self.registered.append(str(kwargs.get("canonical_name_display") or ""))
        return {"identity_id": "id-1"}


def test_contextgate_carries_the_logged_in_menu(tmp_path: Path) -> None:
    runtime = _MenuRuntime(tmp_path)
    result = SprawlAgentCommandExecutor(runtime).execute("contextgate_envelope", {})
    menu = result["envelope"]["content"][0]
    assert menu["label"] == "menu"
    assert "phase=in_room" in menu["value"]
    assert "cyberspace.room_messages" in menu["value"]
    assert "cyberspace.connect" not in menu["value"]
    assert "cyberspace.logout" in menu["value"]
    assert result["envelope"]["hud"]["fields"]["resident_menu"]["phase"] == "in_room"


def test_custom_menu_roundtrip_and_logout(tmp_path: Path) -> None:
    runtime = _MenuRuntime(tmp_path)
    executor = SprawlAgentCommandExecutor(runtime)
    saved = executor.execute(
        "resident_menu",
        {"action": "save", "name": "host", "tools": ["cyberspace.create_room"]},
    )
    assert saved["custom"]["name"] == "host"
    stored = json.loads((tmp_path / "resident_menus.json").read_text(encoding="utf-8"))
    assert stored["menus"]["host"] == ["cyberspace.create_room"]
    executor.execute("logout", {})
    assert runtime.disconnect_calls == 1


def test_register_refuses_an_existing_identity_and_a_passphrase(tmp_path: Path) -> None:
    runtime = _MenuRuntime(tmp_path)
    executor = SprawlAgentCommandExecutor(runtime)
    try:
        executor.execute("resident_register", {})
    except ResidentPathError as exc:
        assert exc.code == "already_registered"
        assert exc.next_tool == "cyberspace.logout"
    else:
        raise AssertionError("expected ResidentPathError")
    try:
        executor.execute("resident_register", {"passphrase": "nope"})
    except ResidentPathError as exc:
        assert exc.code == "secret_not_on_this_tool"
    else:
        raise AssertionError("expected ResidentPathError")
    assert runtime.registered == []


def test_register_uses_the_profile_name_when_no_identity_exists(tmp_path: Path) -> None:
    runtime = _MenuRuntime(tmp_path)
    runtime.keys = 0
    runtime.status = {"connected": False, "current_room_id": None}
    result = SprawlAgentCommandExecutor(runtime).execute("resident_register", {})
    assert result["identity_id"] == "id-1"
    assert runtime.registered == ["Alex Example"]
