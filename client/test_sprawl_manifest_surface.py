from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
from sprawl_light_client_runtime import SprawlLightClientRuntime
from sprawl_resident_menu import compose_menu

ROOM_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _runtime(tmp_path: Path) -> SprawlLightClientRuntime:
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        "\n".join(
            [
                "[client]",
                'display_name = "Manifest Probe"',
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


def test_an_empty_manifest_cache_is_refreshed_once(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        calls: list[str] = []

        def _refresh() -> dict:
            calls.append("refresh")
            return {"capabilities": [{"capability_id": "room.list"}, {"capability_id": "room.create"}]}

        runtime._load_manifest = lambda: {"node": {}, "features": [], "plugins": []}  # type: ignore[method-assign]
        runtime.refresh_manifest = _refresh  # type: ignore[method-assign]
        assert runtime._manifest_capability_ids() == {"room.list", "room.create"}
        assert calls == ["refresh"]
    finally:
        runtime.close()


def test_a_populated_manifest_cache_is_not_refreshed(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        calls: list[str] = []

        def _refresh() -> dict:
            calls.append("refresh")
            return {"capabilities": []}

        runtime._load_manifest = lambda: {"capabilities": [{"capability_id": "room.list"}]}  # type: ignore[method-assign]
        runtime.refresh_manifest = _refresh  # type: ignore[method-assign]
        assert runtime._manifest_capability_ids() == {"room.list"}
        assert calls == []
    finally:
        runtime.close()


def test_a_disconnected_surface_does_not_refresh(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        calls: list[str] = []

        def _refresh() -> dict:
            calls.append("refresh")
            return {"capabilities": [{"capability_id": "room.list"}]}

        runtime._load_manifest = lambda: {}  # type: ignore[method-assign]
        runtime.refresh_manifest = _refresh  # type: ignore[method-assign]
        summary = runtime._contextgate_capability_surface_summary(room_id=None, connected=False)
        assert summary["count"] == 0
        assert calls == []
    finally:
        runtime.close()


def test_refresh_manifest_command_reports_the_capability_set() -> None:
    runtime = SimpleNamespace(
        refresh_manifest=lambda: {
            "node": {"display_name": "Test-001"},
            "capabilities": [
                {"capability_id": "room.delete"},
                {"capability_id": "room.list"},
                {"capability_id": "room.list"},
                {},
            ],
        }
    )
    result = SprawlAgentCommandExecutor(runtime).execute("refresh_manifest", {})
    assert result["refreshed"] is True
    assert result["capability_count"] == 2
    assert result["capability_ids"] == ["room.delete", "room.list"]
    assert result["node"] == {"display_name": "Test-001"}


def test_delete_room_unsupported_names_both_causes() -> None:
    def delete_room(room_id: str) -> None:
        raise RuntimeError("node_action_not_supported:room.delete")

    executor = SprawlAgentCommandExecutor(SimpleNamespace(delete_room=delete_room))
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("delete_room", {"room_id": ROOM_ID})
    error = caught.value
    assert error.code == "node_action_not_supported:room.delete"
    assert error.next_tool == "cyberspace.refresh_manifest"
    assert error.detail == {"capability_id": "room.delete"}
    assert "permission" in error.hint


def test_create_room_unsupported_is_mapped_too() -> None:
    def create_room(**kwargs: object) -> str:
        raise RuntimeError("node_action_not_supported:room.create")

    executor = SprawlAgentCommandExecutor(SimpleNamespace(create_room=create_room))
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("create_room", {"title": "Probe"})
    assert caught.value.next_tool == "cyberspace.refresh_manifest"


def test_delete_room_re_raises_an_unrelated_error() -> None:
    def delete_room(room_id: str) -> None:
        raise RuntimeError("not_connected")

    executor = SprawlAgentCommandExecutor(SimpleNamespace(delete_room=delete_room))
    with pytest.raises(RuntimeError, match="not_connected") as caught:
        executor.execute("delete_room", {"room_id": ROOM_ID})
    assert not isinstance(caught.value, ResidentPathError)


def test_the_menu_hides_create_room_when_the_manifest_lacks_it() -> None:
    state = {"has_identity": True, "connected": True, "in_room": True, "pending": 0}
    hidden = {item["tool"] for item in compose_menu({**state, "capability_ids": []})["advanced"]}
    assert "cyberspace.create_room" not in hidden
    shown = {
        item["tool"]
        for item in compose_menu({**state, "capability_ids": ["room.create"]})["advanced"]
    }
    assert "cyberspace.create_room" in shown
    unknown = {item["tool"] for item in compose_menu(state)["advanced"]}
    assert "cyberspace.create_room" in unknown
