"""A room snapshot maps policy and plugin errors instead of raising them raw."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor


def _runtime(**overrides):
    base = {
        "sync_room": lambda room_id: None,
        "inspect_current_location": lambda: None,
        "list_room_policy_rules": lambda room_id: [],
        "list_room_plugin_assignments": lambda room_id: [],
        "get_pending_counts": lambda **kwargs: {},
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _executor(runtime):
    return SprawlAgentCommandExecutor(runtime, subscription_provider=lambda: {"items": []})


def test_a_missing_room_in_the_policy_list_is_a_path_error() -> None:
    def missing(room_id):
        raise RuntimeError(f"room_not_found:{room_id}")

    with pytest.raises(ResidentPathError) as caught:
        _executor(_runtime(list_room_policy_rules=missing)).execute(
            "room_snapshot", {"room_id": "dead-room"}
        )
    assert caught.value.code == "room_not_found"
    assert caught.value.next_tool == "cyberspace.list_rooms"


def test_a_blocked_sync_does_not_ask_the_node_for_policies() -> None:
    def blocked(room_id):
        raise RuntimeError("presence_validation_failed")

    asked: list[str] = []
    runtime = _runtime(
        sync_room=blocked,
        list_room_policy_rules=lambda room_id: asked.append(room_id) or [],
    )
    view = _executor(runtime).execute("room_snapshot", {"room_id": "room-1"})
    assert view["room_sync_blocked"] is True
    assert view["room_sync_error"] == "presence_validation_failed"
    assert view["policies"] == []
    assert asked == []


def test_a_policy_cache_fallback_marks_the_view_blocked() -> None:
    def fallback(room_id):
        raise RuntimeError("room_visibility_not_confirmed")

    view = _executor(_runtime(list_room_policy_rules=fallback)).execute(
        "room_snapshot", {"room_id": "room-1"}
    )
    assert view["room_sync_blocked"] is True
    assert view["room_sync_error"] == "room_visibility_not_confirmed"
    assert view["policies"] == []


def test_policies_and_plugin_assignments_ride_on_the_view() -> None:
    runtime = _runtime(
        list_room_policy_rules=lambda room_id: [{"rule_id": "r1"}],
        list_room_plugin_assignments=lambda room_id: [{"plugin_id": "gate"}],
    )
    view = _executor(runtime).execute("room_snapshot", {"room_id": "room-1"})
    assert view["policies"] == [{"rule_id": "r1"}]
    assert [item["plugin_id"] for item in view["plugin_assignments"]] == ["gate"]
    assert view["room_sync_blocked"] is False
