from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
from sprawl_light_client_runtime import plugin_action_catalog
from sprawl_local_auth import RESIDENT_COMMANDS as LOCAL_RESIDENT_COMMANDS


NAMES = ("set_status", "status_line", "set_status_enabled")


class _StatusRuntime:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.join_calls: list[Any] = []
        self.error = ""

    def status_line(self) -> dict[str, Any]:
        self.calls.append(("status_line", {}))
        return {"enabled": True, "text": "Ready", "can_disable": False, "holds_sol": False}

    def set_status_line(self, *, text: str) -> dict[str, Any]:
        if self.error:
            raise RuntimeError(self.error)
        self.calls.append(("set_status", {"text": text}))
        return {"enabled": True, "text": text, "holds_sol": False}

    def set_status_enabled(self, *, enabled: bool) -> dict[str, Any]:
        self.calls.append(("set_status_enabled", {"enabled": enabled}))
        return {"enabled": enabled, "can_disable": True, "holds_sol": False}

    def join_room(self, *args: Any, **kwargs: Any) -> None:
        self.join_calls.append((args, kwargs))


def test_status_commands_are_resident_and_do_not_join() -> None:
    for name in NAMES:
        assert name in SprawlAgentCommandExecutor.HANDLED_COMMANDS
        assert name in SprawlAgentCommandExecutor.RESIDENT_COMMANDS
        assert name in LOCAL_RESIDENT_COMMANDS
    runtime = _StatusRuntime()
    executor = SprawlAgentCommandExecutor(runtime)
    assert executor.execute("status_line", {})["text"] == "Ready"
    assert executor.execute("set_status", {"text": "working..."})["text"] == "working..."
    assert executor.execute("set_status", {"text": ""})["text"] == ""
    assert executor.execute("set_status_enabled", {"enabled": False})["enabled"] is False
    assert runtime.join_calls == []
    assert runtime.calls == [
        ("status_line", {}),
        ("set_status", {"text": "working..."}),
        ("set_status", {"text": ""}),
        ("set_status_enabled", {"enabled": False}),
    ]


def test_a_bad_status_names_the_status_tool() -> None:
    runtime = _StatusRuntime()
    executor = SprawlAgentCommandExecutor(runtime)
    for payload in ({}, {"text": 12}, {"text": None}):
        try:
            executor.execute("set_status", payload)
        except ResidentPathError as exc:
            assert exc.code == "status_text_required"
            assert exc.next_tool == "cyberspace.set_status"
        else:
            raise AssertionError("expected ResidentPathError")
    try:
        executor.execute("set_status_enabled", {"enabled": "false"})
    except ResidentPathError as exc:
        assert exc.code == "status_enabled_invalid"
        assert exc.next_tool == "cyberspace.status_line"
    else:
        raise AssertionError("expected ResidentPathError")
    runtime.error = "status_line_too_long"
    try:
        executor.execute("set_status", {"text": "x" * 40})
    except ResidentPathError as exc:
        assert exc.code == "status_line_too_long"
        assert exc.next_tool == "cyberspace.set_status"
    else:
        raise AssertionError("expected ResidentPathError")
    assert runtime.join_calls == []


def test_status_actions_are_session_actions_and_are_not_delegable() -> None:
    by_id = {item["action_id"]: item for item in plugin_action_catalog()}
    setter = by_id["status.set"]
    assert setter["permission_id"] == "status.set"
    assert setter["scope"] == "session"
    assert setter["delegable"] is False
    assert setter["fields"] == [{"name": "text", "types": ["string"]}]
    reader = by_id["status.read"]
    assert reader["permission_id"] == "status.read"
    assert reader["scope"] == "session"
    assert reader["delegable"] is False
    assert reader["fields"] == []
