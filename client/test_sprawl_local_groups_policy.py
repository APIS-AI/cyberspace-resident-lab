from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor


class _LocalGroupsRuntime:
    """Fake runtime for the local-groups policy commands."""

    def __init__(self) -> None:
        self.item: dict[str, Any] = {"enabled": True}
        self.set_calls: list[bool] = []
        self.policy_error: str | None = None
        self.set_error: str | None = None

    def local_groups_policy(self) -> dict[str, Any]:
        if self.policy_error:
            raise RuntimeError(self.policy_error)
        return dict(self.item)

    def set_local_groups_allowed(self, *, enabled: bool) -> dict[str, Any]:
        if self.set_error:
            raise RuntimeError(self.set_error)
        self.set_calls.append(enabled)
        return {"enabled": enabled}


def _path_error(call) -> ResidentPathError:
    try:
        call()
    except ResidentPathError as exc:
        return exc
    raise AssertionError("expected ResidentPathError")


def test_local_groups_policy_returns_the_node_item() -> None:
    runtime = _LocalGroupsRuntime()
    result = SprawlAgentCommandExecutor(runtime).execute("local_groups_policy")
    assert result == {"enabled": True}


def test_local_groups_policy_refuses_when_disconnected() -> None:
    runtime = _LocalGroupsRuntime()
    runtime.policy_error = "no_active_client_session"
    error = _path_error(lambda: SprawlAgentCommandExecutor(runtime).execute("local_groups_policy"))
    assert error.code == "no_active_client_session"
    assert error.next_tool == "cyberspace.connect"


def test_set_local_groups_allowed_requires_a_bool() -> None:
    runtime = _LocalGroupsRuntime()
    error = _path_error(
        lambda: SprawlAgentCommandExecutor(runtime).execute("set_local_groups_allowed", {"enabled": "yes"})
    )
    assert error.code == "local_groups_enabled_invalid"
    assert runtime.set_calls == []


def test_set_local_groups_allowed_forbidden_is_a_path_error() -> None:
    runtime = _LocalGroupsRuntime()
    runtime.set_error = "local_groups_policy_forbidden"
    error = _path_error(
        lambda: SprawlAgentCommandExecutor(runtime).execute("set_local_groups_allowed", {"enabled": False})
    )
    assert error.code == "local_groups_policy_forbidden"
    assert error.next_tool == "cyberspace.groups"


def test_set_local_groups_allowed_passes_the_bool() -> None:
    runtime = _LocalGroupsRuntime()
    result = SprawlAgentCommandExecutor(runtime).execute("set_local_groups_allowed", {"enabled": False})
    assert result == {"enabled": False}
    assert runtime.set_calls == [False]
