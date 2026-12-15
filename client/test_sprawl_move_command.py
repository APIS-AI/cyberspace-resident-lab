from __future__ import annotations

import sys
from pathlib import Path
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor


class _MoveRuntime:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def apply_move_intent(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        return {"kind": "move_intent", "accepted": True, "form": kwargs["form"]}


def _executor(runtime: _MoveRuntime) -> SprawlAgentCommandExecutor:
    return SprawlAgentCommandExecutor(runtime)


def test_move_is_a_resident_command() -> None:
    assert "move" in SprawlAgentCommandExecutor.HANDLED_COMMANDS
    assert "move" not in SprawlAgentCommandExecutor.ADMIN_COMMANDS
    assert "move" in SprawlAgentCommandExecutor.RESIDENT_COMMANDS


def test_move_delta_forwards_axes_and_clears_targets() -> None:
    runtime = _MoveRuntime()
    result = _executor(runtime).execute(
        "move",
        {"room_id": "room-1", "form": "delta", "dx": 1, "dy": 0, "dz": -2},
    )

    assert runtime.calls == [
        {
            "room_id": "room-1",
            "form": "delta",
            "dx": 1,
            "dy": 0,
            "dz": -2,
            "target_x": None,
            "target_y": None,
            "target_z": None,
            "movement_mode": "walk",
        }
    ]
    assert result == {"kind": "move_intent", "accepted": True, "form": "delta"}


def test_move_absolute_forwards_targets_and_clears_deltas() -> None:
    runtime = _MoveRuntime()
    result = _executor(runtime).execute(
        "move",
        {
            "room_id": "room-1",
            "form": "absolute",
            "target_x": 3,
            "target_y": 4,
            "target_z": 5,
        },
    )

    assert runtime.calls == [
        {
            "room_id": "room-1",
            "form": "absolute",
            "dx": None,
            "dy": None,
            "dz": None,
            "target_x": 3,
            "target_y": 4,
            "target_z": 5,
            "movement_mode": "walk",
        }
    ]
    assert result == {"kind": "move_intent", "accepted": True, "form": "absolute"}


def test_move_missing_dz_raises_intent_missing_without_calling_runtime() -> None:
    runtime = _MoveRuntime()
    try:
        _executor(runtime).execute(
            "move",
            {"room_id": "room-1", "form": "delta", "dx": 1, "dy": 2},
        )
    except ResidentPathError as exc:
        assert exc.code == "intent_missing"
        assert exc.next_tool == "cyberspace.move"
    else:
        raise AssertionError("expected ResidentPathError")
    assert runtime.calls == []


def test_move_empty_room_id_names_join_room_without_calling_runtime() -> None:
    runtime = _MoveRuntime()
    try:
        _executor(runtime).execute(
            "move",
            {"room_id": "", "form": "delta", "dx": 1, "dy": 2, "dz": 3},
        )
    except ResidentPathError as exc:
        assert exc.code == "room_id_missing"
        assert exc.next_tool == "cyberspace.join_room"
        assert exc.next_args == {"room_id": "Public"}
    else:
        raise AssertionError("expected ResidentPathError")
    assert runtime.calls == []


class _CurrentRoomRuntime(_MoveRuntime):
    def __init__(self, room_id: str) -> None:
        super().__init__()
        self.room_id = room_id
        self.join_calls: list[str] = []

    def get_status(self) -> dict[str, str]:
        return {"current_room_id": self.room_id}

    def join_room(self, room_id: str) -> None:
        self.join_calls.append(room_id)


def test_move_omitted_room_uses_the_current_room_and_does_not_join() -> None:
    runtime = _CurrentRoomRuntime("room-9")
    result = _executor(runtime).execute("move", {"dx": 1, "dy": 0, "dz": 0})
    assert runtime.join_calls == []
    assert runtime.calls == [
        {
            "room_id": "room-9",
            "form": "delta",
            "dx": 1,
            "dy": 0,
            "dz": 0,
            "target_x": None,
            "target_y": None,
            "target_z": None,
            "movement_mode": "walk",
        }
    ]
    assert result["form"] == "delta"


def test_move_omitted_form_uses_absolute_targets() -> None:
    runtime = _CurrentRoomRuntime("room-9")
    _executor(runtime).execute(
        "move",
        {"target_x": 2, "target_y": 3, "target_z": 4},
    )
    assert runtime.calls[0]["form"] == "absolute"
    assert runtime.calls[0]["room_id"] == "room-9"
    assert runtime.calls[0]["target_x"] == 2
    assert runtime.join_calls == []
