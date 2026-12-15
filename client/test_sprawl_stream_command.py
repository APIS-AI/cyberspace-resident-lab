"""The resident stream command pulls a stored channel and does not join."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any


sys.path.insert(0, str(Path(__file__).resolve().parent))

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor


PUBLIC = "11111111-1111-1111-1111-111111111111"


def _pull_runtime(pull: Any, **extra: Any) -> SimpleNamespace:
    return SimpleNamespace(pull_resident_stream=pull, **extra)


def _executor(pull: Any, **extra: Any) -> SprawlAgentCommandExecutor:
    return SprawlAgentCommandExecutor(_pull_runtime(pull, **extra))


def test_stream_is_a_resident_command() -> None:
    assert "stream" in SprawlAgentCommandExecutor.HANDLED_COMMANDS
    assert "stream" not in SprawlAgentCommandExecutor.ADMIN_COMMANDS
    assert "stream" in SprawlAgentCommandExecutor.RESIDENT_COMMANDS


def test_stream_start_at_now_omits_the_room_and_does_not_join() -> None:
    calls: list[tuple[Any, ...]] = []
    joined: list[str] = []

    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        calls.append((name, kwargs))
        return {"name": name, "items": []}

    result = _executor(
        pull_resident_stream,
        join_room=lambda room_id: joined.append(room_id),
    ).execute("stream", {"name": "positions", "start_at_now": True})

    assert joined == []
    assert calls == [("positions", {"start_at_now": True})]
    assert result["items"] == []


def test_stream_passes_the_cursor_the_caller_kept() -> None:
    calls: list[tuple[Any, ...]] = []
    cursor = {"id": "m-1", "scope": "room-1"}

    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        calls.append((name, kwargs))
        return {"items": ["one"], "next_cursor": {"id": "m-2", "scope": "room-1"}}

    result = _executor(pull_resident_stream).execute(
        "stream",
        {"name": "room_messages", "cursor": cursor, "limit": 20},
    )

    assert calls == [
        (
            "room_messages",
            {"start_at_now": False, "cursor": cursor, "limit": 20},
        )
    ]
    assert result["next_cursor"]["id"] == "m-2"


def test_stream_resolves_public_without_joining() -> None:
    calls: list[tuple[Any, ...]] = []
    joined: list[str] = []

    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        calls.append((name, kwargs))
        return {"items": []}

    runtime = SimpleNamespace(
        pull_resident_stream=pull_resident_stream,
        join_room=lambda room_id: joined.append(room_id),
        list_rooms=lambda: [
            {
                "room_id": PUBLIC,
                "title": "Main",
                "metadata": {"system_room_kind": "public"},
            }
        ],
        refresh_rooms=lambda: None,
        _default_public_room=lambda: {"room_id": PUBLIC, "title": "Main"},
    )
    SprawlAgentCommandExecutor(runtime).execute(
        "stream",
        {"name": "room_messages", "room_id": "Public", "start_at_now": True},
    )
    assert joined == []
    assert calls == [("room_messages", {"start_at_now": True, "scope": PUBLIC})]


def test_plugin_signal_is_not_a_resident_stream() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("a plugin signal is not requested")

    try:
        _executor(pull_resident_stream).execute(
            "stream",
            {"name": "room.on_message", "start_at_now": True},
        )
    except ResidentPathError as exc:
        assert exc.code == "stream_not_resident"
        assert exc.next_tool == "cyberspace.stream"
    else:
        raise AssertionError("expected ResidentPathError")


def test_stream_without_a_cursor_names_start_at_now() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("a pull with no cursor is not requested")

    try:
        _executor(pull_resident_stream).execute("stream", {"name": "room_messages"})
    except ResidentPathError as exc:
        assert exc.code == "cursor_required"
        assert exc.next_tool == "cyberspace.stream"
        assert "start_at_now" in exc.hint
    else:
        raise AssertionError("expected ResidentPathError")


def test_stream_start_at_now_rejects_a_cursor() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("start_at_now does not send a cursor")

    try:
        _executor(pull_resident_stream).execute(
            "stream",
            {"name": "positions", "start_at_now": True, "cursor": {"version": "abc"}},
        )
    except ResidentPathError as exc:
        assert exc.code == "invalid_cursor"
    else:
        raise AssertionError("expected ResidentPathError")


def test_stream_rejects_a_page_outside_1_through_200() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise AssertionError("a bad limit is not requested")

    for limit in (0, 201, True):
        try:
            _executor(pull_resident_stream).execute(
                "stream",
                {"name": "room_messages", "start_at_now": True, "limit": limit},
            )
        except ResidentPathError as exc:
            assert exc.code == "invalid_limit"
        else:
            raise AssertionError(limit)


def _raising(message: str) -> Any:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(message)

    return pull_resident_stream


def test_disabled_channel_names_subscribe() -> None:
    try:
        _executor(_raising("subscription_required:positions")).execute(
            "stream",
            {"name": "positions", "start_at_now": True},
        )
    except ResidentPathError as exc:
        assert exc.code == "subscription_required"
        assert exc.next_tool == "cyberspace.subscribe"
        assert exc.next_args == {"feature_channel": "positions"}
    else:
        raise AssertionError("expected ResidentPathError")


def test_missing_session_names_connect() -> None:
    for message in ("no_active_client_session", "authentication_required", "not_connected"):
        try:
            _executor(_raising(message)).execute(
                "stream",
                {"name": "room_messages", "start_at_now": True},
            )
        except ResidentPathError as exc:
            assert exc.code == message
            assert exc.next_tool == "cyberspace.connect"
        else:
            raise AssertionError(message)


def test_missing_room_names_join() -> None:
    try:
        _executor(_raising("room_id_missing")).execute(
            "stream",
            {"name": "room_messages", "start_at_now": True},
        )
    except ResidentPathError as exc:
        assert exc.code == "room_id_missing"
        assert exc.next_tool == "cyberspace.join_room"
        assert exc.next_args == {"room_id": "Public"}
    else:
        raise AssertionError("expected ResidentPathError")


def test_visibility_names_join_and_does_not_join() -> None:
    room_id = "22222222-2222-2222-2222-222222222222"
    joined: list[str] = []

    runtime = SimpleNamespace(
        pull_resident_stream=_raising(f"room_visibility_not_confirmed:{room_id}"),
        join_room=lambda chosen: joined.append(chosen),
        list_rooms=lambda: [{"room_id": room_id, "title": "Cafe"}],
        refresh_rooms=lambda: None,
    )
    try:
        SprawlAgentCommandExecutor(runtime).execute(
            "stream",
            {"name": "positions", "room_id": "Cafe", "start_at_now": True},
        )
    except ResidentPathError as exc:
        assert exc.code == "join_required"
        assert exc.next_tool == "cyberspace.join_room"
        assert exc.next_args == {"room_id": "Cafe"}
        assert joined == []
    else:
        raise AssertionError("expected ResidentPathError")


def test_an_expired_cursor_names_the_boundary_and_start_at_now() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        error = RuntimeError("cursor_expired")
        error.retention_boundary = {"id": "m-1", "scope": "room-1", "route": ["secret"]}  # type: ignore[attr-defined]
        raise error

    try:
        _executor(pull_resident_stream).execute(
            "stream",
            {"name": "room_messages", "cursor": {"id": "gone", "scope": "room-1"}},
        )
    except ResidentPathError as exc:
        assert exc.code == "cursor_expired"
        assert exc.next_tool == "cyberspace.stream"
        assert exc.next_args == {"name": "room_messages", "start_at_now": True}
        assert exc.detail == {
            "resynchronize": "start_at_now",
            "retention_boundary": {"id": "m-1", "scope": "room-1"},
        }
        again = ResidentPathError.from_envelope(exc.envelope())
        assert again.detail == exc.detail
        assert "secret" not in str(exc.envelope())
    else:
        raise AssertionError("expected ResidentPathError")


def test_an_empty_expired_log_names_a_null_boundary() -> None:
    def pull_resident_stream(name: str, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("cursor_expired")

    try:
        _executor(pull_resident_stream).execute(
            "stream",
            {"name": "room_messages", "cursor": {"id": "gone", "scope": "room-1"}},
        )
    except ResidentPathError as exc:
        assert exc.detail == {"resynchronize": "start_at_now", "retention_boundary": None}
        assert exc.next_args["start_at_now"] is True
    else:
        raise AssertionError("expected ResidentPathError")


def test_other_runtime_errors_propagate() -> None:
    try:
        _executor(_raising("node_down")).execute(
            "stream",
            {"name": "positions", "start_at_now": True},
        )
    except ResidentPathError as exc:
        raise AssertionError(f"wrapped {exc.code}") from exc
    except RuntimeError as exc:
        assert str(exc) == "node_down"
    else:
        raise AssertionError("expected RuntimeError")
