"""S-51 stale-cache half: a failed room-list refresh is not evidence a room is gone."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor

ROOM_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _executor(
    rooms: list[dict],
    joined: list[str],
    *,
    refresh_errors: list[str] | None = None,
) -> tuple[SprawlAgentCommandExecutor, dict[str, int]]:
    calls = {"refresh": 0}
    errors = list(refresh_errors or [])

    def refresh_rooms() -> list[dict]:
        calls["refresh"] += 1
        if errors:
            raise RuntimeError(errors.pop(0))
        return rooms

    def join_room(room_id: str) -> None:
        joined.append(room_id)

    runtime = SimpleNamespace(
        refresh_rooms=refresh_rooms,
        list_rooms=lambda: rooms,
        join_room=join_room,
    )
    return SprawlAgentCommandExecutor(runtime), calls


def test_an_unknown_title_with_a_failed_refresh_is_not_room_not_found() -> None:
    # The cache could not be refreshed, so "room_not_found" would be a claim we cannot make.
    joined: list[str] = []
    executor, _ = _executor([], joined, refresh_errors=["node_unreachable"] * 3)
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("join_room", {"room_id": "Lounge"})
    assert caught.value.code == "room_list_stale"
    assert joined == []


def test_a_transient_refresh_failure_recovers_the_title() -> None:
    joined: list[str] = []
    executor, calls = _executor(
        [{"room_id": ROOM_ID, "title": "Lounge"}],
        joined,
        refresh_errors=["node_unreachable"],
    )
    executor.execute("join_room", {"room_id": "Lounge"})
    assert joined == [ROOM_ID]
    assert calls["refresh"] == 2


def test_a_title_still_resolves_from_the_stale_cache() -> None:
    # A cached id is a valid attempt; the node decides whether the room exists.
    joined: list[str] = []
    executor, _ = _executor(
        [{"room_id": ROOM_ID, "title": "Lounge"}],
        joined,
        refresh_errors=["node_unreachable"] * 3,
    )
    executor.execute("join_room", {"room_id": "Lounge"})
    assert joined == [ROOM_ID]


def test_a_room_id_with_a_failed_refresh_still_reaches_the_node() -> None:
    joined: list[str] = []
    executor, _ = _executor([], joined, refresh_errors=["node_unreachable"] * 3)
    executor.execute("join_room", {"room_id": ROOM_ID})
    assert joined == [ROOM_ID]


def test_a_fresh_list_still_reports_room_not_found() -> None:
    joined: list[str] = []
    executor, _ = _executor([], joined)
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("join_room", {"room_id": "no-such-room"})
    assert caught.value.code == "room_not_found"
    assert joined == []
