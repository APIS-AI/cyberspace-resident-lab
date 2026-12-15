from __future__ import annotations

from types import SimpleNamespace

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor

ROOM_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _executor(rooms: list[dict], joined: list[str], *, join_error: str | None = None) -> SprawlAgentCommandExecutor:
    def join_room(room_id: str) -> None:
        if join_error is not None:
            raise RuntimeError(join_error)
        joined.append(room_id)

    runtime = SimpleNamespace(
        refresh_rooms=lambda: rooms,
        list_rooms=lambda: rooms,
        join_room=join_room,
    )
    return SprawlAgentCommandExecutor(runtime)


def test_a_room_id_missing_from_a_stale_list_still_reaches_the_node() -> None:
    joined: list[str] = []
    executor = _executor([{"room_id": "stale-room", "title": "Old Name"}], joined)
    result = executor.execute("join_room", {"room_id": ROOM_ID})
    assert result == {"room_id": ROOM_ID, "status": "joined"}
    assert joined == [ROOM_ID]


def test_a_title_still_resolves_from_the_list() -> None:
    joined: list[str] = []
    executor = _executor([{"room_id": ROOM_ID, "title": "Lounge"}], joined)
    executor.execute("join_room", {"room_id": "Lounge"})
    assert joined == [ROOM_ID]


def test_a_non_uuid_ref_missing_from_the_list_is_room_not_found() -> None:
    executor = _executor([], [])
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("join_room", {"room_id": "no-such-room"})
    assert caught.value.code == "room_not_found"


def test_a_stale_listed_id_maps_the_node_error_to_room_not_found() -> None:
    executor = _executor(
        [{"room_id": ROOM_ID, "title": "Deleted Already"}],
        [],
        join_error=f"room_not_found:{ROOM_ID}",
    )
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("join_room", {"room_id": ROOM_ID})
    assert caught.value.code == "room_not_found"
    assert caught.value.next_tool == "cyberspace.list_rooms"


@pytest.mark.parametrize(
    "message",
    [ROOM_ID, "room_not_found", "target_room_not_found", f"room_not_found:{ROOM_ID}"],
)
def test_room_snapshot_maps_a_missing_room_to_room_not_found(message: str) -> None:
    def sync_room(room_id: str) -> None:
        raise RuntimeError(message)

    executor = SprawlAgentCommandExecutor(SimpleNamespace(sync_room=sync_room))
    executor._enabled_feature_channels = lambda: set()  # type: ignore[method-assign]
    with pytest.raises(ResidentPathError) as caught:
        executor.execute("room_snapshot", {"room_id": ROOM_ID})
    assert caught.value.code == "room_not_found"
    assert caught.value.next_tool == "cyberspace.list_rooms"


def test_room_snapshot_re_raises_an_unrelated_sync_error() -> None:
    def sync_room(room_id: str) -> None:
        raise RuntimeError("connection_refused")

    executor = SprawlAgentCommandExecutor(SimpleNamespace(sync_room=sync_room))
    executor._enabled_feature_channels = lambda: set()  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="connection_refused"):
        executor.execute("room_snapshot", {"room_id": ROOM_ID})


def test_parcel_excluded_names_the_private_parcel_precedence() -> None:
    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    with pytest.raises(ResidentPathError) as caught:
        executor._raise_join_runtime_error(RuntimeError("parcel_excluded"), ROOM_ID)
    assert caught.value.code == "parcel_excluded"
    assert "private parcel" in caught.value.hint
    assert "privacy_mode" in caught.value.hint
