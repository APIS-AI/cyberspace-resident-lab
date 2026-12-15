from __future__ import annotations

from types import SimpleNamespace

import pytest

from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor

ARTIFACT_ID = "11111111-1111-4111-8111-111111111111"
ROOM_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"


def _executor(failure: str) -> SprawlAgentCommandExecutor:
    def lock_artifact(*, artifact_id: str) -> dict:
        raise RuntimeError(failure)

    return SprawlAgentCommandExecutor(SimpleNamespace(lock_artifact=lock_artifact))


def test_lock_maps_prefixed_artifact_not_found_to_one_code() -> None:
    with pytest.raises(ResidentPathError) as caught:
        _executor(f"artifact_not_found:{ARTIFACT_ID}").execute(
            "lock", {"artifact_id": ARTIFACT_ID}
        )
    error = caught.value
    assert error.code == "artifact_not_found"
    assert error.detail == {"artifact_id": ARTIFACT_ID}
    assert error.next_tool == "cyberspace.rezzed"
    assert "different key" in error.hint


def test_lock_maps_a_bare_uuid_to_the_same_code() -> None:
    with pytest.raises(ResidentPathError) as caught:
        _executor(ARTIFACT_ID).execute("lock", {"artifact_id": ARTIFACT_ID})
    assert caught.value.code == "artifact_not_found"
    assert caught.value.detail == {"artifact_id": ARTIFACT_ID}


def test_lock_keeps_the_locked_code_separate() -> None:
    with pytest.raises(ResidentPathError) as caught:
        _executor("artifact_locked").execute("lock", {"artifact_id": ARTIFACT_ID})
    assert caught.value.code == "artifact_locked"


def test_lock_re_raises_an_unrelated_error() -> None:
    with pytest.raises(RuntimeError, match="node_unavailable") as caught:
        _executor("node_unavailable").execute("lock", {"artifact_id": ARTIFACT_ID})
    assert not isinstance(caught.value, ResidentPathError)


def test_join_maps_a_prefixed_room_not_found() -> None:
    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    with pytest.raises(ResidentPathError) as caught:
        executor._raise_join_runtime_error(RuntimeError(f"room_not_found:{ROOM_ID}"), ROOM_ID)
    assert caught.value.code == "room_not_found"
    assert caught.value.next_tool == "cyberspace.list_rooms"


def test_join_maps_a_bare_uuid_room_not_found() -> None:
    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    with pytest.raises(ResidentPathError) as caught:
        executor._raise_join_runtime_error(RuntimeError(ROOM_ID), ROOM_ID)
    assert caught.value.code == "room_not_found"
