from __future__ import annotations

from types import SimpleNamespace

from sprawl_agent_command_executor import SprawlAgentCommandExecutor
from sprawl_resident_menu import compose_menu


def _advanced_tools(state: dict) -> set[str]:
    return {item["tool"] for item in compose_menu(state)["advanced"]}


def test_edit_parcel_is_discoverable_in_the_menu() -> None:
    state = {"has_identity": True, "connected": True, "in_room": True, "pending": 0}
    assert "cyberspace.edit_parcel" in _advanced_tools(state)


def test_participants_is_handled_under_every_name_the_menu_and_agents_use() -> None:
    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    assert executor.can_handle("participants")
    assert executor.can_handle("room_participants")
    assert executor.can_handle("cyberspace.participants")
    assert executor.can_handle("participants_card")


def test_the_participants_alias_reaches_the_card() -> None:
    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    executor._caller_seen_signature = lambda data: None  # type: ignore[method-assign]
    executor._resident_read_room = lambda data: ("room-1", "Public")  # type: ignore[method-assign]
    executor._build_participants_card = lambda **kwargs: {  # type: ignore[method-assign]
        "items": [{"participant_id": "p-1"}],
        **kwargs,
    }
    executor._finish_resident_read = lambda card, title: card  # type: ignore[method-assign]
    result = executor.execute("cyberspace.participants", {"limit": 5})
    assert result["items"] == [{"participant_id": "p-1"}]
    assert result["room_id"] == "room-1"
    assert result["limit"] == 5


def test_canonical_resolves_the_menu_prefix_and_participants_aliases() -> None:
    from sprawl_local_auth import canonical

    assert canonical("cyberspace.participants") == "participants_card"
    assert canonical("participants") == "participants_card"
    assert canonical("room_participants") == "participants_card"


def test_the_agent_command_name_gate_accepts_the_participants_variants() -> None:
    from sprawl_local_auth import ALIASES, RESIDENT_COMMANDS, canonical

    executor = SprawlAgentCommandExecutor(SimpleNamespace())
    known = (
        set(executor.HANDLED_COMMANDS)
        | set(RESIDENT_COMMANDS)
        | set(ALIASES)
        | {"connect", "disconnect", "logout"}
    )
    for name in (
        "participants",
        "room_participants",
        "cyberspace.participants",
        "cyberspace.room_participants",
        "participants_card",
    ):
        assert name.lower() in known or canonical(name) in known, name
