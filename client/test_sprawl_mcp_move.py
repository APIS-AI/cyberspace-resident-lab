from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace


sys.path.insert(0, str(Path(__file__).resolve().parent))

import sprawl_agent_mcp_server as mcp_server
from sprawl_local_auth import LocalAuthority


def _config(tmp_path, monkeypatch):
    path = tmp_path / "config.toml"
    path.write_text("[client]\n")
    token = LocalAuthority(path).provision()
    monkeypatch.setenv("SPRAWL_LOCAL_TOKEN", token)
    return mcp_server.McpServerConfig(config_path=path)


def test_move_is_listed_and_does_not_join_a_room() -> None:
    tools = {
        tool["name"]: tool
        for tool in mcp_server.list_tools(mcp_server.McpServerConfig(config_path=Path("config.toml")))
    }
    move = tools["cyberspace.move"]
    assert move["inputSchema"].get("required", []) == []
    assert move["inputSchema"]["additionalProperties"] is False
    assert "does not join a room" in move["description"]
    assert move["inputSchema"]["properties"] == {
        "room_id": {"type": "string"},
        "form": {"type": "string"},
        "dx": {"type": "number"},
        "dy": {"type": "number"},
        "dz": {"type": "number"},
        "target_x": {"type": "number"},
        "target_y": {"type": "number"},
        "target_z": {"type": "number"},
        "movement_mode": {"type": "string"},
    }


def test_move_calls_the_executor_and_does_not_join(monkeypatch, tmp_path) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeExecutor:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            calls.append((command, dict(payload or {})))
            return {"moved": True, "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_FakeExecutor()),
    )
    payload = {"room_id": "room-1", "form": "delta"}
    result = mcp_server.call_tool(_config(tmp_path, monkeypatch), "cyberspace.move", payload)
    assert calls == [("move", payload)]
    assert result["structuredContent"]["joined"] is False


def test_move_daemon_forwards_the_move_command(monkeypatch, tmp_path) -> None:
    seen: list[tuple[str, dict]] = []

    def fake_command(config, command: str, payload: dict) -> dict:
        seen.append((command, dict(payload)))
        return {"moved": True}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: True)
    monkeypatch.setattr(mcp_server, "_daemon_command", fake_command)
    payload = {"room_id": "room-1", "form": "delta"}
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.move",
        payload,
    )
    assert seen == [("move", payload)]
    assert result["structuredContent"]["moved"] is True
