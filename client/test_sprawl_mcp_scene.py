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


def test_scene_is_listed_and_does_not_require_a_room() -> None:
    tools = {
        tool["name"]: tool
        for tool in mcp_server.list_tools(mcp_server.McpServerConfig(config_path=Path("config.toml")))
    }
    scene = tools["cyberspace.scene"]
    assert scene["inputSchema"].get("required", []) == []
    assert "current_room" in scene["description"]
    assert "does not join" in scene["description"]
    assert "Public" in scene["description"]


def test_scene_calls_the_executor_and_does_not_join(monkeypatch, tmp_path) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeExecutor:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            calls.append((command, dict(payload or {})))
            return {"card": "current_room", "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_FakeExecutor()),
    )
    result = mcp_server.call_tool(_config(tmp_path, monkeypatch), "cyberspace.scene", {})
    assert calls == [("scene", {})]
    assert result["structuredContent"]["joined"] is False


def test_scene_daemon_forwards_the_scene_command(monkeypatch, tmp_path) -> None:
    seen: list[tuple[str, dict]] = []

    def fake_command(config, command: str, payload: dict) -> dict:
        seen.append((command, dict(payload)))
        return {"card": "world"}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: True)
    monkeypatch.setattr(mcp_server, "_daemon_command", fake_command)
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.scene",
        {"card": "world"},
    )
    assert seen == [("scene", {"card": "world"})]
    assert result["structuredContent"]["card"] == "world"
