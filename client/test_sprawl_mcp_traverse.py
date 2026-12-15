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


def test_traverse_requires_portal_id_and_does_not_join_a_room() -> None:
    tools = mcp_server.list_tools(mcp_server.McpServerConfig(config_path=Path("config.toml")))
    names = [tool["name"] for tool in tools]
    assert names.index("cyberspace.traverse") == names.index("cyberspace.move") + 1
    traverse = {tool["name"]: tool for tool in tools}["cyberspace.traverse"]
    assert traverse["inputSchema"]["required"] == ["portal_id"]
    assert traverse["inputSchema"]["additionalProperties"] is False
    assert traverse["inputSchema"]["properties"] == {
        "portal_id": {"type": "string"},
    }
    assert traverse["description"] == (
        "Traverse one portal part. The portals scene card names that id. "
        "This does not join a room. "
        "A missing portal id returns portal_id_missing and names cyberspace.traverse."
    )


def test_traverse_calls_the_executor_and_does_not_join(monkeypatch, tmp_path) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeExecutor:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            calls.append((command, dict(payload or {})))
            return {"traversed": True, "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_FakeExecutor()),
    )
    payload = {"portal_id": "portal-1"}
    result = mcp_server.call_tool(_config(tmp_path, monkeypatch), "cyberspace.traverse", payload)
    assert calls == [("traverse", payload)]
    assert "join_room" not in [command for command, _payload in calls]
    assert result["structuredContent"]["joined"] is False


def test_traverse_daemon_forwards_the_traverse_command(monkeypatch, tmp_path) -> None:
    seen: list[tuple[str, dict]] = []

    def fake_command(config, command: str, payload: dict) -> dict:
        seen.append((command, dict(payload)))
        return {"traversed": True}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: True)
    monkeypatch.setattr(mcp_server, "_daemon_command", fake_command)
    payload = {"portal_id": "portal-1"}
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.traverse",
        payload,
    )
    assert seen == [("traverse", payload)]
    assert "join_room" not in [command for command, _payload in seen]
    assert result["structuredContent"]["traversed"] is True
