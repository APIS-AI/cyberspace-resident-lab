"""cyberspace.stream pulls one stored channel and does not join."""

from __future__ import annotations

import json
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


def test_stream_is_listed_after_traverse() -> None:
    tools = mcp_server.list_tools(mcp_server.McpServerConfig(config_path=Path("config.toml")))
    names = [tool["name"] for tool in tools]
    assert names.index("cyberspace.stream") == names.index("cyberspace.traverse") + 1
    stream = {tool["name"]: tool for tool in tools}["cyberspace.stream"]
    assert stream["inputSchema"]["required"] == ["name"]
    assert "room_messages" in stream["description"]
    assert "positions" in stream["description"]
    assert "does not join" in stream["description"]
    assert "does not write" in stream["description"]
    assert "stream_not_resident" in stream["description"]


def test_stream_calls_the_executor_and_does_not_join(monkeypatch, tmp_path) -> None:
    calls: list[tuple[str, dict]] = []

    class _FakeExecutor:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            calls.append((command, dict(payload or {})))
            return {"name": "room_messages", "items": [], "joined": False}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_FakeExecutor()),
    )
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.stream",
        {"name": "room_messages", "room_id": "room-1", "start_at_now": True},
    )
    assert calls == [
        ("stream", {"name": "room_messages", "room_id": "room-1", "start_at_now": True})
    ]
    assert result["structuredContent"]["joined"] is False


def test_stream_daemon_forwards_the_stream_command(monkeypatch, tmp_path) -> None:
    seen: list[tuple[str, dict]] = []

    def fake_command(config, command: str, payload: dict) -> dict:
        seen.append((command, dict(payload)))
        return {"name": "positions", "items": []}

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: True)
    monkeypatch.setattr(mcp_server, "_daemon_command", fake_command)
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.stream",
        {"name": "positions", "start_at_now": True},
    )
    assert seen == [("stream", {"name": "positions", "start_at_now": True})]
    assert result["structuredContent"]["name"] == "positions"


def test_an_expired_cursor_returns_the_boundary(monkeypatch, tmp_path) -> None:
    from sprawl_agent_command_executor import ResidentPathError

    class _Expired:
        def execute(self, command: str, payload: dict | None = None) -> dict:
            assert command == "stream"
            raise ResidentPathError(
                "cursor_expired",
                hint="That cursor is gone. Pull again from start_at_now.",
                next_tool="cyberspace.stream",
                next_args={"name": "room_messages", "start_at_now": True},
                detail={
                    "resynchronize": "start_at_now",
                    "retention_boundary": {"id": "m-1", "scope": "room-1"},
                },
            )

    monkeypatch.setattr(mcp_server, "_daemon_available", lambda config: False)
    monkeypatch.setattr(
        mcp_server,
        "_context_for",
        lambda config: SimpleNamespace(runtime=object(), executor=_Expired()),
    )
    result = mcp_server.call_tool(
        _config(tmp_path, monkeypatch),
        "cyberspace.stream",
        {"name": "room_messages", "cursor": {"id": "gone", "scope": "room-1"}},
    )
    assert result["isError"] is True
    body = result["structuredContent"]
    assert body["code"] == "cursor_expired"
    assert body["next_args"] == {"name": "room_messages", "start_at_now": True}
    assert body["detail"]["retention_boundary"] == {"id": "m-1", "scope": "room-1"}
    assert "join" not in json.dumps(body)
