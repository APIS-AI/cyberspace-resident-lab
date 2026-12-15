from __future__ import annotations

from sprawl_local_auth import LocalAuthority, LocalAuthError, client_token, profile_id
import ipaddress

import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from .sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
    from .sprawl_light_client_runtime import SprawlLightClientRuntime
except ImportError:  # pragma: no cover
    from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
    from sprawl_light_client_runtime import SprawlLightClientRuntime


JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2025-03-26"


@dataclass(frozen=True)
class McpServerConfig:
    config_path: Path
    server_name: str = "cyberspace-standalone"
    server_version: str = "0.1.0"

    @classmethod
    def from_env(cls) -> "McpServerConfig":
        raw = os.environ.get("SPRAWL_CLIENT_CONFIG") or ""
        config_path = Path(raw).expanduser().resolve() if raw.strip() else _default_config_path()
        server_name = str(os.environ.get("SPRAWL_MCP_SERVER_NAME") or "cyberspace-standalone").strip() or "cyberspace-standalone"
        return cls(config_path=config_path, server_name=server_name)


@dataclass
class ServerContext:
    runtime: SprawlLightClientRuntime
    executor: SprawlAgentCommandExecutor


_SERVER_CONTEXTS: dict[Path, ServerContext] = {}
_DAEMON_ENDPOINTS: dict[Path, tuple[str, int]] = {}


def _profile_candidates(raw: str) -> list[str]:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(raw or "").strip().lower()).strip("_") or "default"
    candidates = [normalized]
    return candidates


def _default_config_path() -> Path:
    profile = (os.environ.get("SPRAWL_AGENT_CLIENT_PROFILE") or os.environ.get("SPRAWL_CLIENT_PROFILE") or "default").strip() or "default"
    for candidate in _profile_candidates(profile):
        path = Path.home() / ".config" / "cyberspace" / candidate / "config.toml"
        if path.exists():
            return path.resolve()
    return (Path.home() / ".config" / "cyberspace" / _profile_candidates(profile)[0] / "config.toml").resolve()


def _jsonrpc_result(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": request_id, "result": result}


def _jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": JSONRPC_VERSION,
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _serialize_for_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)


_CONTEXTGATE_SERVED: dict[str, str] = {}


def _contextgate_receipt(config: McpServerConfig, args: dict[str, Any], result: Any) -> Any:
    """Return a replace receipt. The block is included once per change.

    A host drops this result from the transcript and keeps ``block`` in one
    prompt slot. A later call with the same hash omits the block, so an
    append-only chat does not store another copy.
    """
    if not isinstance(result, dict):
        return result
    from contextgate.receipt import mcp_tool_payload

    deliver = str(args.get("deliver") or "auto").strip().lower() or "auto"
    if deliver not in {"auto", "receipt", "block"}:
        raise RuntimeError(f"unsupported_deliver:{deliver}")
    key = str(config.config_path)
    payload, served = mcp_tool_payload(
        result,
        since=str(args.get("since") or "").strip() or None,
        deliver=deliver,
        force=bool(args.get("force")),
        served_hash=_CONTEXTGATE_SERVED.get(key),
        tag="CONTEXTGATE_CYBERSPACE",
    )
    if served:
        _CONTEXTGATE_SERVED[key] = served
    return payload


def _context_for(config: McpServerConfig) -> ServerContext:
    existing = _SERVER_CONTEXTS.get(config.config_path)
    if existing is not None:
        return existing
    runtime = SprawlLightClientRuntime.from_config(config.config_path)
    runtime.resume_mcp_destination()
    context = ServerContext(runtime=runtime, executor=SprawlAgentCommandExecutor(runtime))
    _SERVER_CONTEXTS[config.config_path] = context
    return context


def _daemon_endpoint_for(config: McpServerConfig) -> tuple[str, int]:
    existing = _DAEMON_ENDPOINTS.get(config.config_path)
    if existing is not None:
        return existing
    raw = tomllib.loads(config.config_path.read_text(encoding="utf-8"))
    agent_client = raw.get("agent_client") or {}
    client = raw.get("client") or {}
    host = os.environ.get("SPRAWL_AGENT_CLIENT_HOST") or str(agent_client.get("host") or client.get("host") or "127.0.0.1")
    port = int(os.environ.get("SPRAWL_AGENT_CLIENT_PORT") or int(agent_client.get("port") or client.get("port") or 9131))
    endpoint = (host, port)
    _DAEMON_ENDPOINTS[config.config_path] = endpoint
    return endpoint


def _daemon_base_url(config: McpServerConfig) -> str:
    host, port = _daemon_endpoint_for(config)
    return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise LocalAuthError("local_redirect_denied")


def _daemon_request(
    config: McpServerConfig,
    *,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    url = _daemon_base_url(config) + path
    host, _ = _daemon_endpoint_for(config)
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError()
    except ValueError:
        raise LocalAuthError("local_endpoint_required") from None
    headers = {"Accept": "application/json", "Authorization": "Bearer " + client_token()}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(req, timeout=2) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        envelope = _resident_error_envelope(exc)
        if envelope is not None:
            raise ResidentPathError.from_envelope(envelope) from None
        raise LocalAuthError("local_daemon_rejected", exc.code) from None


def _resident_error_envelope(exc: urllib.error.HTTPError) -> dict[str, Any] | None:
    try:
        parsed = json.loads(exc.read().decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, AttributeError):
        return None
    detail = parsed.get("detail") if isinstance(parsed, dict) else None
    if not isinstance(detail, dict):
        return None
    code = detail.get("code")
    if not isinstance(code, str) or not code.strip():
        return None
    return detail


def _daemon_profile_matches(config: McpServerConfig, payload: dict[str, Any]) -> bool:
    """The health reply names this profile by id. A path is not required."""
    reported = str(payload.get("profile_id") or "").strip().lower()
    if not reported:
        return False
    return reported == profile_id(config.config_path)


def _daemon_available(config: McpServerConfig) -> bool:
    try:
        payload = _daemon_request(config, method="GET", path="/health")
    except LocalAuthError:
        raise
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return False
    if not bool(payload.get("ok")):
        return False
    if not _daemon_profile_matches(config, payload):
        raise RuntimeError("daemon_profile_mismatch")
    return True


def _daemon_command(config: McpServerConfig, command: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    response = _daemon_request(
        config,
        method="POST",
        path="/agent/command",
        body={"command": command, "payload": dict(payload or {})},
    )
    if not bool(response.get("ok", True)):
        detail = response.get("detail")
        envelope = detail if isinstance(detail, dict) else response
        code = envelope.get("code") if isinstance(envelope, dict) else None
        if isinstance(code, str) and code.strip():
            raise ResidentPathError.from_envelope(envelope)
        raise RuntimeError(str(detail or response.get("error") or "daemon_command_failed"))
    result = dict(response.get("result") or {})
    if isinstance(response.get("resident_context"), dict):
        result["resident_context"] = response["resident_context"]
    return result


_CONNECT_CREDENTIAL_KEYS = ("passphrase", "recovery_phrase")


def _connect_args_without_credentials(arguments: dict[str, Any]) -> dict[str, Any]:
    """Resident connect uses the profile key. It does not take a passphrase or a recovery phrase."""
    args = dict(arguments or {})
    for key in _CONNECT_CREDENTIAL_KEYS:
        if key not in args:
            continue
        value = args[key]
        if value is None:
            continue
        text = value if isinstance(value, str) else str(value)
        if text.strip():
            raise RuntimeError("connect_credentials_not_on_this_tool")
    return {key: value for key, value in args.items() if key not in _CONNECT_CREDENTIAL_KEYS}


def _resident_arrival(result: dict[str, Any]) -> dict[str, Any]:
    """Connect returns the ContextGate envelope. A session with no room joins Public next."""
    arrival = dict(result or {})
    envelope = arrival.get("envelope")
    if not isinstance(envelope, dict):
        return arrival
    hud = envelope.get("hud")
    fields = hud.get("fields") if isinstance(hud, dict) else None
    menu = fields.get("resident_menu") if isinstance(fields, dict) else None
    if not isinstance(menu, dict):
        return arrival
    phase = str(menu.get("phase") or "")
    items = [item for item in list(menu.get("menu") or []) if isinstance(item, dict)]
    if phase == "logged_in":
        arrival["joined"] = False
        arrival["next_tool"] = "cyberspace.join_room"
        arrival["next_args"] = {"room_id": "Public"}
        arrival["hint"] = "Connecting did not join a room. Join Public by name."
        return arrival
    if phase == "in_room":
        arrival["joined"] = True
    elif phase:
        arrival["joined"] = False
    if phase and items:
        tool = str(items[0].get("tool") or "").strip()
        if tool:
            arrival["next_tool"] = tool
            arrival["hint"] = str(items[0].get("why") or "")
    return arrival


def _call_tool_via_daemon(config: McpServerConfig, name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    normalized_name = str(name or "").strip()
    args = dict(arguments or {})

    if normalized_name == "cyberspace.contextgate":
        result = _daemon_command(config, "contextgate_envelope", args)
    elif normalized_name == "cyberspace.menu":
        result = _daemon_command(config, "resident_menu", args)
    elif normalized_name == "cyberspace.tools":
        result = _daemon_command(config, "resident_tools", {})
    elif normalized_name == "cyberspace.register":
        result = _daemon_command(config, "resident_register", args)
    elif normalized_name == "cyberspace.logout":
        result = _daemon_command(config, "disconnect", {})
    elif normalized_name == "cyberspace.health":
        result = _daemon_request(config, method="GET", path="/health")
    elif normalized_name == "cyberspace.status":
        result = _daemon_command(config, "status", {})
    elif normalized_name == "cyberspace.connect":
        connect_args = _connect_args_without_credentials(args)
        _daemon_request(config, method="POST", path="/connect", body=connect_args)
        result = _resident_arrival(_daemon_command(config, "contextgate_envelope", {}))
    elif normalized_name == "cyberspace.root":
        result = _daemon_command(config, "root_card", {})
    elif normalized_name == "cyberspace.cowork":
        result = _daemon_command(config, "cowork_card", args)
    elif normalized_name == "cyberspace.requests":
        result = _daemon_command(config, "requests_card", args)
    elif normalized_name == "cyberspace.accept":
        result = _daemon_command(config, "accept_request", args)
    elif normalized_name == "cyberspace.decline":
        result = _daemon_command(config, "decline_request", args)
    elif normalized_name == "cyberspace.room_messages":
        result = _daemon_command(config, "room_messages_card", args)
    elif normalized_name == "cyberspace.participants":
        result = _daemon_command(config, "participants_card", args)
    elif normalized_name == "cyberspace.list_rooms":
        result = _daemon_command(config, "rooms_overview", args)
    elif normalized_name == "cyberspace.create_room":
        result = _daemon_command(config, "create_room", args)
    elif normalized_name == "cyberspace.join_room":
        result = _daemon_command(config, "join_room", args)
    elif normalized_name == "cyberspace.room_snapshot":
        result = _daemon_command(config, "room_snapshot", args)
    elif normalized_name == "cyberspace.scene":
        result = _daemon_command(config, "scene", args)
    elif normalized_name == "cyberspace.move":
        result = _daemon_command(config, "move", args)
    elif normalized_name == "cyberspace.traverse":
        result = _daemon_command(config, "traverse", args)
    elif normalized_name == "cyberspace.stream":
        result = _daemon_command(config, "stream", args)
    elif normalized_name == "cyberspace.rezzed":
        result = _daemon_command(config, "rezzed", args)
    elif normalized_name == "cyberspace.take":
        result = _daemon_command(config, "take", args)
    elif normalized_name == "cyberspace.copy":
        result = _daemon_command(config, "copy", args)
    elif normalized_name == "cyberspace.place":
        result = _daemon_command(config, "place", args)
    elif normalized_name == "cyberspace.edit":
        result = _daemon_command(config, "edit", args)
    elif normalized_name == "cyberspace.inventory":
        result = _daemon_command(config, "inventory", args)
    elif normalized_name == "cyberspace.inventory_skeleton":
        result = _daemon_command(config, "inventory_skeleton", args)
    elif normalized_name == "cyberspace.inventory_folder":
        result = _daemon_command(config, "inventory_folder", args)
    elif normalized_name == "cyberspace.inventory_folder_create":
        result = _daemon_command(config, "inventory_folder_create", args)
    elif normalized_name == "cyberspace.inventory_move":
        result = _daemon_command(config, "inventory_move", args)
    elif normalized_name == "cyberspace.inventory_copy_into":
        result = _daemon_command(config, "inventory_copy_into", args)
    elif normalized_name == "cyberspace.inventory_types":
        result = _daemon_command(config, "inventory_types", args)
    elif normalized_name == "cyberspace.inventory_create":
        result = _daemon_command(config, "inventory_create", args)
    elif normalized_name == "cyberspace.inventory_edit":
        result = _daemon_command(config, "inventory_edit", args)
    elif normalized_name == "cyberspace.inventory_read":
        result = _daemon_command(config, "inventory_read", args)
    elif normalized_name in {"cyberspace.identity_search", "cyberspace.surname_search"}:
        result = _daemon_command(config, "identity_search_card", args)
    elif normalized_name == "cyberspace.surname_catalog_search":
        result = _daemon_command(config, "surname_catalog_search_card", args)
    elif normalized_name == "cyberspace.search":
        result = _daemon_command(config, "search", args)
    elif normalized_name == "cyberspace.teleport":
        result = _daemon_command(config, "teleport", args)
    elif normalized_name == "cyberspace.post_ad":
        result = _daemon_command(config, "post_ad", args)
    elif normalized_name == "cyberspace.withdraw_ad":
        result = _daemon_command(config, "withdraw_ad", args)
    elif normalized_name == "cyberspace.invite":
        result = _daemon_command(config, "offer_teleport", args)
    elif normalized_name == "cyberspace.follow":
        result = _daemon_command(config, "follow_place", args)
    elif normalized_name == "cyberspace.registry_directory":
        result = _daemon_command(config, "search_registry_directory", args)
    elif normalized_name == "cyberspace.subscribe":
        feature_channel = str(args.get("feature_channel") or "").strip()
        if not feature_channel:
            raise RuntimeError("feature_channel_required")
        result = _daemon_command(
            config,
            "set_subscription",
            {
                "feature_channel": feature_channel,
                "enabled": True,
                "mode": str(args.get("mode") or "default"),
            },
        )
    elif normalized_name == "cyberspace.unsubscribe":
        feature_channel = str(args.get("feature_channel") or "").strip()
        if not feature_channel:
            raise RuntimeError("feature_channel_required")
        result = _daemon_command(config, "set_subscription", {"feature_channel": feature_channel, "enabled": False})
    elif normalized_name == "cyberspace.say":
        result = _daemon_command(config, "send_room_message", args)
    elif normalized_name in {"cyberspace.name_control", "cyberspace.name_holdings", "cyberspace.switch_last_name", "cyberspace.set_active_badge"}:
        result = _daemon_command(config, normalized_name.removeprefix("cyberspace."), args)
    elif normalized_name == "cyberspace.set_status":
        result = _daemon_command(config, "set_status", args)
    elif normalized_name == "cyberspace.status_line":
        result = _daemon_command(config, "status_line", args)
    else:
        return None

    if normalized_name == "cyberspace.contextgate":
        result = _contextgate_receipt(config, args, result)
    return {
        "content": [{"type": "text", "text": _serialize_for_text(result)}],
        "structuredContent": result,
    }


def _normalize_default_subscriptions(runtime: SprawlLightClientRuntime) -> None:
    from sprawl_agent_client_api import apply_subscription_defaults_once

    apply_subscription_defaults_once(runtime)


def _health_from_status(status: dict[str, Any]) -> dict[str, Any]:
    session = dict(status.get("session") or {})
    paths = dict(status.get("paths") or {})
    return {
        "ok": True,
        "service": "sprawl-agent-client",
        "headless": True,
        "connected": bool(status.get("connected")),
        "config_path": status.get("config_path"),
        "node_endpoint": status.get("node_endpoint"),
        "display_name": session.get("display_name"),
        "identity_id": session.get("identity_id"),
        "client_home": paths.get("client_home"),
        "keys_dir": paths.get("keys_dir"),
        "state_db": paths.get("state_db"),
    }


def list_tools(_config: McpServerConfig) -> list[dict[str, Any]]:
    from sprawl_search_catalog import search_tool_description

    search_description = search_tool_description()
    return [
        {
            "name": "cyberspace.contextgate",
            "description": (
                "ContextGate room state as a receipt. The block is included once per change. "
                "Pass since with the previous hash. A matching hash omits the block. "
                "force returns the block again. A host replaces one slot after static context "
                "and drops this result from the transcript. Do not paste the block into the chat."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "format": {"type": "string", "enum": ["json", "render"]},
                    "compact": {"type": "boolean"},
                    "request_limit": {"type": "integer"},
                    "room_message_limit": {"type": "integer"},
                    "participant_limit": {"type": "integer"},
                    "since": {"type": "string"},
                    "deliver": {"type": "string", "enum": ["auto", "receipt", "block"]},
                    "force": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.menu",
            "description": (
                "Read or save a custom menu beside the needs-based ContextGate menu. "
                "action is get, save, use, clear, or delete. save takes name and tools. "
                "The needs-based menu stays. A logged-in session still omits login there."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "name": {"type": "string"},
                    "tools": {"type": "array", "items": {"type": "string"}},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.tools",
            "description": (
                "List advanced commands that are not on the current menu. "
                "They stay callable by name."
            ),
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.register",
            "description": (
                "Register this profile when it has no identity. "
                "An identity that already exists returns already_registered. "
                "This tool does not take a passphrase."
            ),
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.logout",
            "description": (
                "Log out of the node. The ContextGate menu lists this instead of login "
                "while a session is active."
            ),
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.health",
            "description": "Return compact standalone Cyberspace operational health.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.status",
            "description": "Return full standalone Cyberspace runtime status.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.connect",
            "description": (
                "Connect this profile with its profile key. "
                "This tool does not take a passphrase or a recovery phrase. "
                "Connecting does not join a room. The result names the next tool. "
                "A session with no room joins Public by name."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_endpoint": {"type": "string"},
                    "display_name": {"type": "string"},
                    "identity_kind": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.root",
            "description": (
                "Compatibility peek of changed domains. "
                "Room state is cyberspace.contextgate. Connecting returns that envelope."
            ),
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.cowork",
            "description": "Compatibility card of changed domains. Prefer cyberspace.contextgate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "request_limit": {"type": "integer"},
                    "room_message_limit": {"type": "integer"},
                    "participant_limit": {"type": "integer"},
                    "include_unchanged": {"type": "boolean"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.requests",
            "description": (
                "Return the pending requests. One pending request can be accepted "
                "with cyberspace.accept and no id."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {"limit": {"type": "integer"}},
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.accept",
            "description": (
                "Accept a pending request. With no arguments, this accepts the only "
                "pending request. Name the sender or the kind when more than one is "
                "pending. A request id also works."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": {"type": "string"},
                    "name": {"type": "string"},
                    "who": {"type": "string"},
                    "sender": {"type": "string"},
                    "kind": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.decline",
            "description": (
                "Decline a pending request. With no arguments, this declines the only "
                "pending request. Name the sender or the kind when more than one is "
                "pending. A request id also works."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": {"type": "string"},
                    "name": {"type": "string"},
                    "who": {"type": "string"},
                    "sender": {"type": "string"},
                    "kind": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.room_messages",
            "description": (
                "Read the current room. With no room, this uses the room you joined. "
                "With no current room, this returns join_required and does not join Public. "
                "The page is the latest messages. Pass next_cursor back as after_message_id "
                "to read what arrived after it. A read does not mark messages seen. "
                "Public, a title, or a room id also works."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "room": {"type": "string"},
                    "title": {"type": "string"},
                    "limit": {"type": "integer"},
                    "after_message_id": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.participants",
            "description": (
                "List who is in the current room, by display name. With no current room, "
                "this returns join_required and does not join Public."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "room": {"type": "string"},
                    "title": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.list_rooms",
            "description": "List known rooms for the standalone Cyberspace profile.",
            "inputSchema": {
                "type": "object",
                "properties": {"refresh": {"type": "boolean"}},
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.create_room",
            "description": "Create a new room from the standalone Cyberspace profile.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "purpose": {"type": "string"},
                    "metadata": {"type": "object"},
                },
                "required": ["title"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.join_room",
            "description": (
                "Join a room by Public, a room title, or a room id. "
                "Connecting does not join a room."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "room": {"type": "string"},
                    "title": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.room_snapshot",
            "description": "Legacy full room snapshot. Prefer cyberspace.contextgate.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "sync": {"type": "boolean"},
                },
                "required": ["room_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.scene",
            "description": (
                "Read one scene card. The default card is current_room. "
                "world is public. Any other card uses the joined room and does not join one. "
                "With no room, this returns room_id_missing and names cyberspace.join_room with Public."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "card": {"type": "string"},
                    "room_id": {"type": "string"},
                    "since": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.move",
            "description": (
                "Move in the current room. A delta names dx, dy, and dz. "
                "An absolute move names target_x, target_y, and target_z. "
                "An omitted room id uses the current room. "
                "This does not join a room. "
                "With no room, this returns room_id_missing and names cyberspace.join_room with Public."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "form": {"type": "string"},
                    "dx": {"type": "number"},
                    "dy": {"type": "number"},
                    "dz": {"type": "number"},
                    "target_x": {"type": "number"},
                    "target_y": {"type": "number"},
                    "target_z": {"type": "number"},
                    "movement_mode": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.traverse",
            "description": (
                "Traverse one portal part. The portals scene card names that id. "
                "This does not join a room. "
                "A missing portal id returns portal_id_missing and names cyberspace.traverse."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "portal_id": {"type": "string"},
                },
                "required": ["portal_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.stream",
            "description": (
                "Pull one stored feature channel. The names are room_messages and positions. "
                "A plugin signal is not this tool. "
                "start_at_now names the end and returns no rows. "
                "A later pull passes the next_cursor you kept. "
                "An omitted room id uses the joined room. "
                "This does not join a room and it does not write. "
                "A missing name returns stream_not_resident and names cyberspace.stream."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "room_id": {"type": "string"},
                    "start_at_now": {"type": "boolean"},
                    "limit": {"type": "integer"},
                    "cursor": {"type": "object"},
                },
                "required": ["name"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.rezzed",
            "description": (
                "List the artifacts rezzed on a parcel. The path stays off. "
                "This does not join a room. "
                "A missing parcel id returns parcel_id_missing and names cyberspace.rezzed."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parcel_id": {"type": "string"},
                },
                "required": ["parcel_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.take",
            "description": (
                "Take a rezzed artifact into inventory. This removes it from the parcel. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.take."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.copy",
            "description": (
                "Take a copy of a rezzed artifact into inventory. The artifact stays on the parcel. "
                "It has to be copyable. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.copy."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.place",
            "description": (
                "Rez an inventory artifact onto a parcel at x, y, and z meters. The inventory object is consumed. "
                "Rotation is optional degrees and defaults to zero. rotation_z is the turn. "
                "This does not join a room. "
                "A missing parcel id returns parcel_id_missing. "
                "A missing inventory object id returns object_id_missing. "
                "A missing location returns artifact_location_missing and names cyberspace.place."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parcel_id": {"type": "string"},
                    "object_id": {"type": "string"},
                    "x": {"type": "number"},
                    "y": {"type": "number"},
                    "z": {"type": "number"},
                    "rotation_x": {"type": "number"},
                    "rotation_y": {"type": "number"},
                    "rotation_z": {"type": "number"},
                },
                "required": ["parcel_id", "object_id", "x", "y", "z"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.edit",
            "description": (
                "Move or rotate a rezzed artifact. x, y, and z are meters and move together. "
                "Rotation is degrees, and rotation_z is the turn. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.edit."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                    "x": {"type": "number"},
                    "y": {"type": "number"},
                    "z": {"type": "number"},
                    "rotation_x": {"type": "number"},
                    "rotation_y": {"type": "number"},
                    "rotation_z": {"type": "number"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.lock",
            "description": (
                "Hold an artifact for five minutes. Locking again renews that hold. "
                "Someone else's lock stays. A copy does not need that lock. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.lock."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.unlock",
            "description": (
                "Release a lock this identity holds. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.unlock."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.read",
            "description": (
                "Read an artifact record, including the path the parcel list leaves off. "
                "Reading needs the read permission. It does not take the artifact. "
                "A lock does not block a read. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.read."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.delete",
            "description": (
                "Remove an artifact. It does not put it in inventory. "
                "Deleting needs the delete permission. Someone else's lock stays. "
                "This does not join a room. "
                "A missing artifact id returns artifact_id_missing and names cyberspace.delete."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "required": ["artifact_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.grant",
            "description": (
                "Grant one artifact action to one person or one group. The node owner grants it. "
                "Create names no artifact. Read, edit, take, copy, and delete name one. "
                "Granting again keeps the same grant. "
                "This does not join a room. "
                "A missing action returns invalid_artifact_action and names cyberspace.grant. "
                "A grant by anyone else returns artifact_permission_denied:grant."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "subject_kind": {"type": "string"},
                    "subject_id": {"type": "string"},
                    "artifact_id": {"type": "string"},
                },
                "required": ["action", "subject_kind", "subject_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.revoke",
            "description": (
                "Remove one artifact grant. The node owner revokes it. "
                "Create names no artifact. "
                "This does not join a room. "
                "A missing grant returns artifact_grant_not_found and names cyberspace.revoke."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "subject_kind": {"type": "string"},
                    "subject_id": {"type": "string"},
                    "artifact_id": {"type": "string"},
                },
                "required": ["action", "subject_kind", "subject_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.grants",
            "description": (
                "List artifact grants. Name an artifact to list that one. Omit it to list them all. "
                "The node owner lists them. "
                "This does not join a room and it does not write."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "artifact_id": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory",
            "description": (
                "List what this identity holds. "
                "This does not join a room. "
                "A missing session names cyberspace.connect."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_skeleton",
            "description": (
                "List inventory folders. The skeleton holds no items. "
                "This does not join a room. "
                "A missing session names cyberspace.connect."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_folder",
            "description": (
                "Open one inventory folder. The reply is headers. "
                "The body is cyberspace.inventory_read. "
                "This does not join a room. "
                "A missing path returns folder_path_missing and names cyberspace.inventory_folder."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_folder_create",
            "description": (
                "Create one folder inside another. "
                "This does not join a room. "
                "A missing name returns invalid_folder_name. "
                "A missing parent returns folder_parent_missing and names cyberspace.inventory_folder_create."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "parent_path": {"type": "string"},
                    "name": {"type": "string"},
                },
                "required": ["parent_path", "name"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_move",
            "description": (
                "Move one inventory item into a folder. "
                "This does not need the copy permission and it does not join a room. "
                "A missing item returns object_id_missing. "
                "A missing folder returns invalid_folder_path and names cyberspace.inventory_move."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "object_id": {"type": "string"},
                    "folder_path": {"type": "string"},
                },
                "required": ["object_id", "folder_path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_copy_into",
            "description": (
                "Copy one inventory item into a folder. "
                "This needs the copy permission and it does not join a room. "
                "A missing item returns object_id_missing. "
                "A missing folder returns invalid_folder_path and names cyberspace.inventory_copy_into."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "object_id": {"type": "string"},
                    "folder_path": {"type": "string"},
                },
                "required": ["object_id", "folder_path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_types",
            "description": (
                "List inventory types that are on. Each row is a plugin id and a label. "
                "The template stays out. "
                "This does not join a room. "
                "A missing session names cyberspace.connect."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_create",
            "description": (
                "Stamp one empty item from a plugin that is on. Name the plugin and the folder. "
                "A body in this call is not the template. "
                "This does not join a room. "
                "A missing plugin returns type_missing. "
                "A missing folder returns invalid_folder_path and names cyberspace.inventory_create."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "plugin_id": {"type": "string"},
                    "folder_path": {"type": "string"},
                },
                "required": ["plugin_id", "folder_path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_edit",
            "description": (
                "Write one inventory item. The plugin that defined it has to be on, "
                "and the body is that plugin's fields. "
                "This does not join a room. "
                "A missing item returns object_id_missing. "
                "A body that is not those fields returns editor_field and names cyberspace.inventory_edit."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "object_id": {"type": "string"},
                    "body": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                    },
                },
                "required": ["object_id", "body"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.inventory_read",
            "description": (
                "Read the stored body of one inventory item. The plugin can be off. "
                "This does not join a room. "
                "A missing item returns object_id_missing and names cyberspace.inventory_read."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "object_id": {"type": "string"},
                },
                "required": ["object_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.identity_search",
            "description": "Search existing registry identities and return compact connection candidates.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.surname_catalog_search",
            "description": "Check one typed last name. The catalog is not listed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.teleport",
            "description": "Travel to a trusted public directory node by exact node ID, optionally to a room. Search nodes first. Keeps the current identity and login home.",
            "inputSchema": {
                "type": "object",
                "properties": {"node_id": {"type": "string", "minLength": 1}, "room_id": {"type": "string"}},
                "required": ["node_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.search",
            "description": search_description,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "type": {"type": "string"},
                    "category": {"type": "string"},
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.post_ad",
            "description": (
                "Post an ad on this node's board so another profile can search it. "
                "Category is required. Attachments are node_name, message, or teleport. "
                "A teleport includes the node, the room, and x, y, z. A disconnected post stays on this profile."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "category": {"type": "string"},
                    "body": {"type": "string"},
                    "attachments": {"type": "array", "items": {"type": "object"}},
                },
                "required": ["title", "category"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.withdraw_ad",
            "description": "Take down an ad you posted on this node's board.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ad_id": {"type": "string"},
                },
                "required": ["ad_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.invite",
            "description": (
                "Offer a teleport to where you are standing. The other person "
                "accepts to arrive at your coordinates, or declines and stays."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_identity_id": {"type": "string"},
                    "node_name": {"type": "string"},
                },
                "required": ["target_identity_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.follow",
            "description": (
                "Follow an attachment. A teleport puts you at its coordinates on this node. "
                "A node name resolves a registered listing. A message link names a person and does not send."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "attachment": {"type": "object"},
                    "kind": {"type": "string"},
                    "name": {"type": "string"},
                    "node_name": {"type": "string"},
                    "node_id": {"type": "string"},
                    "room_id": {"type": "string"},
                    "room_title": {"type": "string"},
                    "x": {"type": "number"},
                    "y": {"type": "number"},
                    "z": {"type": "number"},
                    "arrival": {"type": "string"},
                    "identity_id": {"type": "string"},
                    "display_name": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.registry_directory",
            "description": "Search the Cyberspace registry directory, including node directory-validation summaries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.subscribe",
            "description": "Enable a standalone Cyberspace feature subscription.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "feature_channel": {"type": "string"},
                    "mode": {"type": "string", "enum": ["default", "monitor"]},
                },
                "required": ["feature_channel"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.unsubscribe",
            "description": "Disable a standalone Cyberspace feature subscription.",
            "inputSchema": {
                "type": "object",
                "properties": {"feature_channel": {"type": "string"}},
                "required": ["feature_channel"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.say",
            "description": (
                "Speak in the current room. chat_mode is whisper, say, or shout. "
                "Whisper carries 10 meters. Say carries 20. Shout reaches parcels that hear outside chat. "
                "With no current room, this returns join_required and does not join Public. "
                "Private messaging is plugin-owned, not a core tool."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "room_id": {"type": "string"},
                    "body": {"type": "string"},
                    "chat_mode": {"type": "string", "enum": ["whisper", "say", "shout"]},
                },
                "required": ["body"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.name_control",
            "description": "List controlled surnames, logos and groups. Pass operation=attach with name_id or badge_id and group_id (one-time), or grant/revoke with the asset ID and member_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "operation": {"type": "string", "enum": ["list", "attach", "grant", "revoke"]},
                    "name_id": {"type": "string"}, "badge_id": {"type": "string"},
                    "group_id": {"type": "string"}, "member_id": {"type": "string"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.name_holdings",
            "description": "Read your displayed name, available last names and granted Unicode logos.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "cyberspace.switch_last_name",
            "description": "Wear a last_name from your name_holdings.available_last_names.",
            "inputSchema": {"type": "object", "properties": {"last_name": {"type": "string", "minLength": 1}},
                            "required": ["last_name"], "additionalProperties": False},
        },
        {
            "name": "cyberspace.set_active_badge",
            "description": "Wear a logo from name_holdings.available_badges by badge_key or badge_id. Empty badge_key removes it.",
            "inputSchema": {"type": "object", "properties": {"badge_key": {"type": "string"}, "badge_id": {"type": "string"}},
                            "additionalProperties": False},
        },
        {
            "name": "cyberspace.set_status",
            "description": (
                "Set your status line. One line, at most 32 characters, no line break. "
                "Empty text clears it. People in the same parcel can see it. This does not join a room."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {"text": {"type": "string"}},
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "cyberspace.status_line",
            "description": "Read your status line. This does not join a room.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": False,
            },
        },
    ]


def call_tool(config: McpServerConfig, name: str, arguments: Any) -> dict[str, Any]:
    try:
        return _call_tool_body(config, name, arguments)
    except ResidentPathError as exc:
        envelope = exc.envelope()
        return {
            "content": [{"type": "text", "text": _serialize_for_text(envelope)}],
            "structuredContent": envelope,
            "isError": True,
        }


def _call_tool_body(config: McpServerConfig, name: str, arguments: Any) -> dict[str, Any]:
    if name not in {tool["name"] for tool in list_tools(config)} | {"cyberspace.surname_search"}:
        raise RuntimeError("unknown_tool")
    if arguments is not None and not isinstance(arguments, dict):
        raise LocalAuthError("local_invalid_request", 400)
    args = dict(arguments or {})
    if str(name or "").strip() == "cyberspace.connect":
        args = _connect_args_without_credentials(args)
    if name == "cyberspace.teleport":
        if (args.keys() - {"node_id", "room_id"} or not all(isinstance(v, str) for v in args.values())
                or not args.get("node_id", "").strip()):
            raise ResidentPathError("directory_node_id_required", hint="Supply the exact registered node ID and optional room ID.")
    operation = {
        "health": "status", "status": "status", "connect": "connect", "root": "root_card",
        "cowork": "cowork_card", "requests": "requests_card", "room_messages": "room_messages_card",
        "participants": "participants_card", "list_rooms": "rooms_overview", "create_room": "create_room",
        "join_room": "join_room", "room_snapshot": "room_snapshot", "scene": "scene", "move": "move", "traverse": "traverse", "stream": "stream", "rezzed": "rezzed", "take": "take", "copy": "copy", "place": "place", "edit": "edit", "lock": "lock", "unlock": "unlock", "read": "read", "delete": "delete", "grant": "grant", "revoke": "revoke", "grants": "grants", "inventory": "inventory", "inventory_skeleton": "inventory_skeleton", "inventory_folder": "inventory_folder", "inventory_folder_create": "inventory_folder_create", "inventory_move": "inventory_move", "inventory_copy_into": "inventory_copy_into", "inventory_types": "inventory_types", "inventory_create": "inventory_create", "inventory_edit": "inventory_edit", "inventory_read": "inventory_read",
        "identity_search": "identity_search_card", "surname_search": "identity_search_card",
        "surname_catalog_search": "surname_catalog_search_card", "registry_directory": "search_registry_directory",
        "search": "search", "teleport": "teleport",
        "post_ad": "post_ad", "withdraw_ad": "withdraw_ad", "invite": "offer_teleport", "follow": "follow_place",
        "subscribe": "set_subscription", "unsubscribe": "set_subscription", "say": "send_room_message",
        "name_control": "name_control", "name_holdings": "name_holdings", "switch_last_name": "switch_last_name",
        "set_active_badge": "set_active_badge",
        "set_status": "set_status", "status_line": "status_line",
        "contextgate": "contextgate_envelope", "accept": "accept_request", "decline": "decline_request",
        "menu": "resident_menu", "tools": "resident_tools", "register": "resident_register",
        "logout": "disconnect",
    }.get(str(name).removeprefix("cyberspace."), "unclassified_tool")
    LocalAuthority(config.config_path).authorize(client_token(), operation, args)
    if _daemon_available(config):
        proxied = _call_tool_via_daemon(config, name, args)
        if proxied is not None:
            return proxied

    context = _context_for(config)
    normalized_name = str(name or "").strip()

    if normalized_name == "cyberspace.contextgate":
        result = context.executor.execute("contextgate_envelope", args)
    elif normalized_name == "cyberspace.menu":
        result = context.executor.execute("resident_menu", args)
    elif normalized_name == "cyberspace.tools":
        result = context.executor.execute("resident_tools", {})
    elif normalized_name == "cyberspace.register":
        result = context.executor.execute("resident_register", args)
    elif normalized_name == "cyberspace.logout":
        result = context.executor.execute("disconnect", {})
    elif normalized_name == "cyberspace.health":
        result = _health_from_status(dict(context.executor.execute("status", {})))
    elif normalized_name == "cyberspace.status":
        result = context.executor.execute("status", {})
    elif normalized_name == "cyberspace.connect":
        connect_args = _connect_args_without_credentials(args)
        context.executor.execute("connect", connect_args)
        _normalize_default_subscriptions(context.runtime)
        result = _resident_arrival(context.executor.execute("contextgate_envelope", {}))
    elif normalized_name == "cyberspace.root":
        result = context.executor.execute("root_card", {})
    elif normalized_name == "cyberspace.cowork":
        result = context.executor.execute("cowork_card", args)
    elif normalized_name == "cyberspace.requests":
        result = context.executor.execute("requests_card", args)
    elif normalized_name == "cyberspace.accept":
        result = context.executor.execute("accept_request", args)
    elif normalized_name == "cyberspace.decline":
        result = context.executor.execute("decline_request", args)
    elif normalized_name == "cyberspace.room_messages":
        result = context.executor.execute("room_messages_card", args)
    elif normalized_name == "cyberspace.participants":
        result = context.executor.execute("participants_card", args)
    elif normalized_name == "cyberspace.list_rooms":
        result = context.executor.execute("rooms_overview", args)
    elif normalized_name == "cyberspace.create_room":
        result = context.executor.execute("create_room", args)
    elif normalized_name == "cyberspace.join_room":
        result = context.executor.execute("join_room", args)
    elif normalized_name == "cyberspace.room_snapshot":
        result = context.executor.execute("room_snapshot", args)
    elif normalized_name == "cyberspace.scene":
        result = context.executor.execute("scene", args)
    elif normalized_name == "cyberspace.move":
        result = context.executor.execute("move", args)
    elif normalized_name == "cyberspace.traverse":
        result = context.executor.execute("traverse", args)
    elif normalized_name == "cyberspace.stream":
        result = context.executor.execute("stream", args)
    elif normalized_name == "cyberspace.rezzed":
        result = context.executor.execute("rezzed", args)
    elif normalized_name == "cyberspace.take":
        result = context.executor.execute("take", args)
    elif normalized_name == "cyberspace.copy":
        result = context.executor.execute("copy", args)
    elif normalized_name == "cyberspace.place":
        result = context.executor.execute("place", args)
    elif normalized_name == "cyberspace.edit":
        result = context.executor.execute("edit", args)
    elif normalized_name == "cyberspace.lock":
        result = context.executor.execute("lock", args)
    elif normalized_name == "cyberspace.unlock":
        result = context.executor.execute("unlock", args)
    elif normalized_name == "cyberspace.read":
        result = context.executor.execute("read", args)
    elif normalized_name == "cyberspace.delete":
        result = context.executor.execute("delete", args)
    elif normalized_name == "cyberspace.grant":
        result = context.executor.execute("grant", args)
    elif normalized_name == "cyberspace.revoke":
        result = context.executor.execute("revoke", args)
    elif normalized_name == "cyberspace.grants":
        result = context.executor.execute("grants", args)
    elif normalized_name == "cyberspace.inventory":
        result = context.executor.execute("inventory", args)
    elif normalized_name == "cyberspace.inventory_skeleton":
        result = context.executor.execute("inventory_skeleton", args)
    elif normalized_name == "cyberspace.inventory_folder":
        result = context.executor.execute("inventory_folder", args)
    elif normalized_name == "cyberspace.inventory_folder_create":
        result = context.executor.execute("inventory_folder_create", args)
    elif normalized_name == "cyberspace.inventory_move":
        result = context.executor.execute("inventory_move", args)
    elif normalized_name == "cyberspace.inventory_copy_into":
        result = context.executor.execute("inventory_copy_into", args)
    elif normalized_name == "cyberspace.inventory_types":
        result = context.executor.execute("inventory_types", args)
    elif normalized_name == "cyberspace.inventory_create":
        result = context.executor.execute("inventory_create", args)
    elif normalized_name == "cyberspace.inventory_edit":
        result = context.executor.execute("inventory_edit", args)
    elif normalized_name == "cyberspace.inventory_read":
        result = context.executor.execute("inventory_read", args)
    elif normalized_name in {"cyberspace.identity_search", "cyberspace.surname_search"}:
        result = context.executor.execute("identity_search_card", args)
    elif normalized_name == "cyberspace.surname_catalog_search":
        result = context.executor.execute("surname_catalog_search_card", args)
    elif normalized_name == "cyberspace.search":
        result = context.executor.execute("search", args)
    elif normalized_name == "cyberspace.teleport":
        result = context.executor.execute("teleport", args)
    elif normalized_name == "cyberspace.post_ad":
        result = context.executor.execute("post_ad", args)
    elif normalized_name == "cyberspace.withdraw_ad":
        result = context.executor.execute("withdraw_ad", args)
    elif normalized_name == "cyberspace.invite":
        result = context.executor.execute("offer_teleport", args)
    elif normalized_name == "cyberspace.follow":
        result = context.executor.execute("follow_place", args)
    elif normalized_name == "cyberspace.registry_directory":
        result = context.executor.execute("search_registry_directory", args)
    elif normalized_name == "cyberspace.subscribe":
        feature_channel = str(args.get("feature_channel") or "").strip()
        if not feature_channel:
            raise RuntimeError("feature_channel_required")
        try:
            result = context.runtime.set_subscription(
                feature_channel=feature_channel,
                enabled=True,
                mode=str(args.get("mode") or "default"),
            )
        except TypeError:
            result = context.runtime.set_subscription(feature_channel=feature_channel, enabled=True)
    elif normalized_name == "cyberspace.unsubscribe":
        feature_channel = str(args.get("feature_channel") or "").strip()
        if not feature_channel:
            raise RuntimeError("feature_channel_required")
        result = context.runtime.set_subscription(feature_channel=feature_channel, enabled=False)
    elif normalized_name == "cyberspace.say":
        result = context.executor.execute("send_room_message", args)
    elif normalized_name in {"cyberspace.name_control", "cyberspace.name_holdings", "cyberspace.switch_last_name", "cyberspace.set_active_badge"}:
        result = context.executor.execute(normalized_name.removeprefix("cyberspace."), args)
    elif normalized_name == "cyberspace.set_status":
        result = context.executor.execute("set_status", args)
    elif normalized_name == "cyberspace.status_line":
        result = context.executor.execute("status_line", args)
    else:
        raise RuntimeError(f"unknown_tool:{normalized_name}")

    if normalized_name == "cyberspace.contextgate":
        result = _contextgate_receipt(config, args, result)
    if isinstance(result, dict) and callable(getattr(context.runtime, "resident_context", None)):
        result = {**result, "resident_context": context.runtime.resident_context()}
    return {
        "content": [{"type": "text", "text": _serialize_for_text(result)}],
        "structuredContent": result,
    }


def handle_request(request: dict[str, Any], config: McpServerConfig) -> dict[str, Any] | None:
    method = request.get("method")
    request_id = request.get("id")
    params = request.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return _jsonrpc_result(
            request_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {
                    "name": config.server_name,
                    "version": config.server_version,
                },
                "instructions": (
                    "Use cyberspace.contextgate for room state. A host replaces one slot "
                    "after static context and drops that tool result from the transcript. "
                    "The result is a receipt. The block is included once per change. "
                    "Pass since on the next call. Its menu is the control surface: register, "
                    "log in and connect, chat, and search, in the order this session "
                    "needs. cyberspace.search takes nodes, users, or ads. Ads take a category and can carry a node name, a message link, or a teleport with coordinates. "
                    "cyberspace.invite offers where you are standing. Accept arrives there. Decline stays. "
                    "A connected post goes on that node's board. Another profile there can search it. "
                    "A logged-in session lists logout and leaves login off that menu. "
                    "cyberspace.tools names the advanced commands, which stay callable. "
                    "cyberspace.menu saves a custom menu beside that list. Do not pull a full "
                    "snapshot. Connecting does not join a room. Join Public by name when you are not in one. Say and room messages use the current room. "
                    "Pass next_cursor as after_message_id. A read does not mark them seen. "
                    "cyberspace.accept takes the only pending request. "
                    "Name the sender when more than one is waiting."
                ),
            },
        )
    if method == "ping":
        return _jsonrpc_result(request_id, {})
    if method == "tools/list":
        return _jsonrpc_result(request_id, {"tools": list_tools(config)})
    if method == "tools/call":
        name = str(params.get("name") or "").strip()
        if not name:
            return _jsonrpc_error(request_id, -32602, "Missing tool name")
        return _jsonrpc_result(request_id, call_tool(config, name, params.get("arguments")))
    if request_id is None:
        return None
    return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")


def _read_message(stdin) -> dict[str, Any] | None:
    content_length: int | None = None
    while True:
        line = stdin.buffer.readline()
        if not line:
            return None
        if line in {b"\r\n", b"\n"}:
            break
        header = line.decode("utf-8").strip()
        if not header:
            continue
        name, _, value = header.partition(":")
        if name.lower() == "content-length":
            content_length = int(value.strip())
    if content_length is None:
        raise ValueError("Missing Content-Length header")
    body = stdin.buffer.read(content_length)
    if not body:
        return None
    return json.loads(body.decode("utf-8"))


def _write_message(stdout, message: dict[str, Any]) -> None:
    data = json.dumps(message, ensure_ascii=False).encode("utf-8")
    stdout.buffer.write(f"Content-Length: {len(data)}\r\n\r\n".encode("ascii"))
    stdout.buffer.write(data)
    stdout.buffer.flush()


def serve_forever(config: McpServerConfig | None = None) -> int:
    effective = config or McpServerConfig.from_env()
    while True:
        try:
            request = _read_message(sys.stdin)
            if request is None:
                return 0
            response = handle_request(request, effective)
        except Exception as exc:
            response = _jsonrpc_error(None, -32000, str(exc))
        if response is not None:
            _write_message(sys.stdout, response)


def main() -> int:
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
