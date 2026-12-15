"""Needs-based resident menu. The profile key and the node session stay where they are."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Any


MENU_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
MAX_MENUS = 8
MAX_TOOLS = 12

# tier basic: eligible for the needs-based menu. advanced: callable, not the default offer.
CATALOG: tuple[tuple[str, str, str], ...] = (
    ("cyberspace.register", "basic", "Register this profile."),
    ("cyberspace.surname_catalog_search", "basic", "Check one last name. The catalog is not listed."),
    ("cyberspace.connect", "basic", "Log in and connect to the node."),
    ("cyberspace.logout", "basic", "Log out. A live session does not list login."),
    ("cyberspace.join_room", "basic", "Join Public, a title, or a room id."),
    ("cyberspace.list_rooms", "basic", "See the rooms you can join."),
    ("cyberspace.room_messages", "basic", "Read the latest page. A read does not mark it seen."),
    ("cyberspace.say", "basic", "Speak in the current room. chat_mode is whisper, say, or shout."),
    ("cyberspace.set_status", "basic", "Set your status line. One line, at most 32 characters. Empty text clears it."),
    ("cyberspace.status_line", "advanced", "Read your status line. This does not join a room."),
    ("cyberspace.audible", "advanced", "Read the chat you can hear from where you stand. This does not join a room."),
    ("cyberspace.chat_policy", "advanced", "Read the node chat cap and this parcel's privacy. This does not join a room."),
    ("cyberspace.publish_sound", "advanced", "Ask who can hear a voice, a stream, a sound effect, or a plugin sound."),
    ("cyberspace.participants", "basic", "See who is in the current room."),
    ("cyberspace.scene", "basic", "Read the scene card for this room. This does not join a room."),
    ("cyberspace.move", "basic", "Move in this room. A delta names dx, dy, and dz. An omitted room id uses this room. This does not join a room."),
    ("cyberspace.traverse", "basic", "Traverse one portal part. The portals scene card names that id. This does not join a room."),
    ("cyberspace.stream", "advanced", "Pull room_messages or positions. start_at_now names the end. This does not join a room and it does not write."),
    ("cyberspace.rezzed", "advanced", "List artifacts rezzed on a parcel. The path stays off. This does not join a room."),
    ("cyberspace.take", "advanced", "Take a rezzed artifact into inventory. This removes it from the parcel."),
    ("cyberspace.copy", "advanced", "Take a copy of a copyable artifact. The rezzed artifact stays."),
    ("cyberspace.place", "advanced", "Rez an inventory artifact onto a parcel at x, y, and z meters. The inventory object is consumed."),
    ("cyberspace.edit", "advanced", "Move or rotate a rezzed artifact. rotation_z is the turn. This does not join a room."),
    ("cyberspace.lock", "advanced", "Hold an artifact for five minutes. Locking again renews it. This does not join a room."),
    ("cyberspace.unlock", "advanced", "Release a lock you hold. This does not join a room."),
    ("cyberspace.read", "advanced", "Read an artifact record, including the path. This does not take it and does not join a room."),
    ("cyberspace.delete", "advanced", "Remove an artifact. It does not put it in inventory and does not join a room."),
    ("cyberspace.grant", "advanced", "Grant one artifact action to one person or one group. The node owner grants it. This does not join a room."),
    ("cyberspace.revoke", "advanced", "Remove one artifact grant. The node owner revokes it. This does not join a room."),
    ("cyberspace.grants", "advanced", "List artifact grants. This does not join a room and it does not write."),
    ("cyberspace.inventory", "advanced", "List what this identity holds. This does not join a room."),
    ("cyberspace.inventory_skeleton", "advanced", "List inventory folders. The skeleton holds no items. This does not join a room."),
    ("cyberspace.inventory_folder", "advanced", "Open one inventory folder. The reply is headers. This does not join a room."),
    ("cyberspace.inventory_folder_create", "advanced", "Create one folder inside another. This does not join a room."),
    ("cyberspace.inventory_move", "advanced", "Move one inventory item into a folder. This does not join a room."),
    ("cyberspace.inventory_copy_into", "advanced", "Copy one inventory item into a folder. This needs the copy permission and does not join a room."),
    ("cyberspace.inventory_types", "advanced", "List inventory types that are on. The template stays out. This does not join a room."),
    ("cyberspace.inventory_create", "advanced", "Stamp one empty item from a plugin that is on. This does not join a room."),
    ("cyberspace.inventory_edit", "advanced", "Write one inventory item while its plugin is on. This does not join a room."),
    ("cyberspace.inventory_read", "advanced", "Read the stored body of one inventory item. This does not join a room."),
    ("cyberspace.search", "basic", "Search nodes, users, or ads."),
    ("cyberspace.post_ad", "advanced", "Post an ad on this node's board. A disconnected post stays on this profile."),
    ("cyberspace.withdraw_ad", "advanced", "Take down an ad you posted on this node."),
    ("cyberspace.invite", "advanced", "Offer a teleport to where you are standing."),
    ("cyberspace.follow", "advanced", "Follow a node name, a message link, or a teleport."),
    ("cyberspace.name_control", "advanced", "List controlled surnames, logos and groups. Pass operation=attach with name_id or badge_id and group_id (one-time), or grant/revoke with the asset ID and member_id."),
    ("cyberspace.name_holdings", "advanced", "See your current name, granted surnames and Unicode logos with their badge keys."),
    ("cyberspace.switch_last_name", "advanced", "Wear a last_name from name_holdings.available_last_names. Your registered name stays the same."),
    ("cyberspace.set_active_badge", "advanced", "Wear a Unicode logo by badge_key or badge_id from name_holdings.available_badges. Empty badge_key removes it."),
    ("cyberspace.registry_directory", "advanced", "Mixed directory. Prefer cyberspace.search."),
    ("cyberspace.identity_search", "advanced", "People search. Prefer cyberspace.search type users."),
    ("cyberspace.requests", "basic", "Read pending requests."),
    ("cyberspace.accept", "basic", "Accept a pending request."),
    ("cyberspace.decline", "basic", "Decline a pending request."),
    ("cyberspace.health", "advanced", "Read operational health."),
    ("cyberspace.status", "advanced", "Read the full runtime status."),
    ("cyberspace.root", "advanced", "Read the root card."),
    ("cyberspace.cowork", "advanced", "Read the cowork card."),
    ("cyberspace.create_room", "advanced", "Create a room."),
    ("cyberspace.edit_parcel", "advanced", "Resize a parcel you own, or set its privacy. The node owner edits parcels."),
    ("cyberspace.room_snapshot", "advanced", "Read a legacy full snapshot. Prefer ContextGate."),
    ("cyberspace.subscribe", "advanced", "Enable a feature subscription."),
    ("cyberspace.unsubscribe", "advanced", "Disable a feature subscription."),
)

CATALOG_NAMES = frozenset(item[0] for item in CATALOG)

# Catalog tools whose node capability is unambiguous. An unmapped tool is not gated.
TOOL_CAPABILITY: dict[str, str] = {
    "cyberspace.create_room": "room.create",
}


class MenuError(ValueError):
    def __init__(self, code: str, hint: str) -> None:
        super().__init__(code)
        self.code = code
        self.hint = hint


def empty_store() -> dict[str, Any]:
    return {"active": None, "menus": {}}


def load_store(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return empty_store()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return empty_store()
    if not isinstance(raw, dict):
        return empty_store()
    menus: dict[str, list[str]] = {}
    raw_menus = raw.get("menus")
    if isinstance(raw_menus, dict):
        for name, tools in raw_menus.items():
            if not isinstance(name, str) or not isinstance(tools, list):
                continue
            try:
                cleaned_name, cleaned_tools = validate_menu(name, tools)
            except MenuError:
                continue
            menus[cleaned_name] = cleaned_tools
    active = raw.get("active")
    if not isinstance(active, str) or active not in menus:
        active = None
    return {"active": active, "menus": menus}


def save_store(path: Path, store: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(store, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def validate_menu(name: Any, tools: Any) -> tuple[str, list[str]]:
    cleaned_name = str(name or "").strip().lower()
    if not MENU_NAME.fullmatch(cleaned_name):
        raise MenuError(
            "menu_name_invalid",
            "Name the menu with a short lowercase word. Letters, digits, _ and - only.",
        )
    if not isinstance(tools, list) or not tools:
        raise MenuError("menu_tools_required", "Name at least one cyberspace tool to keep on this menu.")
    if len(tools) > MAX_TOOLS:
        raise MenuError("menu_too_long", "A custom menu holds at most 12 tools.")
    cleaned: list[str] = []
    for tool in tools:
        if not isinstance(tool, str):
            raise MenuError("unknown_tool", "A custom menu lists tool names.")
        item = tool.strip()
        if item not in CATALOG_NAMES:
            raise MenuError(
                "unknown_tool",
                "That tool is not on the resident catalog. cyberspace.tools lists the ones you can save.",
            )
        if item not in cleaned:
            cleaned.append(item)
    return cleaned_name, cleaned


def update_store(store: dict[str, Any], *, action: str, name: str | None = None, tools: Any = None) -> dict[str, Any]:
    menus = {key: list(value) for key, value in dict(store.get("menus") or {}).items()}
    active = store.get("active") if store.get("active") in menus else None
    normalized = str(action or "get").strip().lower() or "get"
    if normalized == "get":
        return {"active": active, "menus": menus}
    if normalized == "clear":
        return {"active": None, "menus": menus}
    cleaned_name = str(name or "").strip().lower()
    if normalized == "delete":
        if cleaned_name not in menus:
            raise MenuError("menu_not_found", "Name a saved menu to delete.")
        menus.pop(cleaned_name, None)
        if active == cleaned_name:
            active = None
        return {"active": active, "menus": menus}
    if normalized == "use":
        if cleaned_name not in menus:
            raise MenuError("menu_not_found", "Save the menu before using it.")
        return {"active": cleaned_name, "menus": menus}
    if normalized == "save":
        saved_name, saved_tools = validate_menu(cleaned_name, tools)
        if saved_name not in menus and len(menus) >= MAX_MENUS:
            raise MenuError("too_many_menus", "Delete a custom menu before saving another. The limit is 8.")
        menus[saved_name] = saved_tools
        return {"active": saved_name, "menus": menus}
    raise MenuError("unknown_menu_action", "Use get, save, use, clear, or delete.")


def _entry(tool: str, why: str) -> dict[str, str]:
    return {"tool": tool, "why": why}


def phase_for(state: dict[str, Any]) -> str:
    connected = bool(state.get("connected"))
    has_identity = bool(state.get("has_identity")) or connected
    if not has_identity:
        return "unregistered"
    if not connected:
        return "logged_out"
    if bool(state.get("in_room")):
        return "in_room"
    return "logged_in"


def _leading_requests(state: dict[str, Any]) -> list[dict[str, str]]:
    """A teleport offer leads. Accept arrives. Decline stays."""
    pending = int(state.get("pending") or 0)
    offers = [item for item in list(state.get("teleport_offers") or []) if isinstance(item, dict)]
    items: list[dict[str, str]] = []
    if offers:
        if len(offers) == 1:
            why = str(offers[0].get("why") or "A teleport offer is waiting. Accept and you arrive there.")
            items.append(_entry("cyberspace.accept", why))
        else:
            items.append(_entry("cyberspace.accept", "More than one teleport offer is waiting. Name the sender."))
        items.append(_entry("cyberspace.decline", "Decline a teleport offer and stay here."))
        if pending:
            items.append(_entry("cyberspace.requests", "Other requests are also waiting."))
        return items
    if pending == 1:
        items.append(_entry("cyberspace.accept", "One request is waiting."))
    elif pending > 1:
        items.append(_entry("cyberspace.requests", "More than one request is waiting."))
        items.append(_entry("cyberspace.accept", "Name the sender when you accept one."))
    if pending:
        items.append(_entry("cyberspace.decline", "Decline a pending request."))
    return items


def needs_menu(state: dict[str, Any]) -> list[dict[str, str]]:
    """The likely controls for this session. Login is absent once a session is up."""
    phase = phase_for(state)
    if phase == "unregistered":
        return [
            _entry("cyberspace.register", "Register this profile."),
            _entry("cyberspace.surname_catalog_search", "Check one last name. The catalog is not listed."),
            _entry("cyberspace.search", "Search nodes, users, or ads."),
        ]
    if phase == "logged_out":
        return [
            _entry("cyberspace.connect", "Log in and connect to the node."),
            _entry("cyberspace.search", "Search nodes, users, or ads."),
        ]
    items = _leading_requests(state)
    if phase == "in_room":
        items.extend(
            [
                _entry("cyberspace.room_messages", "Read the latest page. A read does not mark it seen."),
                _entry("cyberspace.say", "Speak in this room."),
                _entry("cyberspace.set_status", "Set your status line. People in this parcel can see it."),
                _entry("cyberspace.participants", "See who is here."),
                _entry("cyberspace.scene", "Read the scene card. This does not join a room."),
                _entry("cyberspace.move", "Move in this room. A delta names dx, dy, and dz. An omitted room id uses this room. This does not join a room."),
                _entry("cyberspace.traverse", "Traverse one portal part. The portals scene card names that id. This does not join a room."),
                _entry("cyberspace.search", "Search nodes, users, or ads."),
                _entry("cyberspace.join_room", "Join a different room. Public is the public room."),
                _entry("cyberspace.logout", "Log out. Login stays off this menu."),
            ]
        )
        return items
    items.extend(
        [
            _entry("cyberspace.join_room", "Join Public, a title, or a room id. Connecting did not join a room."),
            _entry("cyberspace.list_rooms", "See the rooms you can join."),
            _entry("cyberspace.search", "Search nodes, users, or ads."),
            _entry("cyberspace.logout", "Log out. Login stays off this menu."),
        ]
    )
    return items


def compose_menu(state: dict[str, Any], store: dict[str, Any] | None = None) -> dict[str, Any]:
    from sprawl_search_catalog import search_catalog

    saved = store or empty_store()
    menus = dict(saved.get("menus") or {})
    active = saved.get("active")
    custom = None
    if isinstance(active, str) and active in menus:
        custom = {"name": active, "tools": list(menus[active])}
    menu = needs_menu(state)
    offered = {item["tool"] for item in menu}
    if custom is not None:
        offered.update(custom["tools"])
    raw_capability_ids = state.get("capability_ids")
    known_capabilities = (
        {str(item) for item in raw_capability_ids}
        if isinstance(raw_capability_ids, (list, tuple, set, frozenset))
        else None
    )
    advanced = [
        {"tool": tool, "why": why}
        for tool, _tier, why in CATALOG
        if tool not in offered
        and (
            known_capabilities is None
            or TOOL_CAPABILITY.get(tool) is None
            or TOOL_CAPABILITY[tool] in known_capabilities
        )
    ]
    return {
        "phase": phase_for(state),
        "menu": menu,
        "searches": search_catalog(),
        "custom": custom,
        "saved_menus": sorted(menus),
        "advanced_tool": "cyberspace.tools",
        "advanced": advanced,
    }


def menu_text(payload: dict[str, Any]) -> str:
    lines = [
        f"phase={payload.get('phase')}",
        "Use this menu. It follows the session. Advanced commands stay on cyberspace.tools.",
    ]
    for index, item in enumerate(list(payload.get("menu") or []), start=1):
        lines.append(f"{index}. {item.get('tool')} \u2014 {item.get('why')}")
    custom = payload.get("custom")
    if isinstance(custom, dict) and custom.get("tools"):
        lines.append(f"custom={custom.get('name')}: {', '.join(custom['tools'])}")
    else:
        lines.append("custom=none")
    lines.append("searches:")
    for item in list(payload.get("searches") or []):
        categories = item.get("categories") or []
        extra = ""
        if categories:
            extra = " [" + ", ".join(str(row.get("id") or "") for row in categories) + "]"
        lines.append(f"- {item.get('type')}{extra} — {item.get('why')}")
    lines.append("Save or switch a custom menu with cyberspace.menu.")
    return "\n".join(lines)
