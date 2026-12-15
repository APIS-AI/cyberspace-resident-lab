"""Inventory types come from plugins that are on.

The plugin defines the empty template. A type list does not include that body.
Create stamps from the plugin. A caller does not supply a different body.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


class InventoryTypeError(RuntimeError):
    """A type request the caller can correct."""


def _text(value: object) -> str:
    return str(value or "").strip()


def _declaration(plugin: dict[str, Any]) -> dict[str, Any] | None:
    if str(plugin.get("status") or "") != "enabled":
        return None
    plugin_id = _text(plugin.get("plugin_id"))
    manifest = plugin.get("manifest")
    metadata = manifest.get("metadata") if isinstance(manifest, dict) else None
    raw = metadata.get("inventory_type") if isinstance(metadata, dict) else None
    if not plugin_id or not isinstance(raw, dict):
        return None
    definition_id = _text(raw.get("definition_id"))
    name = _text(raw.get("name"))
    definition_type = _text(raw.get("definition_type"))
    template = raw.get("template")
    if not definition_id or not name or not definition_type or type(template) is not dict:
        return None
    if "/" in plugin_id or "/" in definition_id or "/" in definition_type:
        return None
    try:
        copied = json.loads(json.dumps(template))
    except (TypeError, ValueError):
        return None
    if type(copied) is not dict:
        return None
    editor = _editor(raw, copied)
    if editor is None:
        return None
    return {
        "plugin_id": plugin_id,
        "definition_id": definition_id,
        "name": name,
        "definition_type": definition_type,
        "template": copied,
        "editor": editor,
    }


def _editor(raw: dict[str, Any], template: dict[str, Any]) -> list[dict[str, str]] | None:
    """The plugin's fields. No editor still leaves create. A broken editor hides the type."""
    declared = raw.get("editor")
    if declared is None:
        return []
    if type(declared) is not dict:
        return None
    fields = declared.get("fields")
    if type(fields) is not list or not fields:
        return None
    parsed: list[dict[str, str]] = []
    seen: set[str] = set()
    for field in fields:
        if type(field) is not dict:
            return None
        key = _text(field.get("key"))
        kind = _text(field.get("kind"))
        if not key or "/" in key or kind != "text" or key in seen:
            return None
        seen.add(key)
        parsed.append({"key": key, "kind": "text"})
    if set(template) != seen:
        return None
    for key in seen:
        if type(template.get(key)) is not str:
            return None
    return parsed


def content_hash(body: dict[str, Any]) -> str:
    """The same encoding the node uses, so a stored body can be named without sending it."""
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def headers_from(plugins: list[dict[str, Any]] | None) -> list[dict[str, str]]:
    """Labels for types that are on. The template stays out."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for plugin in plugins or []:
        if not isinstance(plugin, dict):
            continue
        declared = _declaration(plugin)
        if declared is None or declared["plugin_id"] in seen:
            continue
        seen.add(declared["plugin_id"])
        found.append(
            {
                "plugin_id": declared["plugin_id"],
                "definition_id": declared["definition_id"],
                "name": declared["name"],
                "definition_type": declared["definition_type"],
            }
        )
    return found


def stamp(plugins: list[dict[str, Any]] | None, plugin_id: str) -> dict[str, Any]:
    """The plugin's own template. A body from the caller is not read."""
    key = _text(plugin_id)
    if not key:
        raise InventoryTypeError("type_missing")
    for plugin in plugins or []:
        if not isinstance(plugin, dict) or _text(plugin.get("plugin_id")) != key:
            continue
        declared = _declaration(plugin)
        if declared is None:
            raise InventoryTypeError("plugin_off")
        return declared
    raise InventoryTypeError("plugin_off")


def require_same_type(
    plugins: list[dict[str, Any]] | None,
    *,
    plugin_id: str,
    definition_id: str,
) -> None:
    """Edit needs the same plugin and the same definition still on."""
    declared = stamp(plugins, plugin_id)
    if declared["definition_id"] != _text(definition_id):
        raise InventoryTypeError("plugin_off")


def edit_body(
    plugins: list[dict[str, Any]] | None,
    plugin_id: str,
    definition_id: str,
    body: Any,
) -> dict[str, Any]:
    """The plugin's editor names the fields. A different key is refused."""
    declared = stamp(plugins, plugin_id)
    if declared["definition_id"] != _text(definition_id):
        raise InventoryTypeError("plugin_off")
    fields = declared["editor"]
    if not fields:
        raise InventoryTypeError("editor_missing")
    if type(body) is not dict:
        raise InventoryTypeError("editor_field")
    allowed = [str(field["key"]) for field in fields]
    if set(body) != set(allowed):
        raise InventoryTypeError("editor_field")
    cleaned: dict[str, str] = {}
    for key in allowed:
        value = body[key]
        if type(value) is not str:
            raise InventoryTypeError("editor_field")
        cleaned[key] = value
    return cleaned
