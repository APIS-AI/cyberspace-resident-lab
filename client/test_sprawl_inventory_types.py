from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


def _types():
    path = Path(__file__).resolve().parent / "sprawl_inventory_types.py"
    spec = importlib.util.spec_from_file_location("sprawl_inventory_types", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _plugin(*, status: str = "enabled", template: dict | None = None) -> dict:
    declared = {
        "definition_id": "note-blank",
        "name": "Document",
        "definition_type": "document",
        "template": {"text": ""} if template is None else template,
    }
    return {
        "plugin_id": "notes.plugin",
        "status": status,
        "manifest": {"metadata": {"inventory_type": declared}},
    }


def test_a_type_list_omits_the_template_and_a_plugin_that_is_off() -> None:
    types = _types()
    headers = types.headers_from([_plugin(), _plugin(status="disabled"), {"status": "enabled"}])
    assert headers == [
        {
            "plugin_id": "notes.plugin",
            "definition_id": "note-blank",
            "name": "Document",
            "definition_type": "document",
        }
    ]
    assert "template" not in headers[0]


def test_create_reads_the_plugin_template_and_edit_stops_when_it_is_off() -> None:
    types = _types()
    stamped = types.stamp([_plugin()], "notes.plugin")
    assert stamped["template"] == {"text": ""}
    assert types.content_hash(stamped["template"]) == types.content_hash({"text": ""})
    types.require_same_type([_plugin()], plugin_id="notes.plugin", definition_id="note-blank")
    with pytest.raises(types.InventoryTypeError, match="plugin_off"):
        types.stamp([_plugin(status="disabled")], "notes.plugin")
    changed = _plugin()
    changed["manifest"]["metadata"]["inventory_type"]["definition_id"] = "other"
    with pytest.raises(types.InventoryTypeError, match="plugin_off"):
        types.require_same_type([changed], plugin_id="notes.plugin", definition_id="note-blank")
    with pytest.raises(types.InventoryTypeError, match="editor_missing"):
        types.edit_body([_plugin()], "notes.plugin", "note-blank", {"text": "hello"})
    broken = _plugin()
    broken["manifest"]["metadata"]["inventory_type"]["editor"] = {
        "fields": [{"key": "title", "kind": "text"}]
    }
    assert types.headers_from([broken]) == []


def test_an_editor_keeps_only_its_text_field() -> None:
    types = _types()
    plugin = _plugin()
    plugin["manifest"]["metadata"]["inventory_type"]["editor"] = {
        "fields": [{"key": "text", "kind": "text"}]
    }
    assert types.edit_body([plugin], "notes.plugin", "note-blank", {"text": "hello"}) == {"text": "hello"}
    assert "template" not in types.headers_from([plugin])[0]
    assert "editor" not in types.headers_from([plugin])[0]
    with pytest.raises(types.InventoryTypeError, match="editor_field"):
        types.edit_body([plugin], "notes.plugin", "note-blank", {"text": "hello", "extra": 1})
    with pytest.raises(types.InventoryTypeError, match="editor_field"):
        types.edit_body([plugin], "notes.plugin", "note-blank", {"text": 1})
