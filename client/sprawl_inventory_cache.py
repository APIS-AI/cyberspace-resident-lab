"""Local inventory database.

Connect stores the folder skeleton. A folder's items are stored only after
that folder is requested, so opening inventory does not download every item.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from typing import Any

SKELETON_PATH = "object"

SKELETON_FOLDERS: tuple[dict[str, Any], ...] = (
    {
        "folder_id": SKELETON_PATH,
        "name": SKELETON_PATH,
        "path": SKELETON_PATH,
        "parent_path": "",
        "system": True,
        "item_count": 0,
    },
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inventory_folders (
            identity_id TEXT NOT NULL,
            path TEXT NOT NULL,
            name TEXT NOT NULL,
            parent_path TEXT NOT NULL,
            system INTEGER NOT NULL,
            item_count INTEGER NOT NULL DEFAULT 0,
            fetched_at TEXT,
            PRIMARY KEY (identity_id, path)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inventory_items (
            identity_id TEXT NOT NULL,
            object_id TEXT NOT NULL,
            folder_path TEXT NOT NULL,
            display_name TEXT NOT NULL,
            object_kind TEXT NOT NULL,
            copyable INTEGER NOT NULL,
            payload_json TEXT NOT NULL,
            PRIMARY KEY (identity_id, object_id)
        )
        """
    )
    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_inventory_items_folder
        ON inventory_items(identity_id, folder_path)
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS inventory_content (
            content_hash TEXT PRIMARY KEY,
            body_json TEXT NOT NULL
        )
        """
    )


def _clean_folder(folder: dict[str, Any]) -> dict[str, Any] | None:
    path = str(folder.get("path") or "").strip().strip("/")
    name = str(folder.get("name") or "").strip()
    if not path or not name:
        return None
    parent = str(folder.get("parent_path") or "")
    return {
        "path": path,
        "name": name,
        "parent_path": parent,
        "system": bool(folder.get("system")),
        "item_count": int(folder.get("item_count") or 0),
    }


def replace_folders(conn: sqlite3.Connection, identity_id: str, folders: list[dict[str, Any]]) -> None:
    """Store folders. Items already fetched stay until that folder's count changes."""
    ensure_schema(conn)
    cleaned: list[dict[str, Any]] = []
    seen: set[str] = set()
    for folder in folders:
        if not isinstance(folder, dict):
            continue
        item = _clean_folder(folder)
        if item is None or item["path"] in seen:
            continue
        seen.add(item["path"])
        cleaned.append(item)
    if SKELETON_PATH not in seen:
        cleaned.insert(0, dict(SKELETON_FOLDERS[0]))
    previous = {
        str(row["path"]): (int(row["item_count"]), row["fetched_at"])
        for row in conn.execute(
            "SELECT path, item_count, fetched_at FROM inventory_folders WHERE identity_id = ?",
            (identity_id,),
        ).fetchall()
    }
    conn.execute("DELETE FROM inventory_folders WHERE identity_id = ?", (identity_id,))
    kept = {item["path"] for item in cleaned}
    for path in set(previous) - kept:
        conn.execute(
            "DELETE FROM inventory_items WHERE identity_id = ? AND folder_path = ?",
            (identity_id, path),
        )
    for item in cleaned:
        prior = previous.get(item["path"])
        fetched_at = None
        if prior is not None and prior[0] == item["item_count"]:
            fetched_at = prior[1]
        elif prior is not None and prior[0] != item["item_count"]:
            conn.execute(
                "DELETE FROM inventory_items WHERE identity_id = ? AND folder_path = ?",
                (identity_id, item["path"]),
            )
        conn.execute(
            """
            INSERT INTO inventory_folders (
                identity_id, path, name, parent_path, system, item_count, fetched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identity_id,
                item["path"],
                item["name"],
                item["parent_path"],
                1 if item["system"] else 0,
                item["item_count"],
                fetched_at,
            ),
        )


def remember_fallback(conn: sqlite3.Connection, identity_id: str) -> None:
    """The system folder, when this identity has no skeleton stored yet."""
    ensure_schema(conn)
    row = conn.execute(
        "SELECT 1 FROM inventory_folders WHERE identity_id = ? LIMIT 1",
        (identity_id,),
    ).fetchone()
    if row is not None:
        return
    replace_folders(conn, identity_id, [dict(SKELETON_FOLDERS[0])])


def read_folders(conn: sqlite3.Connection, identity_id: str) -> list[dict[str, Any]]:
    ensure_schema(conn)
    rows = conn.execute(
        """
        SELECT path, name, parent_path, system, item_count, fetched_at
        FROM inventory_folders
        WHERE identity_id = ?
        ORDER BY path ASC
        """,
        (identity_id,),
    ).fetchall()
    return [
        {
            "path": str(row["path"]),
            "name": str(row["name"]),
            "parent_path": str(row["parent_path"] or ""),
            "system": bool(row["system"]),
            "item_count": int(row["item_count"] or 0),
            "fetched": bool(row["fetched_at"]),
        }
        for row in rows
    ]


def tree_from(folders: list[dict[str, Any]]) -> list[dict[str, Any]]:
    nodes: dict[str, dict[str, Any]] = {}
    ordered = [folder for folder in folders if str(folder.get("path") or "")]
    for folder in ordered:
        nodes[str(folder["path"])] = {
            "name": folder["name"],
            "path": folder["path"],
            "parent_path": folder.get("parent_path") or "",
            "system": bool(folder.get("system")),
            "item_count": int(folder.get("item_count") or 0),
            "children": [],
        }
    roots: list[dict[str, Any]] = []
    for folder in ordered:
        node = nodes[str(folder["path"])]
        parent = str(folder.get("parent_path") or "")
        if parent and parent in nodes:
            nodes[parent]["children"].append(node)
        else:
            roots.append(node)
    for node in nodes.values():
        node["children"].sort(key=lambda item: (str(item["name"]).lower(), str(item["path"])))
    roots.sort(key=lambda item: (str(item["name"]).lower(), str(item["path"])))
    return roots


def folder_row(conn: sqlite3.Connection, identity_id: str, path: str) -> sqlite3.Row | None:
    ensure_schema(conn)
    return conn.execute(
        """
        SELECT path, name, parent_path, system, item_count, fetched_at
        FROM inventory_folders
        WHERE identity_id = ? AND path = ?
        """,
        (identity_id, path),
    ).fetchone()


def read_items(conn: sqlite3.Connection, identity_id: str, path: str) -> list[dict[str, Any]]:
    ensure_schema(conn)
    rows = conn.execute(
        """
        SELECT payload_json
        FROM inventory_items
        WHERE identity_id = ? AND folder_path = ?
        ORDER BY display_name ASC, object_id ASC
        """,
        (identity_id, path),
    ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        try:
            item = json.loads(row["payload_json"] or "{}")
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            items.append(item)
    return items


def store_items(
    conn: sqlite3.Connection,
    identity_id: str,
    path: str,
    items: list[dict[str, Any]],
) -> None:
    ensure_schema(conn)
    conn.execute(
        "DELETE FROM inventory_items WHERE identity_id = ? AND folder_path = ?",
        (identity_id, path),
    )
    for item in items:
        if not isinstance(item, dict):
            continue
        object_id = str(item.get("object_id") or "").strip()
        if not object_id:
            continue
        stored = dict(item)
        stored["folder_path"] = path
        stored.pop("items", None)
        stored.pop("template", None)
        stored.pop("body", None)
        conn.execute(
            "DELETE FROM inventory_items WHERE identity_id = ? AND object_id = ?",
            (identity_id, object_id),
        )
        conn.execute(
            """
            INSERT INTO inventory_items (
                identity_id, object_id, folder_path, display_name, object_kind, copyable, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identity_id,
                object_id,
                path,
                str(stored.get("display_name") or ""),
                str(stored.get("object_kind") or ""),
                1 if stored.get("copyable") else 0,
                json.dumps(stored, sort_keys=True),
            ),
        )
    conn.execute(
        """
        UPDATE inventory_folders
        SET fetched_at = ?
        WHERE identity_id = ? AND path = ?
        """,
        (_now(), identity_id, path),
    )


def find_item(conn: sqlite3.Connection, identity_id: str, object_id: str) -> dict[str, Any] | None:
    ensure_schema(conn)
    key = str(object_id or "").strip()
    if not key:
        return None
    row = conn.execute(
        "SELECT payload_json FROM inventory_items WHERE identity_id = ? AND object_id = ?",
        (identity_id, key),
    ).fetchone()
    if row is None:
        return None
    try:
        item = json.loads(row["payload_json"] or "{}")
    except json.JSONDecodeError:
        return None
    return item if isinstance(item, dict) else None


def upsert_item(conn: sqlite3.Connection, identity_id: str, path: str, item: dict[str, Any]) -> None:
    """Store one header. This does not mark the folder fetched and does not drop its neighbors."""
    ensure_schema(conn)
    if not isinstance(item, dict):
        return
    object_id = str(item.get("object_id") or "").strip()
    folder_path = str(path or "").strip().strip("/")
    if not object_id or not folder_path:
        return
    stored = dict(item)
    stored["folder_path"] = folder_path
    stored.pop("items", None)
    stored.pop("template", None)
    stored.pop("body", None)
    conn.execute(
        "DELETE FROM inventory_items WHERE identity_id = ? AND object_id = ?",
        (identity_id, object_id),
    )
    conn.execute(
        """
        INSERT INTO inventory_items (
            identity_id, object_id, folder_path, display_name, object_kind, copyable, payload_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            identity_id,
            object_id,
            folder_path,
            str(stored.get("display_name") or ""),
            str(stored.get("object_kind") or ""),
            1 if stored.get("copyable") else 0,
            json.dumps(stored, sort_keys=True),
        ),
    )


def remember_content(conn: sqlite3.Connection, content_hash: str, body: dict[str, Any]) -> None:
    ensure_schema(conn)
    digest = str(content_hash or "").strip()
    if not digest or type(body) is not dict:
        return
    conn.execute(
        """
        INSERT INTO inventory_content (content_hash, body_json)
        VALUES (?, ?)
        ON CONFLICT(content_hash) DO NOTHING
        """,
        (digest, json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)),
    )


def read_stored_content(conn: sqlite3.Connection, content_hash: str) -> dict[str, Any] | None:
    ensure_schema(conn)
    digest = str(content_hash or "").strip()
    if not digest:
        return None
    row = conn.execute(
        "SELECT body_json FROM inventory_content WHERE content_hash = ?",
        (digest,),
    ).fetchone()
    if row is None:
        return None
    try:
        body = json.loads(row["body_json"] or "{}")
    except json.JSONDecodeError:
        return None
    return body if isinstance(body, dict) else None
