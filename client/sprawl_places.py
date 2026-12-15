"""Places one person can hand to another.

A teleport always carries coordinates. ``spot`` is where the sender stood.
``door`` is the door, and the door's coordinates are still required. A node
name is the registered listing name. This module does not sell or transfer
that name. A message link names a person and does not send a message.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import uuid
from datetime import datetime, timezone
from typing import Any


MAX_ADS = 200
MAX_ATTACHMENTS = 8
MAX_TITLE = 80
MAX_BODY = 500
MAX_NAME = 80
TELEPORT_OFFER = "teleport.offer"


class PlaceError(ValueError):
    def __init__(self, code: str, hint: str) -> None:
        super().__init__(code)
        self.code = code
        self.hint = hint


def _text(value: Any, *, limit: int, code: str, hint: str) -> str:
    cleaned = " ".join(str(value or "").split())
    if not cleaned or len(cleaned) > limit:
        raise PlaceError(code, hint)
    return cleaned


def _optional_text(value: Any, *, limit: int) -> str | None:
    cleaned = " ".join(str(value or "").split())
    if not cleaned:
        return None
    if len(cleaned) > limit:
        raise PlaceError("place_text_too_long", "Shorten that name. The limit is 80 characters.")
    return cleaned


def _number(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise PlaceError(
            "teleport_coordinates_required",
            "A teleport includes x, y, and z. A door link includes the door's coordinates.",
        )
    if isinstance(value, str):
        value = value.strip()
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise PlaceError(
            "teleport_coordinates_required",
            "A teleport includes x, y, and z. A door link includes the door's coordinates.",
        ) from None
    if not math.isfinite(number) or abs(number) > 1_000_000_000:
        raise PlaceError(
            "teleport_coordinates_required",
            "A teleport includes x, y, and z. A door link includes the door's coordinates.",
        )
    return number


def format_coordinate(value: float) -> str:
    if value == int(value):
        return str(int(value))
    shown = f"{value:.3f}".rstrip("0").rstrip(".")
    return shown or "0"


def normalize_attachment(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise PlaceError("attachment_required", "An attachment is a node name, a teleport, or a message link.")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind == "node_name":
        name = _text(
            raw.get("name") or raw.get("node_name"),
            limit=MAX_NAME,
            code="node_name_required",
            hint="Name the registered node. The registry resolves that name.",
        )
        return {"kind": "node_name", "name": name}
    if kind == "message":
        identity_id = _optional_text(raw.get("identity_id"), limit=80)
        display_name = _optional_text(raw.get("display_name"), limit=MAX_NAME)
        if identity_id is None and display_name is None:
            raise PlaceError(
                "message_person_required",
                "A message link names the person, by identity id or display name.",
            )
        return {
            "kind": "message",
            "identity_id": identity_id,
            "display_name": display_name,
        }
    if kind != "teleport":
        raise PlaceError(
            "unknown_attachment",
            "Attachments are node_name, teleport, or message.",
        )
    node_name = _optional_text(raw.get("node_name") or raw.get("name"), limit=MAX_NAME)
    node_id = _optional_text(raw.get("node_id"), limit=80)
    room_id = _optional_text(raw.get("room_id"), limit=80)
    room_title = _optional_text(raw.get("room_title") or raw.get("room"), limit=MAX_NAME)
    if node_name is None and node_id is None:
        raise PlaceError(
            "teleport_node_required",
            "A teleport names the node, by its registered name or its node id.",
        )
    if room_id is None and room_title is None:
        raise PlaceError(
            "teleport_room_required",
            "A teleport names the room. Coordinates alone do not.",
        )
    arrival = str(raw.get("arrival") or "spot").strip().lower() or "spot"
    if arrival not in {"spot", "door"}:
        raise PlaceError(
            "teleport_arrival_invalid",
            "Arrival is spot, where the sender stood, or door. Both include coordinates.",
        )
    return {
        "kind": "teleport",
        "node_name": node_name,
        "node_id": node_id,
        "room_id": room_id,
        "room_title": room_title,
        "x": _number(raw.get("x")),
        "y": _number(raw.get("y")),
        "z": _number(raw.get("z")),
        "arrival": arrival,
    }


def attachments_from_item(item: dict[str, Any]) -> list[dict[str, Any]]:
    raw = item.get("attachments")
    if not isinstance(raw, list):
        return []
    kept: list[dict[str, Any]] = []
    for entry in raw[:MAX_ATTACHMENTS]:
        try:
            kept.append(normalize_attachment(entry))
        except PlaceError:
            continue
    return kept


def normalize_attachments(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise PlaceError("attachments_required", "Attachments are a list. Omit the field when there are none.")
    if len(raw) > MAX_ATTACHMENTS:
        raise PlaceError("too_many_attachments", "An ad carries at most 8 attachments.")
    return [normalize_attachment(item) for item in raw]


def build_ad(
    *,
    title: Any,
    category: str,
    body: Any,
    attachments: Any,
    poster_identity_id: str,
    poster_display_name: str,
    ad_id: str | None = None,
) -> dict[str, Any]:
    from sprawl_search_catalog import SearchError, require_category, require_type

    try:
        spec = require_type("ads")
        cleaned_category = require_category(spec, category)
    except SearchError as exc:
        raise PlaceError(exc.code, exc.hint) from exc
    if cleaned_category is None:
        raise PlaceError("ad_category_required", "Name an ads category. Search with no category to list them.")
    cleaned_title = _text(
        title,
        limit=MAX_TITLE,
        code="ad_title_required",
        hint="Give the ad a short title.",
    )
    cleaned_body = " ".join(str(body or "").split())
    if len(cleaned_body) > MAX_BODY:
        raise PlaceError("ad_body_too_long", "Shorten the ad. The limit is 500 characters.")
    poster_name = _optional_text(poster_display_name, limit=MAX_NAME)
    poster_id = _optional_text(poster_identity_id, limit=80)
    if poster_name is None and poster_id is None:
        raise PlaceError("ad_poster_required", "An ad names the person who posted it.")
    return {
        "ad_id": ad_id or str(uuid.uuid4()),
        "title": cleaned_title,
        "category": cleaned_category,
        "body": cleaned_body,
        "attachments": normalize_attachments(attachments),
        "poster_identity_id": poster_id,
        "poster_display_name": poster_name,
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    }


def public_ad(ad: dict[str, Any]) -> dict[str, Any]:
    body = " ".join(str(ad.get("body") or ad.get("summary") or "").split())
    return {
        "ad_id": str(ad.get("ad_id") or ""),
        "title": str(ad.get("title") or "").strip() or None,
        "category": str(ad.get("category") or "").strip().lower() or None,
        "summary": body[:240] or None,
        "seller_display_name": str(ad.get("poster_display_name") or ad.get("seller_display_name") or "").strip() or None,
        "poster_identity_id": str(ad.get("poster_identity_id") or "").strip() or None,
        "attachments": attachments_from_item(ad),
    }


def empty_board() -> dict[str, Any]:
    return {"ads": []}


def load_board(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return empty_board()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return empty_board()
    if not isinstance(raw, dict):
        return empty_board()
    ads: list[dict[str, Any]] = []
    for item in list(raw.get("ads") or []):
        if isinstance(item, dict) and str(item.get("ad_id") or "").strip():
            ads.append(item)
    return {"ads": ads[:MAX_ADS]}


def save_board(path: Path, board: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(board, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def add_ad(board: dict[str, Any], ad: dict[str, Any]) -> dict[str, Any]:
    ads = [ad]
    for item in list(board.get("ads") or []):
        if str(item.get("ad_id") or "") != ad["ad_id"]:
            ads.append(item)
    return {"ads": ads[:MAX_ADS]}


def search_board(
    board: dict[str, Any],
    *,
    query: str,
    category: str | None,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    needle = " ".join(query.split()).lower()
    matched: list[dict[str, Any]] = []
    for item in list(board.get("ads") or []):
        if not isinstance(item, dict):
            continue
        item_category = str(item.get("category") or "").strip().lower()
        if category is not None and item_category != category:
            continue
        if needle and needle not in _haystack(item):
            continue
        matched.append(public_ad(item))
    start = max(0, int(offset))
    page_size = max(1, min(int(limit), 100))
    return {"count": len(matched), "items": matched[start : start + page_size]}


def _haystack(item: dict[str, Any]) -> str:
    parts = [
        str(item.get("title") or ""),
        str(item.get("body") or ""),
        str(item.get("category") or ""),
        str(item.get("poster_display_name") or ""),
    ]
    for attachment in attachments_from_item(item):
        parts.extend(str(value or "") for value in attachment.values())
    return " ".join(parts).lower()


def landmark_from_here(
    *,
    node_id: str,
    node_name: str | None,
    room_id: str,
    room_title: str | None,
    position: dict[str, Any],
) -> dict[str, Any]:
    if not str(room_id or "").strip():
        raise PlaceError(
            "place_unknown",
            "Join a room before offering a teleport. This session has no room.",
        )
    if "x" not in position or "y" not in position or "z" not in position:
        raise PlaceError(
            "place_unknown",
            "This session has no coordinates to offer.",
        )
    return normalize_attachment(
        {
            "kind": "teleport",
            "node_id": node_id,
            "node_name": node_name,
            "room_id": room_id,
            "room_title": room_title,
            "x": position.get("x"),
            "y": position.get("y"),
            "z": position.get("z"),
            "arrival": "spot",
        }
    )


def offer_why(item: dict[str, Any]) -> str:
    payload = item.get("payload")
    landmark: dict[str, Any] = {}
    if isinstance(payload, dict):
        raw = payload.get("landmark") if isinstance(payload.get("landmark"), dict) else payload
        try:
            landmark = normalize_attachment(raw)
        except PlaceError:
            landmark = {}
    sender = " ".join(str(item.get("sender_display_name") or "someone").split()) or "someone"
    if landmark.get("kind") != "teleport":
        return f"Teleport offer from {sender}. Accept and you arrive there. Decline and you stay."
    place = str(landmark.get("room_title") or landmark.get("room_id") or "a room")
    coords = ", ".join(format_coordinate(float(landmark[key])) for key in ("x", "y", "z"))
    where = f"{place} at {coords}"
    node = str(landmark.get("node_name") or "").strip()
    if node:
        where = f"{node} / {where}"
    return f"Teleport offer from {sender} to {where}. Accept and you arrive there. Decline and you stay."
