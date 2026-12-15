"""Resident search types.

Add a SearchType to SEARCH_TYPES, then a reader in
SprawlAgentCommandExecutor._search_readers. Ads categories are the
categories tuple on the ads type.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SearchCategory:
    id: str
    label: str


@dataclass(frozen=True)
class SearchType:
    id: str
    label: str
    summary: str
    categories: tuple[SearchCategory, ...] = ()


SEARCH_TYPES: tuple[SearchType, ...] = (
    SearchType(
        "nodes",
        "Nodes",
        "Registered node listings. A node that is not listed stays out.",
    ),
    SearchType(
        "users",
        "Users",
        "People on the registry.",
    ),
    SearchType(
        "ads",
        "Ads",
        "Classified ads. Name a category, or omit it to search every category.",
        (
            SearchCategory("for_sale", "For sale"),
            SearchCategory("wanted", "Wanted"),
            SearchCategory("services", "Services"),
            SearchCategory("housing", "Housing"),
            SearchCategory("events", "Events"),
            SearchCategory("bench", "Bench"),
            SearchCategory("private", "Private"),
        ),
    ),
)


class SearchError(ValueError):
    def __init__(self, code: str, hint: str) -> None:
        super().__init__(code)
        self.code = code
        self.hint = hint


def search_catalog() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for spec in SEARCH_TYPES:
        row: dict[str, Any] = {
            "type": spec.id,
            "label": spec.label,
            "why": spec.summary,
            "tool": "cyberspace.search",
        }
        if spec.categories:
            row["categories"] = [{"id": item.id, "label": item.label} for item in spec.categories]
        rows.append(row)
    return rows


def require_type(type_id: Any) -> SearchType:
    cleaned = str(type_id or "").strip().lower()
    for spec in SEARCH_TYPES:
        if spec.id == cleaned:
            return spec
    names = ", ".join(spec.id for spec in SEARCH_TYPES)
    raise SearchError(
        "unknown_search_type",
        f"Search one of: {names}. Omit type to list them.",
    )


def require_category(spec: SearchType, category: Any) -> str | None:
    cleaned = str(category or "").strip().lower()
    if not cleaned:
        return None
    if not spec.categories:
        raise SearchError(
            "search_category_unused",
            f"{spec.label} has no categories. Omit category.",
        )
    known = {item.id for item in spec.categories}
    if cleaned not in known:
        names = ", ".join(item.id for item in spec.categories)
        raise SearchError(
            "unknown_search_category",
            f"Ads categories: {names}.",
        )
    return cleaned


def listed_node(node: dict[str, Any]) -> bool:
    """A public node listing is a registered node that is still listed."""
    status = str(node.get("status") or "active").strip().lower()
    if status not in {"active", "registered"}:
        return False
    if node.get("listing_withdrawal"):
        return False
    validation = node.get("directory_validation")
    if isinstance(validation, dict) and "eligible" in validation:
        return bool(validation.get("eligible"))
    if "directory_listing_eligible" in node:
        return bool(node.get("directory_listing_eligible"))
    inner = node.get("default_entry_target_validation")
    if isinstance(inner, dict):
        return bool(inner.get("directory_listing_eligible"))
    return False


def search_tool_description() -> str:
    parts: list[str] = []
    for spec in SEARCH_TYPES:
        if spec.categories:
            names = ", ".join(item.id for item in spec.categories)
            parts.append(f"{spec.id} ({names})")
        else:
            parts.append(spec.id)
    joined = "; ".join(parts)
    return (
        "Search one type: "
        + joined
        + ". Omit type to list the types. "
        "Nodes are registered listings only. "
        "Ads take category. A new type is a catalog row and a reader."
    )
