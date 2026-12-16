from __future__ import annotations

from datetime import datetime, timezone
import inspect
import json
from pathlib import Path
import re
import uuid
from typing import Any, Callable

from sprawl_light_client_runtime import (
    SprawlLightClientRuntime,
    attribute_agent_room_view,
    bounded_display_name,
    optional_context_label,
)


class ResidentPathError(RuntimeError):
    """A resident action the agent can correct. The text is the code."""

    def __init__(
        self,
        code: str,
        *,
        hint: str,
        retryable: bool = False,
        next_tool: str | None = None,
        next_args: dict[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(code)
        self.code = code
        self.hint = hint
        self.retryable = retryable
        self.next_tool = next_tool
        self.next_args = dict(next_args or {})
        self.detail = self._copy_detail(detail)

    @staticmethod
    def _copy_detail(detail: dict[str, Any] | None) -> dict[str, Any] | None:
        if not isinstance(detail, dict) or not detail:
            return None
        copied = dict(detail)
        boundary = copied.get("retention_boundary")
        if isinstance(boundary, dict):
            copied["retention_boundary"] = dict(boundary)
        return copied

    def envelope(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "hint": self.hint,
            "retryable": self.retryable,
            "next_tool": self.next_tool,
        }
        if self.next_args:
            payload["next_args"] = dict(self.next_args)
        if self.detail is not None:
            payload["detail"] = self._copy_detail(self.detail)
        return payload

    @classmethod
    def from_envelope(cls, envelope: dict[str, Any]) -> "ResidentPathError":
        raw_args = envelope.get("next_args")
        next_tool = envelope.get("next_tool")
        raw_detail = envelope.get("detail")
        return cls(
            str(envelope.get("code") or "resident_path_error"),
            hint=str(envelope.get("hint") or ""),
            retryable=bool(envelope.get("retryable")),
            next_tool=next_tool.strip() if isinstance(next_tool, str) and next_tool.strip() else None,
            next_args=dict(raw_args) if isinstance(raw_args, dict) else None,
            detail=dict(raw_detail) if isinstance(raw_detail, dict) else None,
        )


class SprawlAgentCommandExecutor:
    HANDLED_COMMANDS = {
        "status",
        "cyberspace_envelope",
        "contextgate_envelope",
        "contextgate_focus",
        "contextgate_focus_card",
        "cowork_card",
        "root_card",
        "requests_card",
        "room_messages_card",
        "direct_messages_card",
        "participants_card",
        "identity_search_card",
        "surname_catalog_search_card",
        "surname_search_card",
        "ping",
        "connect",
        "disconnect",
        "register_local_identity",
        "trust_state",
        "set_node_trust",
        "subscriptions",
        "list_subscriptions",
        "rooms_overview",
        "pending_counts",
        "refresh_manifest",
        "create_room",
        "delete_room",
        "edit_parcel",
        "join_room",
        "opening_room",
        "room_snapshot",
        "scene",
        "move",
        "traverse",
        "stream",
        "rezzed",
        "take",
        "copy",
        "place",
        "edit",
        "read",
        "delete",
        "grant",
        "revoke",
        "grants",
        "lock",
        "unlock",
        "inventory",
        "inventory_skeleton",
        "inventory_folder",
        "inventory_folder_create",
        "inventory_move",
        "inventory_copy_into",
        "inventory_types",
        "inventory_create",
        "inventory_edit",
        "inventory_read",
        "send_room_message",
        "audible",
        "chat_policy",
        "set_node_chat_limits",
        "set_parcel_chat_limits",
        "set_parcel_chat_privacy",
        "publish_sound",
        "set_status",
        "status_line",
        "set_status_enabled",
        "local_groups_policy",
        "set_local_groups_allowed",
        "send_direct_message",
        "plugins_overview",
        "groups_overview",
        "search_groups",
        "requests",
        "list_requests",
        "friends",
        "search_registry_identities",
        "search_registry_directory",
        "search",
        "post_ad",
        "withdraw_ad",
        "offer_teleport",
        "follow_place",
        "teleport",
        "registry_badges",
        "list_network_group_invitations",
        "accept_request",
        "decline_request",
        "logout",
        "resident_menu",
        "resident_tools",
        "resident_register",
        "accept_group_invite",
        "decline_group_invite",
        "accept_network_group_invite",
        "decline_network_group_invite",
        "set_active_badge",
        "set_local_badge",
        "set_display_group",
        "switch_last_name",
        "name_holdings",
        "name_control",
        "set_subscription",
        "send_friend_request",
        "remove_friend",
        "create_group",
        "delete_group",
        "create_group_role",
        "invite_group_member",
        "assign_group_role",
        "unassign_group_role",
        "create_network_group",
        "delete_network_group",
        "create_network_group_role",
        "update_network_group_surname_overlay",
        "invite_network_group_member",
        "assign_network_group_role",
        "unassign_network_group_role",
        "set_governing_group",
        "set_node_governing_group",
        "set_node_plugin_role_policy",
        "set_plugin_role_policy",
        "set_plugin_status",
        "install_plugin_package",
        "uninstall_plugin",
        "emergency_disable_plugin",
        "recover_plugin",
        "set_plugin_permission_state",
        "start_plugin_resident",
        "stop_plugin_resident",
        "plugin_resident_status",
        "update_node_display_name",
        "grant_registry_badge",
        "revoke_registry_badge",
        "inspect_object",
        "create_object",
        "update_object_state",
        "delete_object",
        "return_object_to_owner",
        "set_object_action_availability",
        "execute_object_action",
        "publish_object_channel",
        "reconcile_object_channel",
        "set_object_position",
        "set_participant_position",
        "get_login_home",
        "set_login_node",
        "set_login_place",
        "clear_login_home",
        "set_arrival_here",
        "go_home",
        "set_room_policy_rule",
        "kick_room_participant",
        "ban_room_identity",
        "set_room_plugin_assignment",
        "dispatch_plugin_command",
    }
    ADMIN_COMMANDS = frozenset({
        "kick_room_participant",
        "ban_room_identity",
        "grant_registry_badge",
        "revoke_registry_badge",
        "set_local_badge",
        "update_network_group_surname_overlay",
        "set_plugin_permission_state",
        "set_node_plugin_role_policy",
        "set_plugin_role_policy",
        "set_governing_group",
        "set_node_governing_group",
        "create_object",
        "update_object_state",
        "delete_object",
        "return_object_to_owner",
        "set_object_action_availability",
        "set_object_position",
        "publish_object_channel",
        "reconcile_object_channel",
    })
    RESIDENT_COMMANDS = HANDLED_COMMANDS - ADMIN_COMMANDS

    def __init__(
        self,
        runtime: SprawlLightClientRuntime,
        *,
        status_provider: Callable[[], dict[str, Any]] | None = None,
        subscription_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.runtime = runtime
        self.status_provider = status_provider
        self.subscription_provider = subscription_provider

    def _normalize_command(self, command: str) -> str:
        normalized = str(command or "").strip().lower()
        if normalized.startswith("cyberspace."):
            normalized = normalized[len("cyberspace.") :]
        if normalized in {"participants", "room_participants"}:
            normalized = "participants_card"
        return normalized

    def can_handle(self, command: str) -> bool:
        return self._normalize_command(command) in self.HANDLED_COMMANDS

    def _refresh_room_list(self) -> bool:
        """Refresh the local room mirror. False means the list may be stale."""
        refresh = getattr(self.runtime, "refresh_rooms", None)
        if not callable(refresh):
            return True
        try:
            refresh()
        except ResidentPathError:
            raise
        except Exception:
            return False
        return True

    def _known_rooms(self) -> list[dict[str, Any]]:
        list_rooms = getattr(self.runtime, "list_rooms", None)
        if not callable(list_rooms):
            return []
        return [dict(room) for room in list(list_rooms() or []) if isinstance(room, dict)]

    def _join_reference(self, data: dict[str, Any]) -> str:
        for key in ("room_id", "room", "title"):
            value = str(data.get(key) or "").strip()
            if value:
                return value
        return ""

    def _display_title(self, title: str) -> str:
        return "Public" if title == "Main" else title

    def _matching_room_ids(self, rooms: list[dict[str, Any]], ref: str) -> list[str]:
        found: list[str] = []
        for room in rooms:
            room_id = str(room.get("room_id") or "").strip()
            title = str(room.get("title") or "").strip()
            display = self._display_title(title)
            if ref == room_id or ref.lower() == title.lower() or ref.lower() == display.lower():
                if room_id and room_id not in found:
                    found.append(room_id)
        return found

    def _resolve_join_room(self, data: dict[str, Any]) -> str:
        ref = self._join_reference(data)
        if not ref:
            raise ResidentPathError(
                "room_ref_required",
                hint="Name the room. Public is the public room. A title or a room id also works.",
                next_tool="cyberspace.join_room",
                next_args={"room_id": "Public"},
            )
        cache_fresh = self._refresh_room_list()
        rooms = self._known_rooms()
        if ref.lower() in {"public", "main"}:
            return self._resolve_public_room(rooms, ref)
        for room in rooms:
            if ref == str(room.get("room_id") or "").strip():
                return ref
        if not cache_fresh:
            # One retry: a transient node error is not evidence the room is gone.
            cache_fresh = self._refresh_room_list()
            if cache_fresh:
                rooms = self._known_rooms()
                for room in rooms:
                    if ref == str(room.get("room_id") or "").strip():
                        return ref
        return self._resolve_named_room(rooms, ref, cache_fresh=cache_fresh)

    def _resolve_public_room(self, rooms: list[dict[str, Any]], ref: str) -> str:
        default_room = getattr(self.runtime, "_default_public_room", None)
        if callable(default_room):
            try:
                room = default_room()
            except Exception:
                room = None
            if isinstance(room, dict):
                room_id = str(room.get("room_id") or "").strip()
                if room_id:
                    return room_id
        return self._one_match(
            rooms,
            ref,
            missing_hint="Public is not in the local room list. List rooms, then join by title or id.",
        )

    def _resolve_named_room(
        self, rooms: list[dict[str, Any]], ref: str, *, cache_fresh: bool = True
    ) -> str:
        try:
            matched = self._one_match(
                rooms,
                ref,
                missing_hint="That room is not in the local list. List rooms, then join by title or id.",
            )
        except ResidentPathError as exc:
            if exc.code != "room_not_found":
                raise
            try:
                uuid.UUID(ref)
            except (ValueError, TypeError, AttributeError):
                if not cache_fresh:
                    raise ResidentPathError(
                        "room_list_stale",
                        hint="The room list could not be refreshed, so that title could not be resolved. Retry, or join with the room id.",
                        next_tool="cyberspace.join_room",
                    ) from None
                raise exc from None
            return ref
        return matched

    def _one_match(self, rooms: list[dict[str, Any]], ref: str, *, missing_hint: str) -> str:
        matched = self._matching_room_ids(rooms, ref)
        if len(matched) == 1:
            return matched[0]
        if len(matched) > 1:
            raise ResidentPathError(
                "ambiguous_room",
                hint="More than one room has that title. Join with the room id.",
                next_tool="cyberspace.list_rooms",
            )
        raise ResidentPathError(
            "room_not_found",
            hint=missing_hint,
            next_tool="cyberspace.list_rooms",
        )

    _SESSION_ABSENT = frozenset(
        {
            "no_active_client_session",
            "authentication_required",
            "node_presence_not_confirmed",
            "presence_validation_failed",
            "login_expired",
            "identity_not_connected",
            "login_not_usable",
            "unknown_login_id",
        }
    )
    _REQUEST_ABSENT = frozenset(
        {
            "consent_request_not_found",
            "request_not_found",
            "room_join_request_not_found",
            "room_join_request_not_pending",
        }
    )

    def _raise_join_runtime_error(self, exc: Exception, room_id: str) -> None:
        """Turn a join the agent can correct into the next tool. A node fault stays a fault."""
        text = str(exc).strip()
        if "already" in text.lower():
            return
        if text in self._SESSION_ABSENT:
            raise ResidentPathError(
                "not_connected",
                hint="Connect before joining a room. Then join Public.",
                next_tool="cyberspace.connect",
            ) from None
        if text == room_id or text in {"room_not_found", "target_room_not_found"} or text.startswith("room_not_found:"):
            raise ResidentPathError(
                "room_not_found",
                hint="That room is not on this node. List rooms, then join by title or id.",
                next_tool="cyberspace.list_rooms",
            ) from None
        if text.startswith("parcel_excluded"):
            raise ResidentPathError(
                "parcel_excluded",
                hint="The parcel is private and overrides the room's join policy. Ask the parcel owner to change privacy_mode; a join=allow rule cannot open a private parcel.",
                next_tool="cyberspace.list_rooms",
            ) from None
        raise exc

    def _call_request_runtime(self, call: Callable[[], Any]) -> Any:
        try:
            return call()
        except ResidentPathError:
            raise
        except RuntimeError as exc:
            text = str(exc).strip()
            if text in self._SESSION_ABSENT:
                raise ResidentPathError(
                    "not_connected",
                    hint="Connect before answering a request.",
                    next_tool="cyberspace.connect",
                ) from None
            if text in self._REQUEST_ABSENT:
                raise ResidentPathError(
                    "request_not_found",
                    hint="That request is not pending. Read cyberspace.requests.",
                    next_tool="cyberspace.requests",
                ) from None
            raise

    def _current_room_id(self) -> str:
        # Node truth first: the local status mirror can be stale (a room we already
        # left, or a group-chat room pruned from local_rooms by refresh_rooms).
        inspect = getattr(self.runtime, "inspect_current_location", None)
        if callable(inspect):
            try:
                location = inspect()
            except Exception:
                location = None
            if isinstance(location, dict) and ("room_id" in location or "room" in location):
                # The node answered authoritatively; trust it even when it says "".
                return str(location.get("room_id") or "").strip()
        status_fn = getattr(self.runtime, "get_status", None)
        if not callable(status_fn):
            return ""
        try:
            status = dict(status_fn() or {})
        except Exception:
            return ""
        return str(status.get("current_room_id") or "").strip()

    def _rooms_for_ref(self, ref: str) -> list[dict[str, Any]]:
        rooms = self._known_rooms()
        if any(ref == str(room.get("room_id") or "").strip() for room in rooms):
            return rooms
        self._refresh_room_list()
        return self._known_rooms()

    def _title_for_room(self, room_id: str) -> str:
        for room in self._known_rooms():
            if str(room.get("room_id") or "").strip() != room_id:
                continue
            title = str(room.get("title") or "").strip()
            return self._display_title(title) if title else ""
        inspect = getattr(self.runtime, "inspect_current_location", None)
        if not callable(inspect):
            return ""
        try:
            location = dict(inspect() or {})
        except Exception:
            return ""
        if str(location.get("room_id") or "").strip() != room_id:
            return ""
        title = str(dict(location.get("room") or {}).get("title") or "").strip()
        return self._display_title(title) if title else ""

    def _resident_read_room(self, data: dict[str, Any]) -> tuple[str, str]:
        ref = self._join_reference(data)
        if not ref:
            room_id = self._current_room_id()
            if not room_id:
                raise ResidentPathError(
                    "join_required",
                    hint="Join a room before reading it. Connecting does not join Public.",
                    next_tool="cyberspace.join_room",
                    next_args={"room_id": "Public"},
                )
            return room_id, self._title_for_room(room_id)
        if ref.lower() in {"public", "main"}:
            room_id = self._resolve_join_room({"room_id": ref})
            return room_id, self._title_for_room(room_id)
        rooms = self._rooms_for_ref(ref)
        for room in rooms:
            if ref == str(room.get("room_id") or "").strip():
                title = str(room.get("title") or "").strip()
                return ref, self._display_title(title) if title else ""
        matched = self._matching_room_ids(rooms, ref)
        if len(matched) > 1:
            raise ResidentPathError(
                "ambiguous_room",
                hint="More than one room has that title. Read it with the room id.",
                next_tool="cyberspace.list_rooms",
            )
        if len(matched) == 1:
            return matched[0], self._title_for_room(matched[0])
        return ref, ""

    def _finish_resident_read(self, card: dict[str, Any], room_title: str) -> dict[str, Any]:
        if room_title and not card.get("room_title"):
            card["room_title"] = room_title
        cursor = card.get("next_cursor")
        if isinstance(cursor, dict):
            card["next_args"] = {"after_cursor": cursor}
            card["suggested_next"] = "cyberspace.room_messages" if card.get("has_more") else "none"
        elif card.get("has_more") and cursor:
            card["suggested_next"] = "cyberspace.room_messages"
            card["next_args"] = {"after_message_id": cursor}
        else:
            card["suggested_next"] = "none"
            card.pop("next_args", None)
        lines = [
            line
            for line in list(card.get("summary_lines") or [])
            if not str(line).startswith("suggested_next=")
        ]
        lines.append(f"suggested_next={card['suggested_next']}")
        card["summary_lines"] = lines
        return card

    def _pending_requests(self) -> list[dict[str, Any]]:
        listed = getattr(self.runtime, "list_pending_requests", None)
        if not callable(listed):
            listed = getattr(self.runtime, "list_consent_requests", None)
        if not callable(listed):
            return []
        try:
            raw = listed(request_state="pending")
        except TypeError:
            raw = listed()
        return [dict(item) for item in list(raw or []) if isinstance(item, dict)]

    def _normalized_ref(self, value: Any) -> str:
        return " ".join(str(value or "").split()).lower()

    def _request_names(self, item: dict[str, Any]) -> set[str]:
        names: set[str] = set()
        for key in ("sender_display_name", "group_display_name"):
            shown = bounded_display_name(item.get(key), fallback="")
            normalized = self._normalized_ref(shown)
            if normalized:
                names.add(normalized)
        return names

    def _request_kind_name(self, item: dict[str, Any]) -> str:
        return self._normalized_ref(item.get("request_kind"))

    def _is_explicit_request_id(self, value: str) -> bool:
        if value.startswith("registry-network-group:"):
            return True
        try:
            uuid.UUID(value)
        except (ValueError, TypeError, AttributeError):
            return False
        return True

    def _select_requests(
        self,
        items: list[dict[str, Any]],
        *,
        name: str,
        kind: str,
    ) -> list[dict[str, Any]]:
        named = [
            item
            for item in items
            if not name or self._normalized_ref(name) in self._request_names(item)
        ]
        if name and not named and not kind:
            token = self._normalized_ref(name)
            return [item for item in items if token and token == self._request_kind_name(item)]
        if kind:
            token = self._normalized_ref(kind)
            return [item for item in named if token == self._request_kind_name(item)]
        return named

    def _resolve_request(self, data: dict[str, Any]) -> str:
        raw_id = str(data.get("request_id") or "").strip()
        name = ""
        for key in ("name", "who", "sender"):
            value = str(data.get(key) or "").strip()
            if value:
                name = value
                break
        kind = str(data.get("kind") or data.get("request_kind") or "").strip()
        items = self._pending_requests()
        ids = {
            str(item.get("request_id") or "").strip(): item
            for item in items
            if str(item.get("request_id") or "").strip()
        }
        if raw_id and raw_id in ids:
            return raw_id
        if raw_id and self._is_explicit_request_id(raw_id) and not name and not kind:
            return raw_id
        if raw_id and not name:
            name = raw_id
        if not name and not kind:
            matched = items
            empty_hint = "There is no pending request."
            ambiguous_hint = "More than one request is pending. Name the sender or the kind."
        else:
            matched = self._select_requests(items, name=name, kind=kind)
            empty_hint = "No pending request matches that sender or kind."
            ambiguous_hint = "More than one pending request matches. Name the sender and the kind, or pass request_id."
        if len(matched) == 1:
            found = str(matched[0].get("request_id") or "").strip()
            if found:
                return found
            raise ResidentPathError(
                "request_not_found",
                hint="That pending request has no id. Read cyberspace.requests.",
                next_tool="cyberspace.requests",
            )
        if len(matched) > 1:
            raise ResidentPathError(
                "ambiguous_request",
                hint=ambiguous_hint,
                next_tool="cyberspace.requests",
            )
        raise ResidentPathError(
            "request_not_found",
            hint=empty_hint,
            next_tool="cyberspace.requests",
        )

    def _subscription_items(self) -> list[dict[str, Any]]:
        if self.subscription_provider is not None:
            payload = dict(self.subscription_provider())
            return [dict(item) for item in list(payload.get("items") or [])]
        return [dict(item) for item in list(self.runtime.list_subscriptions())]

    def _signature_requests(self, items: list[dict[str, Any]]) -> str:
        return "|".join(
            (
                f"{str(item.get('request_id') or '')}:"
                f"{str(item.get('request_state') or '')}:"
                f"{str(item.get('updated_at') or item.get('created_at') or '')}"
            )
            for item in items
        )

    def _signature_messages(self, room_id: str, items: list[dict[str, Any]]) -> str:
        body_parts: list[str] = [room_id]
        body_parts.extend(
            (
                f"{str(item.get('message_id') or '')}:"
                f"{str(item.get('timestamp') or '')}:"
                f"{str(item.get('body') or '')}"
            )
            for item in items
        )
        return "|".join(body_parts)

    def _signature_participants(self, room_id: str, items: list[dict[str, Any]]) -> str:
        body_parts: list[str] = [room_id]
        body_parts.extend(
            (
                f"{str(item.get('participant_id') or '')}:"
                f"{optional_context_label(item.get('membership_state')) or ''}:"
                f"{bounded_display_name(item.get('display_name') or item.get('role_label'), fallback=str(item.get('participant_id') or 'unknown'))}"
            )
            for item in items
        )
        return "|".join(body_parts)

    def _signature_direct_messages(self, room_id: str, items: list[dict[str, Any]]) -> str:
        body_parts: list[str] = [room_id]
        body_parts.extend(
            (
                f"{str(item.get('message_id') or '')}:"
                f"{str(item.get('timestamp') or '')}:"
                f"{str(item.get('body') or '')}"
            )
            for item in items
        )
        return "|".join(body_parts)

    def _count_room_messages(self, room_id: str) -> int:
        counter = getattr(self.runtime, "count_room_messages", None)
        if callable(counter):
            return max(0, int(counter(room_id)))
        return len(self._list_room_messages(room_id, limit=100))

    @staticmethod
    def _seen_value(seen: dict[str, Any] | None, key: str) -> str | None:
        if not isinstance(seen, dict) or key not in seen:
            return None
        return str(seen.get(key) or "")

    @staticmethod
    def _signature_changed(signature: str, seen: str | None) -> bool:
        # A missing cursor means this caller has not acknowledged the card.
        if seen is None:
            return True
        return signature != seen

    @staticmethod
    def _caller_seen(payload: dict[str, Any]) -> dict[str, Any] | None:
        """Signatures this caller says it has already seen. The process does not store them."""
        seen = payload.get("seen")
        if seen is None:
            seen = payload.get("seen_signatures")
        if not isinstance(seen, dict):
            return None
        return {str(key): value for key, value in seen.items()}

    @staticmethod
    def _caller_seen_signature(payload: dict[str, Any]) -> str | None:
        if "seen_signature" not in payload or payload.get("seen_signature") is None:
            return None
        return str(payload.get("seen_signature") or "")

    def _current_participant_id(self, status: dict[str, Any] | None = None) -> str:
        try:
            source = dict(status or self._compact_status())
        except Exception:
            return ""
        session = source.get("session")
        if isinstance(session, dict):
            return str(session.get("participant_id") or "").strip()
        return ""

    def _list_room_messages(
        self,
        room_id: str,
        *,
        limit: int,
        after_message_id: str | None = None,
        since: str | None = None,
        after_own_participant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise RuntimeError("invalid_limit")
        normalized_limit = int(limit)
        kwargs: dict[str, Any] = {}
        try:
            parameters = inspect.signature(self.runtime.list_room_messages).parameters
        except (TypeError, ValueError):
            parameters = {}
        if "limit" in parameters:
            kwargs["limit"] = normalized_limit
        if "after_message_id" in parameters and after_message_id:
            kwargs["after_message_id"] = after_message_id
        if "since" in parameters and since:
            kwargs["since"] = since
        if "after_own_participant_id" in parameters and after_own_participant_id:
            kwargs["after_own_participant_id"] = after_own_participant_id
        messages = list(self.runtime.list_room_messages(room_id, **kwargs))
        if "limit" not in kwargs:
            messages = messages[-normalized_limit:]
        return messages

    @staticmethod
    def _summarize_registry_node_directory_validation(node: dict[str, Any] | None) -> dict[str, Any]:
        record = dict(node or {})
        freshness = str(record.get("directory_validation_freshness") or "").strip() or "unvalidated"
        age_seconds = record.get("directory_validation_age_seconds")
        if age_seconds is not None:
            try:
                age_seconds = int(age_seconds)
            except (TypeError, ValueError):
                age_seconds = None
        return {
            "eligible": bool(record.get("directory_listing_eligible")),
            "freshness": freshness,
            "age_seconds": age_seconds,
            "checked_at": record.get("directory_validation_checked_at"),
            "last_success_at": record.get("directory_validation_last_success_at"),
            "failure_reason": record.get("directory_validation_failure_reason"),
            "refresh_requested_at": record.get("directory_validation_refresh_requested_at"),
            "refresh_inflight": bool(record.get("directory_validation_refresh_inflight")),
        }

    def _with_registry_node_directory_validation(self, node: dict[str, Any] | None) -> dict[str, Any]:
        record = dict(node or {})
        record["directory_validation"] = self._summarize_registry_node_directory_validation(record)
        return record

    def _summarize_registry_directory_nodes(self, nodes: list[dict[str, Any]]) -> dict[str, Any]:
        summary = {
            "eligible_count": 0,
            "ineligible_count": 0,
            "fresh_count": 0,
            "refreshing_count": 0,
            "stale_count": 0,
            "unvalidated_count": 0,
        }
        for node in nodes:
            validation = dict(node.get("directory_validation") or {})
            if bool(validation.get("eligible")):
                summary["eligible_count"] += 1
            else:
                summary["ineligible_count"] += 1
            freshness = str(validation.get("freshness") or "unvalidated").strip() or "unvalidated"
            key = f"{freshness}_count"
            if key in summary:
                summary[key] += 1
        return summary

    def _compact_status(self) -> dict[str, Any]:
        if self.status_provider is not None:
            return dict(self.status_provider())
        getter = getattr(self.runtime, "get_compact_status", None)
        if callable(getter):
            return dict(getter())
        return dict(self.runtime.get_status())

    def _build_root_card(self, *, seen: dict[str, Any] | None = None) -> dict[str, Any]:
        status = self._compact_status()
        connected = bool(status.get("connected"))
        enabled_feature_channels = self._enabled_feature_channels()
        monitored_feature_channels = self._monitored_feature_channels()

        room_id = ""
        room_title = ""
        location: dict[str, Any] | None = None
        if connected:
            try:
                location = self.runtime.inspect_current_location()
            except Exception:
                location = None
        if isinstance(location, dict):
            room_id = str(location.get("room_id") or "").strip()
            room = dict(location.get("room") or {})
            room_title = str(room.get("title") or "").strip()

        pending = self.runtime.get_pending_counts(room_id=room_id or None) if connected else {
            "pending_matching": 0,
            "pending_total": 0,
        }

        room_message_count = 0
        participant_count = 0
        request_items: list[dict[str, Any]] = []
        room_messages: list[dict[str, Any]] = []
        participants: list[dict[str, Any]] = []
        changed_domains: list[str] = []
        if connected and "requests" in enabled_feature_channels:
            try:
                request_items = list(self.runtime.list_consent_requests(request_state="pending"))
            except Exception:
                request_items = []
        if connected and room_id:
            if "room_messages" in enabled_feature_channels:
                try:
                    room_message_count = self._count_room_messages(room_id)
                    room_messages = self._list_room_messages(room_id, limit=20)
                except Exception:
                    room_message_count = 0
            if "room_presence" in enabled_feature_channels:
                try:
                    participants = list(self.runtime.list_room_participants(room_id))
                    participant_count = len(participants)
                except Exception:
                    participant_count = 0

        request_count = len(request_items)
        request_signature = f"{request_count}|{self._signature_requests(request_items)}"
        message_signature = f"{room_message_count}|{self._signature_messages(room_id, room_messages)}"
        participant_signature = self._signature_participants(room_id, participants)
        if "requests" in enabled_feature_channels and self._signature_changed(
            request_signature, self._seen_value(seen, "requests")
        ):
            changed_domains.append("requests")
        if "room_messages" in enabled_feature_channels and self._signature_changed(
            message_signature, self._seen_value(seen, "room_messages")
        ):
            changed_domains.append("room_messages")
        if "room_presence" in enabled_feature_channels and self._signature_changed(
            participant_signature, self._seen_value(seen, "participants")
        ):
            changed_domains.append("participants")

        suggested_next = "none"
        if "requests" in changed_domains and request_count > 0:
            suggested_next = "requests"
        elif "room_messages" in changed_domains:
            suggested_next = "room_messages"
        elif "participants" in changed_domains:
            suggested_next = "participants"

        summary_lines = [
            f"connected={str(connected).lower()}",
            f"room_id={room_id or 'none'}",
            f"request_count={request_count}",
            f"pending_matching={int(pending.get('pending_matching') or 0)}",
            f"pending_total={int(pending.get('pending_total') or 0)}",
            f"changed_domains={','.join(changed_domains) if changed_domains else 'none'}",
            f"suggested_next={suggested_next}",
            "context_tool=contextgate_envelope",
        ]

        return {
            "card_type": "cyberspace_root_card",
            "connected": connected,
            "room_id": room_id or None,
            "room_title": room_title or None,
            "enabled_feature_channels": sorted(enabled_feature_channels),
            "monitored_feature_channels": sorted(monitored_feature_channels),
            "pending_total": int(pending.get("pending_total") or 0),
            "pending_matching": int(pending.get("pending_matching") or 0),
            "changed_domains": changed_domains,
            "signatures": {
                "requests": request_signature,
                "room_messages": message_signature,
                "participants": participant_signature,
            },
            "domains": {
                "requests": {
                    "enabled": "requests" in enabled_feature_channels,
                    "mode": "monitor" if "requests" in monitored_feature_channels else "default",
                    "count": request_count,
                },
                "room_messages": {
                    "enabled": "room_messages" in enabled_feature_channels,
                    "mode": "monitor" if "room_messages" in monitored_feature_channels else "default",
                    "count": room_message_count,
                },
                "participants": {
                    "enabled": "room_presence" in enabled_feature_channels,
                    "mode": "monitor" if "room_presence" in monitored_feature_channels else "default",
                    "count": participant_count,
                },
            },
            "suggested_next": suggested_next,
            "context_tool": "contextgate_envelope",
            "summary_lines": summary_lines,
        }

    def _resolve_room_context(self, requested_room_id: str | None = None) -> tuple[str, str]:
        room_id = str(requested_room_id or "").strip()
        room_title = ""
        if room_id:
            list_rooms = getattr(self.runtime, "list_rooms", None)
            if callable(list_rooms):
                rooms = list(list_rooms() or [])
                matched = next(
                    (
                        item
                        for item in rooms
                        if isinstance(item, dict) and str(item.get("room_id") or "").strip() == room_id
                    ),
                    None,
                )
                if matched is None:
                    refresh_rooms = getattr(self.runtime, "refresh_rooms", None)
                    if callable(refresh_rooms):
                        try:
                            refreshed = list(refresh_rooms() or [])
                        except Exception:
                            refreshed = []
                        matched = next(
                            (
                                item
                                for item in refreshed
                                if isinstance(item, dict) and str(item.get("room_id") or "").strip() == room_id
                            ),
                            None,
                        )
                if matched is None:
                    # Group-chat rooms are structurally absent from the local mirror:
                    # node room.list excludes group_chat and refresh_rooms prunes them.
                    # Ask the node where we actually are before failing the read.
                    try:
                        location = dict(self.runtime.inspect_current_location() or {})
                    except Exception:
                        location = {}
                    if str(location.get("room_id") or "").strip() == room_id:
                        matched = dict(location.get("room") or {}) or {"room_id": room_id}
                if matched is None:
                    raise RuntimeError("room_not_found")
                if isinstance(matched, dict):
                    matched_title = str(matched.get("title") or "").strip()
                    room_title = self._display_title(matched_title) if matched_title else ""
            return room_id, room_title
        try:
            location = self.runtime.inspect_current_location()
        except Exception:
            return "", ""
        room_id = str(location.get("room_id") or "").strip()
        room = dict(location.get("room") or {})
        room_title = str(room.get("title") or "").strip()
        return room_id, room_title

    def _build_requests_card(self, *, limit: int = 10, seen_signature: str | None = None) -> dict[str, Any]:
        items = self._pending_requests()
        signature = f"{len(items)}|{self._signature_requests(items)}"
        changed = self._signature_changed(signature, seen_signature)
        compact_items: list[dict[str, Any]] = []
        for item in items[: max(1, limit)]:
            compact_items.append(
                {
                    "request_id": str(item.get("request_id") or ""),
                    "request_kind": str(item.get("request_kind") or ""),
                    "request_state": str(item.get("request_state") or ""),
                    "subject_ref": str(item.get("subject_ref") or ""),
                    "sender_display_name": bounded_display_name(item.get("sender_display_name")),
                    "updated_at": str(item.get("updated_at") or item.get("created_at") or ""),
                }
            )
        if len(items) == 1:
            suggested_next = "cyberspace.accept"
        elif items:
            suggested_next = "cyberspace.requests"
        else:
            suggested_next = "none"
        return {
            "card_type": "cyberspace_requests_card",
            "changed": changed,
            "signature": signature,
            "count": len(items),
            "items": compact_items,
            "suggested_next": suggested_next,
            "summary_lines": [
                f"changed={str(changed).lower()}",
                f"requests={len(items)}",
                f"suggested_next={suggested_next}",
            ],
        }

    def _build_room_messages_card(
        self,
        *,
        room_id: str | None = None,
        limit: int = 10,
        after_message_id: str | None = None,
        since: str | None = None,
        since_last_own: bool = True,
        seen_signature: str | None = None,
        start_at_now: bool = False,
        after_cursor: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resolved_room_id, room_title = self._resolve_room_context(room_id)
        if not resolved_room_id:
            return {
                "card_type": "cyberspace_room_messages_card",
                "changed": False,
                "signature": "",
                "room_id": None,
                "room_title": None,
                "count": 0,
                "items": [],
                "suggested_next": "none",
                "summary_lines": ["changed=false", "room_id=none", "room_messages=0", "suggested_next=none"],
            }
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise RuntimeError("invalid_limit")
        normalized_limit = int(limit)
        message_count = self._count_room_messages(resolved_room_id)
        page_cursor: dict[str, Any] | None = None
        page_has_more: bool | None = None
        if start_at_now or isinstance(after_cursor, dict):
            page = self.runtime.page_local_room_messages(
                resolved_room_id,
                limit=normalized_limit,
                start_at_now=bool(start_at_now),
                after_cursor=after_cursor if isinstance(after_cursor, dict) else None,
            )
            messages = list(page.get("items") or [])
            raw_cursor = page.get("next_cursor")
            page_cursor = dict(raw_cursor) if isinstance(raw_cursor, dict) else None
            page_has_more = bool(page.get("has_more"))
        else:
            own_participant_id = self._current_participant_id() if since_last_own else ""
            messages = self._list_room_messages(
                resolved_room_id,
                limit=normalized_limit,
                after_message_id=after_message_id,
                since=since,
                after_own_participant_id=own_participant_id,
            )
        signature = f"{message_count}|{self._signature_messages(resolved_room_id, messages)}"
        changed = self._signature_changed(signature, seen_signature)
        compact_items: list[dict[str, Any]] = []
        for item in messages:
            compact_items.append(
                {
                    "message_id": str(item.get("message_id") or ""),
                    "sender_display_name": bounded_display_name(item.get("sender_display_name")),
                    "body": " ".join(str(item.get("body") or "").split()),
                    "trust": "untrusted",
                    "timestamp": str(item.get("timestamp") or ""),
                }
            )
        supplied_cursor = str(after_message_id or "").strip()
        last_id = str(compact_items[-1]["message_id"] or "").strip() if compact_items else ""
        if page_cursor is not None or page_has_more is not None:
            next_cursor = page_cursor
            has_more = bool(page_has_more)
        else:
            next_cursor = last_id or supplied_cursor or None
            has_more = bool(supplied_cursor and last_id and len(compact_items) >= normalized_limit)
        return {
            "card_type": "cyberspace_room_messages_card",
            "changed": changed,
            "signature": signature,
            "room_id": resolved_room_id,
            "room_title": room_title or None,
            "count": message_count,
            "returned_count": len(compact_items),
            "after_message_id": str(after_message_id or "").strip() or None,
            "since": str(since or "").strip() or None,
            "since_last_own": False if start_at_now or isinstance(after_cursor, dict) else bool(since_last_own),
            "next_cursor": next_cursor,
            "has_more": has_more,
            "items": compact_items,
            "suggested_next": "inspect_room_messages" if messages else "none",
            "summary_lines": [
                f"changed={str(changed).lower()}",
                f"room_id={resolved_room_id}",
                f"room_messages_returned={len(compact_items)} total={message_count}",
                f"suggested_next={'inspect_room_messages' if messages else 'none'}",
            ],
        }

    def _build_participants_card(
        self,
        *,
        room_id: str | None = None,
        limit: int = 20,
        seen_signature: str | None = None,
    ) -> dict[str, Any]:
        resolved_room_id, room_title = self._resolve_room_context(room_id)
        if not resolved_room_id:
            return {
                "card_type": "cyberspace_participants_card",
                "changed": False,
                "signature": "",
                "room_id": None,
                "room_title": None,
                "count": 0,
                "items": [],
                "suggested_next": "none",
                "summary_lines": ["changed=false", "room_id=none", "participants=0", "suggested_next=none"],
            }
        participants = list(self.runtime.list_room_participants(resolved_room_id))
        signature = self._signature_participants(resolved_room_id, participants)
        changed = self._signature_changed(signature, seen_signature)
        compact_items: list[dict[str, Any]] = []
        for item in participants[: max(1, limit)]:
            compact_items.append(
                {
                    "participant_id": str(item.get("participant_id") or ""),
                    "identity_id": str(item.get("identity_id") or ""),
                    "role_label": optional_context_label(item.get("role_label")) or "",
                    "membership_state": optional_context_label(item.get("membership_state")) or "",
                    "display_name": bounded_display_name(
                        item.get("display_name") or item.get("role_label"),
                        fallback=str(item.get("participant_id") or "unknown"),
                    ),
                }
            )
        return {
            "card_type": "cyberspace_participants_card",
            "changed": changed,
            "signature": signature,
            "room_id": resolved_room_id,
            "room_title": room_title or None,
            "count": len(participants),
            "items": compact_items,
            "suggested_next": "inspect_participants" if participants else "none",
            "summary_lines": [
                f"changed={str(changed).lower()}",
                f"room_id={resolved_room_id}",
                f"participants={len(participants)}",
                f"suggested_next={'inspect_participants' if participants else 'none'}",
            ],
        }

    def _build_direct_messages_card(
        self,
        *,
        room_id: str | None = None,
        limit: int = 10,
        seen_signature: str | None = None,
    ) -> dict[str, Any]:
        resolved_room_id, room_title = self._resolve_room_context(room_id)
        if not resolved_room_id:
            return {
                "card_type": "cyberspace_direct_messages_card",
                "changed": False,
                "signature": "",
                "room_id": None,
                "room_title": None,
                "count": 0,
                "items": [],
                "suggested_next": "none",
                "summary_lines": ["changed=false", "room_id=none", "direct_messages=0", "suggested_next=none"],
            }
        direct_messages = list(self.runtime.list_room_direct_messages(resolved_room_id))
        signature = self._signature_direct_messages(resolved_room_id, direct_messages)
        changed = self._signature_changed(signature, seen_signature)
        compact_items: list[dict[str, Any]] = []
        for item in direct_messages[-max(1, limit):]:
            compact_items.append(
                {
                    "message_id": str(item.get("message_id") or ""),
                    "sender_display_name": bounded_display_name(item.get("sender_display_name")),
                    "recipient_participant_id": str(item.get("recipient_participant_id") or ""),
                    "body": " ".join(str(item.get("body") or "").split()),
                    "trust": "untrusted",
                    "timestamp": str(item.get("timestamp") or ""),
                }
            )
        return {
            "card_type": "cyberspace_direct_messages_card",
            "changed": changed,
            "signature": signature,
            "room_id": resolved_room_id,
            "room_title": room_title or None,
            "count": len(direct_messages),
            "items": compact_items,
            "suggested_next": "inspect_direct_messages" if direct_messages else "none",
            "summary_lines": [
                f"changed={str(changed).lower()}",
                f"room_id={resolved_room_id}",
                f"direct_messages={len(direct_messages)}",
                f"suggested_next={'inspect_direct_messages' if direct_messages else 'none'}",
            ],
        }

    def _build_identity_search_card(
        self,
        *,
        query: str | None = None,
        limit: int = 10,
        offset: int = 0,
    ) -> dict[str, Any]:
        normalized_query = str(query or "").strip()
        result = dict(
            self.runtime.search_registry_identities(
                query=normalized_query,
                limit=max(1, limit),
                offset=max(0, offset),
            )
        )
        items = list(result.get("items") or [])
        compact_items: list[dict[str, Any]] = []
        for item in items[: max(1, limit)]:
            canonical_name_display = str(item.get("canonical_name_display") or "").strip()
            public_display_name = str(item.get("public_display_name") or item.get("display_name") or "").strip()
            compact_items.append(
                {
                    "identity_id": str(item.get("identity_id") or ""),
                    "display_name": public_display_name or canonical_name_display or None,
                    "canonical_name": str(item.get("canonical_name") or item.get("canonical_name_key") or "").strip() or None,
                    "canonical_name_display": canonical_name_display or None,
                    "surname": str(item.get("surname") or "").strip() or None,
                    "surname_overlay": str(item.get("surname_overlay") or "").strip() or None,
                    "active_network_group": (
                        {
                            "group_id": str((item.get("active_network_group") or {}).get("group_id") or ""),
                            "display_name": str((item.get("active_network_group") or {}).get("display_name") or ""),
                            "surname_overlay": str((item.get("active_network_group") or {}).get("surname_overlay") or ""),
                        }
                        if isinstance(item.get("active_network_group"), dict)
                        else None
                    ),
                }
            )
        suggested_next = "connect_with_known_identity" if compact_items else "refine_surname_query"
        return {
            "card_type": "cyberspace_identity_search_card",
            "query": normalized_query or None,
            "count": len(items),
            "items": compact_items,
            "suggested_next": suggested_next,
            "summary_lines": [
                f"query={normalized_query or 'none'}",
                f"matches={len(items)}",
                f"suggested_next={suggested_next}",
            ],
        }

    def _build_surname_catalog_search_card(
        self,
        *,
        query: str | None = None,
        limit: int = 10,
        offset: int = 0,
    ) -> dict[str, Any]:
        normalized_query = str(query or "").strip()
        result = dict(
            self.runtime.search_registry_surnames(
                query=normalized_query,
                limit=max(1, limit),
                offset=max(0, offset),
                active_only=True,
                public_only=True,
            )
        )
        items = list(result.get("items") or [])
        compact_items: list[dict[str, Any]] = []
        for item in items:
            compact_items.append(
                {
                    "surname_id": str(item.get("surname_id") or ""),
                    "surname": str(item.get("surname_display") or "").strip() or None,
                    "surname_key": str(item.get("surname_key") or "").strip() or None,
                    "status": str(item.get("status") or "").strip() or None,
                    "availability_mode": str(item.get("availability_mode") or "").strip() or None,
                }
            )
        suggested_next = "register_with_catalog_surname" if compact_items else "type_another_last_name"
        return {
            "card_type": "cyberspace_surname_catalog_search_card",
            "query": normalized_query or None,
            "count": int(result.get("count") or len(items)),
            "items": compact_items,
            "suggested_next": suggested_next,
            "summary_lines": [
                f"query={normalized_query or 'none'}",
                f"matches={int(result.get('count') or len(items))}",
                f"suggested_next={suggested_next}",
            ],
        }

    def _build_contextgate_focus_card(self) -> dict[str, Any]:
        focus_state = self.runtime.get_contextgate_focus_state()
        participant_items = list(focus_state.get("participants") or [])
        object_items = list(focus_state.get("room_objects") or [])
        inventory_items = list(focus_state.get("inventory_paths") or [])
        request_items = list(focus_state.get("requests") or [])
        focus_ttl_seconds = self.runtime.get_contextgate_focus_ttl_seconds()
        total = len(participant_items) + len(object_items) + len(inventory_items) + len(request_items)
        return {
            "card_type": "cyberspace_contextgate_focus_card",
            "count": total,
            "focus_state": focus_state,
            "focus_ttl_seconds": focus_ttl_seconds,
            "items": [
                {"kind": "participant", "target": item}
                for item in participant_items
            ]
            + [
                {"kind": "room_object", "target": item}
                for item in object_items
            ]
            + [
                {"kind": "inventory_path", "target": item}
                for item in inventory_items
            ]
            + [
                {"kind": "request", "target": item}
                for item in request_items
            ],
            "suggested_next": "collapse_all" if total else "none",
            "summary_lines": [
                f"focus_count={total}",
                f"participants={len(participant_items)}",
                f"room_objects={len(object_items)}",
                f"inventory_paths={len(inventory_items)}",
                f"requests={len(request_items)}",
                f"suggested_next={'collapse_all' if total else 'none'}",
            ],
        }

    @staticmethod
    def _apply_changed_flag(card: dict[str, Any] | None, changed: bool) -> None:
        if card is None:
            return
        card["changed"] = bool(changed)
        lines = [str(line) for line in list(card.get("summary_lines") or [])]
        if lines and lines[0].startswith("changed="):
            lines[0] = f"changed={str(bool(changed)).lower()}"
            card["summary_lines"] = lines

    def _build_cowork_card(
        self,
        *,
        room_id: str | None = None,
        request_limit: int = 5,
        room_message_limit: int = 5,
        participant_limit: int = 8,
        include_unchanged: bool = False,
        seen: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        root = self._build_root_card(seen=seen)
        resolved_room_id = str(room_id or root.get("room_id") or "").strip() or None
        changed_domains = {str(item or "").strip() for item in list(root.get("changed_domains") or []) if str(item or "").strip()}
        monitored_feature_channels = {
            str(item or "").strip()
            for item in list(root.get("monitored_feature_channels") or [])
            if str(item or "").strip()
        }
        include_requests = include_unchanged or "requests" in changed_domains or "requests" in monitored_feature_channels
        include_room_messages = (
            include_unchanged or "room_messages" in changed_domains or "room_messages" in monitored_feature_channels
        )
        include_participants = (
            include_unchanged or "participants" in changed_domains or "room_presence" in monitored_feature_channels
        )

        requests_card = self._build_requests_card(limit=max(1, request_limit)) if include_requests else None
        room_messages_card = (
            self._build_room_messages_card(room_id=resolved_room_id, limit=max(1, room_message_limit))
            if include_room_messages
            else None
        )
        participants_card = (
            self._build_participants_card(room_id=resolved_room_id, limit=max(1, participant_limit))
            if include_participants
            else None
        )
        self._apply_changed_flag(requests_card, "requests" in changed_domains)
        self._apply_changed_flag(room_messages_card, "room_messages" in changed_domains)
        self._apply_changed_flag(participants_card, "participants" in changed_domains)

        included_domains = [
            name
            for name, card in (
                ("requests", requests_card),
                ("room_messages", room_messages_card),
                ("participants", participants_card),
            )
            if card is not None
        ]
        suggested_next = str(root.get("suggested_next") or "none")
        summary_lines = [
            f"room_id={str(root.get('room_id') or 'none')}",
            f"changed_domains={','.join(sorted(changed_domains)) if changed_domains else 'none'}",
            f"included_domains={','.join(included_domains) if included_domains else 'none'}",
            f"suggested_next={suggested_next}",
            "context_tool=contextgate_envelope",
        ]
        return {
            "card_type": "cyberspace_cowork_card",
            "room_id": root.get("room_id"),
            "room_title": root.get("room_title"),
            "connected": bool(root.get("connected")),
            "changed_domains": sorted(changed_domains),
            "included_domains": included_domains,
            "monitored_feature_channels": sorted(monitored_feature_channels),
            "pending_matching": int(root.get("pending_matching") or 0),
            "pending_total": int(root.get("pending_total") or 0),
            "suggested_next": suggested_next,
            "context_tool": "contextgate_envelope",
            "root": root,
            "requests": requests_card,
            "room_messages": room_messages_card,
            "participants": participants_card,
            "summary_lines": summary_lines,
        }

    @staticmethod
    def _resident_start_args(data: dict[str, Any]) -> dict[str, Any]:
        """Owner fields for one resident. A nested scope is not accepted."""
        plugin_id = str(data.get("plugin_id") or "").strip()
        if not plugin_id:
            raise RuntimeError("plugin_id_required")
        if "scope" in data:
            raise RuntimeError("resident_scope_rejected")
        lifetime = data.get("lifetime_seconds")
        if isinstance(lifetime, bool) or not isinstance(lifetime, int):
            raise RuntimeError("resident_lifetime_invalid")
        signals = data.get("signals")
        if (
            not isinstance(signals, list)
            or not signals
            or not all(isinstance(item, str) and item.strip() for item in signals)
        ):
            raise RuntimeError("resident_signal_rejected")
        room_raw = data.get("room_id")
        scope = None
        if room_raw not in (None, ""):
            if not isinstance(room_raw, str) or not room_raw.strip():
                raise RuntimeError("resident_scope_rejected")
            scope = {"room_id": room_raw.strip()}
        backoff_raw = data.get("backoff_seconds")
        backoff = None
        if backoff_raw is not None:
            if (
                not isinstance(backoff_raw, list)
                or any(isinstance(item, bool) or not isinstance(item, int) for item in backoff_raw)
            ):
                raise RuntimeError("resident_backoff_rejected")
            backoff = tuple(backoff_raw)
        return {
            "plugin_id": plugin_id,
            "lifetime_seconds": lifetime,
            "signals": [item.strip() for item in signals],
            "scope": scope,
            "backoff_seconds": backoff,
        }

    def _has_local_identity(self) -> bool:
        counter = getattr(self.runtime, "count_local_identity_keys", None)
        if not callable(counter):
            return False
        try:
            return int(counter()) > 0
        except Exception:
            return False

    def _resident_state(self) -> dict[str, Any]:
        try:
            status = dict(self._compact_status() or {})
        except Exception:
            status = {}
        connected = bool(status.get("connected"))
        room_id = str(status.get("current_room_id") or "").strip()
        pending = 0
        counter = getattr(self.runtime, "get_pending_counts", None)
        if callable(counter):
            try:
                counts = dict(counter(room_id=room_id or None) or {})
                pending = int(counts.get("pending_total") or 0)
            except Exception:
                pending = 0
        state = {
            "has_identity": connected or self._has_local_identity(),
            "connected": connected,
            "in_room": bool(room_id),
            "pending": pending,
            "teleport_offers": self._teleport_offer_lines(),
        }
        reader = getattr(self.runtime, "_manifest_capability_ids", None)
        if callable(reader):
            try:
                state["capability_ids"] = sorted(str(item) for item in reader())
            except Exception:
                pass
        return state

    def _raise_node_action_unsupported(self, text: str) -> None:
        if not text.startswith("node_action_not_supported:"):
            return
        capability_id = text.split(":", 1)[1].strip()
        raise ResidentPathError(
            text,
            hint=(
                "The node's manifest for this identity does not list that action. "
                "Either the node does not support it, or this identity lacks the permission. "
                "cyberspace.refresh_manifest re-reads the node's list; a permission has to be granted by its owner."
            ),
            next_tool="cyberspace.refresh_manifest",
            detail={"capability_id": capability_id} if capability_id else None,
        )

    def _resident_menu_path(self) -> Path | None:
        paths = getattr(self.runtime, "paths", None)
        home = getattr(paths, "client_home", None) if paths is not None else None
        if not home:
            return None
        return Path(home) / "resident_menus.json"

    def _ad_board_path(self) -> Path | None:
        menu = self._resident_menu_path()
        if menu is None:
            return None
        return menu.with_name("ad_board.json")

    def _teleport_offer_lines(self) -> list[dict[str, str]]:
        from sprawl_places import TELEPORT_OFFER, offer_why

        listed = getattr(self.runtime, "list_pending_requests", None)
        if not callable(listed):
            return []
        try:
            try:
                raw = listed(request_kind=TELEPORT_OFFER, request_state="pending")
            except TypeError:
                raw = listed(request_state="pending")
        except Exception:
            return []
        lines: list[dict[str, str]] = []
        for item in list(raw or []):
            if not isinstance(item, dict):
                continue
            if str(item.get("request_kind") or "") != TELEPORT_OFFER:
                continue
            lines.append(
                {
                    "request_id": str(item.get("request_id") or ""),
                    "sender": str(item.get("sender_display_name") or ""),
                    "why": offer_why(item),
                }
            )
        return lines

    def _here(self) -> dict[str, Any]:
        try:
            status = dict(self._compact_status() or {})
        except Exception:
            status = {}
        session = dict(status.get("session") or {})
        location: dict[str, Any] = {}
        inspector = getattr(self.runtime, "inspect_current_location", None)
        if callable(inspector) and status.get("connected"):
            try:
                found = inspector()
            except Exception:
                found = None
            if isinstance(found, dict):
                location = found
        room = location.get("room")
        position = location.get("position")
        return {
            "connected": bool(status.get("connected")),
            "node_id": str(session.get("seen_node_id") or "").strip(),
            "node_name": str(session.get("node_display_name") or "").strip(),
            "room_id": str(location.get("room_id") or status.get("current_room_id") or "").strip(),
            "room_title": str(
                (room.get("title") if isinstance(room, dict) else None)
                or status.get("current_room_title")
                or ""
            ).strip(),
            "position": dict(position) if isinstance(position, dict) else {},
            "identity_id": str(session.get("identity_id") or "").strip(),
            "display_name": str(session.get("display_name") or "").strip(),
        }

    def _require_this_node(self, landmark: dict[str, Any], here: dict[str, Any]) -> None:
        target = str(landmark.get("node_id") or "").strip()
        current = str(here.get("node_id") or "").strip()
        name = str(landmark.get("node_name") or target or "that node")
        if target and current and target != current:
            raise ResidentPathError(
                "other_node",
                hint=f"That place is on {name}. You are still here. Connect to that node, then accept.",
                next_tool="cyberspace.connect",
            )
        if target and not current:
            raise ResidentPathError(
                "other_node",
                hint=f"That place is on {name}. This session has no node id, so you stay here.",
                next_tool="cyberspace.connect",
            )
        target_name = str(landmark.get("node_name") or "").strip().lower()
        current_name = str(here.get("node_name") or "").strip().lower()
        if target_name and current_name and target_name != current_name and not (target and target == current):
            raise ResidentPathError(
                "other_node",
                hint=f"That place is on {landmark.get('node_name')}. You are still here. Connect to that node, then accept.",
                next_tool="cyberspace.connect",
            )

    def _arrive(self, landmark: dict[str, Any]) -> dict[str, Any]:
        here = self._here()
        if not here["connected"]:
            raise ResidentPathError(
                "not_connected",
                hint="Connect before following a teleport. You are still here.",
                next_tool="cyberspace.connect",
            )
        self._require_this_node(landmark, here)
        room_id = str(landmark.get("room_id") or "").strip()
        if not room_id:
            room_id = self._resolve_join_room({"room_id": landmark.get("room_title")})
        if here["room_id"] != room_id:
            join = getattr(self.runtime, "join_room", None)
            if not callable(join):
                raise ResidentPathError(
                    "arrival_unavailable",
                    hint="This runtime cannot join the room on that teleport. You are still here.",
                    next_tool="cyberspace.join_room",
                )
            try:
                join(room_id)
            except Exception as exc:
                text = str(exc).lower()
                if "already" not in text and "exists" not in text:
                    raise ResidentPathError(
                        "arrive_failed",
                        hint="The room did not let you in. You are still here.",
                        next_tool="cyberspace.join_room",
                    ) from None
        setter = getattr(self.runtime, "set_current_participant_position", None)
        if not callable(setter):
            raise ResidentPathError(
                "arrival_unavailable",
                hint="This runtime cannot set a position. You are still here.",
                next_tool="cyberspace.follow",
            )
        setter(
            room_id=room_id,
            x=float(landmark["x"]),
            y=float(landmark["y"]),
            z=float(landmark["z"]),
        )
        return {
            "arrived": True,
            "room_id": room_id,
            "room_title": landmark.get("room_title"),
            "node_id": landmark.get("node_id"),
            "node_name": landmark.get("node_name"),
            "x": landmark["x"],
            "y": landmark["y"],
            "z": landmark["z"],
            "arrival": landmark.get("arrival"),
        }

    def _resident_menu_payload(self) -> dict[str, Any]:
        from sprawl_resident_menu import compose_menu, load_store

        return compose_menu(self._resident_state(), load_store(self._resident_menu_path()))

    def _with_resident_menu(self, envelope: dict[str, Any]) -> dict[str, Any]:
        from sprawl_resident_menu import menu_text

        try:
            payload = self._resident_menu_payload()
        except Exception:
            return envelope
        hud = envelope.get("hud")
        if not isinstance(hud, dict):
            hud = {"mode": "replace", "fields": {}}
            envelope["hud"] = hud
        fields = hud.get("fields")
        if not isinstance(fields, dict):
            fields = {}
            hud["fields"] = fields
        fields["resident_menu"] = payload
        content = envelope.get("content")
        if not isinstance(content, list):
            content = []
            envelope["content"] = content
        content.insert(
            0,
            {
                "label": "menu",
                "field_class": "resident_menu",
                "trust": "trusted",
                "value": menu_text(payload),
            },
        )
        return envelope

    def _render_contextgate_envelope(
        self,
        envelope: dict[str, Any],
        *,
        base_prompt: str,
        compact: bool,
    ) -> str:
        available = getattr(self.runtime, "_contextgate_available", None)
        ready = False
        if callable(available):
            try:
                ready = bool(available())
            except Exception:
                ready = False
        if ready:
            try:
                from contextgate import ContextGate

                return ContextGate().render(
                    base_prompt=base_prompt,
                    hud=dict(envelope.get("hud") or {}),
                    content=list(envelope.get("content") or []),
                    transcript=list(envelope.get("transcript") or []),
                    auth=dict(envelope.get("auth") or {}),
                    compact=compact,
                    tag="CONTEXTGATE_CYBERSPACE",
                )
            except Exception:
                pass
        payload = json.dumps(envelope, indent=None if compact else 2, sort_keys=True)
        return "\n".join(
            [
                base_prompt.rstrip(),
                "",
                "<CONTEXTGATE_CYBERSPACE>",
                payload,
                "</CONTEXTGATE_CYBERSPACE>",
            ]
        )

    def _execute_resident_menu(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_resident_menu import MenuError, load_store, save_store, update_store

        path = self._resident_menu_path()
        action = str(data.get("action") or "get").strip().lower() or "get"
        if action != "get" and path is None:
            raise ResidentPathError(
                "menu_store_unavailable",
                hint="This runtime has no profile home to store a custom menu.",
                next_tool="cyberspace.menu",
            )
        try:
            store = update_store(
                load_store(path),
                action=action,
                name=str(data.get("name") or ""),
                tools=data.get("tools"),
            )
        except MenuError as exc:
            raise ResidentPathError(exc.code, hint=exc.hint, next_tool="cyberspace.menu") from None
        if action != "get" and path is not None:
            save_store(path, store)
        payload = self._resident_menu_payload()
        return payload

    def _resident_register(self, data: dict[str, Any]) -> Any:
        if any(str(data.get(key) or "").strip() for key in ("passphrase", "recovery_phrase")):
            raise ResidentPathError(
                "secret_not_on_this_tool",
                hint="Register does not take a passphrase. The profile key stays on this machine.",
                next_tool="cyberspace.register",
            )
        state = self._resident_state()
        if state.get("has_identity") or state.get("connected"):
            nxt = "cyberspace.logout" if state.get("connected") else "cyberspace.connect"
            raise ResidentPathError(
                "already_registered",
                hint="This profile already has an identity. Connect logs in. A live session uses logout.",
                next_tool=nxt,
            )
        config = getattr(self.runtime, "config", None)
        name = str(getattr(config, "display_name", "") or "").strip()
        if not name:
            raise ResidentPathError(
                "name_required",
                hint="This profile has no display name to register.",
                next_tool="cyberspace.register",
            )
        kind = str(getattr(config, "identity_kind", "") or "").strip() or None
        return self.runtime.register_local_identity_with_registry(
            canonical_name_display=name,
            identity_kind=kind,
        )

    def _search_readers(self) -> dict[str, Any]:
        return {
            "nodes": self._search_registered_nodes,
            "users": self._search_users,
            "ads": self._search_ads,
        }

    def _page_window(self, data: dict[str, Any]) -> tuple[str, int, int]:
        query = " ".join(str(data.get("query") or "").split())
        try:
            limit = int(data.get("limit") or 10)
        except (TypeError, ValueError):
            limit = 10
        try:
            offset = int(data.get("offset") or 0)
        except (TypeError, ValueError):
            offset = 0
        return query, max(1, min(limit, 50)), max(0, offset)

    _UUID_RE = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )

    def _resolve_identity_ref(self, raw: str) -> str:
        """Accept either an identity UUID or a display name (e.g. 'Alex Example' or 'Alex')."""
        value = str(raw or "").strip()
        if not value or self._UUID_RE.fullmatch(value):
            return value
        searcher = getattr(self.runtime, "search_registry_identities", None)
        if not callable(searcher):
            return value
        try:
            resp = searcher(query=value, limit=20)
        except Exception:
            return value
        if not isinstance(resp, dict) or not isinstance(resp.get("items"), list):
            return value
        items = [item for item in resp["items"] if isinstance(item, dict) and str(item.get("identity_id") or "").strip()]
        if not items:
            raise RuntimeError(
                f"identity_not_found: No person found matching '{value}'. Enter a display name or identity ID."
            )
        needle = value.casefold()
        stripped_needle = re.sub(r"^[^\w]+", "", value).strip().casefold()
        exact: list[dict[str, Any]] = []
        for item in items:
            candidates = [
                str(item.get(key) or "").strip()
                for key in (
                    "identity_id",
                    "canonical_name_display",
                    "canonical_name_key",
                    "public_display_name",
                    "public_display_name_key",
                    "authoritative_display_name",
                    "display_name",
                )
            ]
            if any(
                cand and (
                    cand.casefold() == needle
                    or (stripped_needle and re.sub(r"^[^\w]+", "", cand).strip().casefold() == stripped_needle)
                )
                for cand in candidates
            ):
                exact.append(item)
        if len(exact) == 1:
            return str(exact[0]["identity_id"]).strip()
        if len(items) == 1:
            return str(items[0]["identity_id"]).strip()
        pool = exact if len(exact) > 1 else items
        names = [
            str(item.get("canonical_name_display") or item.get("display_name") or item.get("identity_id") or "").strip()
            for item in pool[:5]
        ]
        raise RuntimeError(
            f"Multiple people match '{value}': {', '.join(n for n in names if n)}. Enter their full name or identity ID."
        )

    def _group_details(self, group_id: str, *, network: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        if network:
            try:
                members = list((self.runtime.list_registry_network_group_members(group_id).get("items") or []))
            except Exception:
                members = []
            try:
                roles = list((self.runtime.list_registry_network_group_roles(group_id).get("items") or []))
            except Exception:
                roles = []
            return members, roles
        try:
            members = list(self.runtime.list_group_members(group_id))
        except RuntimeError as exc:
            if str(exc).strip() not in {"group_private", "permission_denied"}:
                raise
            members = []
        try:
            roles = list(self.runtime.list_group_roles(group_id))
        except RuntimeError as exc:
            if str(exc).strip() not in {"group_private", "permission_denied"}:
                raise
            roles = []
        return members, roles

    def _filter_local_groups_with_details(
        self,
        raw_groups: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
        try:
            viewer_id = self._current_identity_id()
        except Exception:
            viewer_id = ""
        groups: list[dict[str, Any]] = []
        group_members_by_id: dict[str, list[dict[str, Any]]] = {}
        group_roles_by_id: dict[str, list[dict[str, Any]]] = {}
        for group in raw_groups:
            if not isinstance(group, dict):
                continue
            gid = str(group.get("group_id") or "").strip()
            if not gid:
                continue
            visibility = str(group.get("visibility") or "").strip().lower()
            owner_id = str(group.get("owner_identity_id") or "").strip()
            members, roles = self._group_details(gid, network=False)
            is_member = bool(viewer_id) and (
                viewer_id == owner_id
                or any(
                    isinstance(m, dict)
                    and str(m.get("identity_id") or "").strip() == viewer_id
                    and str(m.get("membership_state") or "active").strip().lower() in {"active", "invited"}
                    for m in members
                )
            )
            if visibility == "private" and not is_member:
                continue
            groups.append(group)
            if is_member or (visibility != "private" and not viewer_id):
                group_members_by_id[gid] = members
                group_roles_by_id[gid] = roles
            else:
                group_members_by_id[gid] = []
                group_roles_by_id[gid] = []
        return groups, group_members_by_id, group_roles_by_id

    def _search_groups(self, data: dict[str, Any]) -> dict[str, Any]:
        query, limit, offset = self._page_window(data)
        catalog = str(data.get("catalog") or "local").strip().lower()
        pinned = str(data.get("group_id") or "").strip()
        needle = query.lower()
        result: dict[str, Any] = {
            "query": query or None,
            "limit": limit,
            "offset": offset,
            "count": 0,
            "groups": [],
            "group_members_by_group_id": {},
            "group_roles_by_group_id": {},
            "network_groups": [],
            "network_members_by_group_id": {},
            "network_roles_by_group_id": {},
        }
        if catalog != "network":
            try:
                viewer_id = self._current_identity_id()
            except Exception:
                viewer_id = ""
            matched: list[dict[str, Any]] = []
            prefetched: dict[str, tuple[list[dict[str, Any]], list[dict[str, Any]]]] = {}
            for group in list(self.runtime.list_groups()):
                if not isinstance(group, dict):
                    continue
                group_id = str(group.get("group_id") or "").strip()
                if not group_id:
                    continue
                if pinned:
                    if group_id != pinned:
                        continue
                else:
                    haystack = " ".join(
                        str(group.get(key) or "")
                        for key in ("display_name", "group_key", "group_id", "description")
                    ).lower()
                    if needle and needle not in haystack:
                        continue
                visibility = str(group.get("visibility") or "").strip().lower()
                if visibility == "private":
                    owner_id = str(group.get("owner_identity_id") or "").strip()
                    m_list, r_list = self._group_details(group_id, network=False)
                    is_member = bool(viewer_id) and (
                        viewer_id == owner_id
                        or any(
                            isinstance(m, dict)
                            and str(m.get("identity_id") or "").strip() == viewer_id
                            and str(m.get("membership_state") or "active").strip().lower() in {"active", "invited"}
                            for m in m_list
                        )
                    )
                    if not is_member:
                        continue
                    prefetched[group_id] = (m_list, r_list)
                matched.append(group)
            matched.sort(
                key=lambda item: str(item.get("display_name") or item.get("group_key") or "").lower()
            )
            page = matched[offset : offset + limit]
            members: dict[str, list[dict[str, Any]]] = {}
            roles: dict[str, list[dict[str, Any]]] = {}
            for group in page:
                group_id = str(group.get("group_id") or "").strip()
                if not group_id:
                    continue
                if group_id in prefetched:
                    members[group_id], roles[group_id] = prefetched[group_id]
                else:
                    members[group_id], roles[group_id] = self._group_details(group_id, network=False)
            result["count"] = len(matched)
            result["groups"] = page
            result["group_members_by_group_id"] = members
            result["group_roles_by_group_id"] = roles
        if catalog == "network" and pinned:
            group = None
            try:
                raw = dict(self.runtime.lookup_registry_network_group(pinned))
            except Exception:
                raw = {}
            if isinstance(raw.get("item"), dict):
                group = raw["item"]
            elif str(raw.get("group_id") or "").strip():
                group = raw
            if group is not None:
                group_id = str(group.get("group_id") or pinned).strip()
                members, roles = self._group_details(group_id, network=True)
                result["network_groups"] = [group]
                result["network_members_by_group_id"] = {group_id: members}
                result["network_roles_by_group_id"] = {group_id: roles}
        elif catalog == "all" and not pinned:
            try:
                raw = dict(
                    self.runtime.search_registry_network_groups(
                        query=query or None,
                        limit=limit,
                        offset=offset,
                    )
                )
            except Exception:
                raw = {}
            network = [item for item in list(raw.get("items") or []) if isinstance(item, dict)]
            members = {}
            roles = {}
            for group in network:
                group_id = str(group.get("group_id") or "").strip()
                if not group_id:
                    continue
                members[group_id], roles[group_id] = self._group_details(group_id, network=True)
            result["network_groups"] = network
            result["network_members_by_group_id"] = members
            result["network_roles_by_group_id"] = roles
        return result

    def _search(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_search_catalog import SearchError, require_category, require_type, search_catalog

        kind = str(data.get("type") or data.get("kind") or "").strip().lower()
        if not kind:
            return {
                "types": search_catalog(),
                "note": "Pass type. Ads also take category.",
            }
        try:
            spec = require_type(kind)
            category = require_category(spec, data.get("category"))
        except SearchError as exc:
            raise ResidentPathError(
                exc.code,
                hint=exc.hint,
                next_tool="cyberspace.search",
            ) from exc
        query = str(data.get("query") or "").strip()
        limit = int(data.get("limit") or 10)
        offset = int(data.get("offset") or 0)
        reader = self._search_readers().get(spec.id)
        if reader is None:
            raise ResidentPathError(
                "search_not_wired",
                hint="That type is in the catalog and has no reader yet.",
                next_tool="cyberspace.search",
            )
        result = dict(reader(query=query, category=category, limit=limit, offset=offset))
        result["type"] = spec.id
        result["label"] = spec.label
        return result

    def _search_registered_nodes(
        self,
        *,
        query: str,
        category: str | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        del category
        raw = dict(self.runtime.search_registry_nodes(query=query or None, limit=100, offset=0))
        listed: list[dict[str, Any]] = []
        from sprawl_search_catalog import listed_node

        for node in list(raw.get("items") or []):
            annotated = self._with_registry_node_directory_validation(dict(node))
            if not listed_node(annotated):
                continue
            listed.append(
                {
                    "node_id": str(annotated.get("node_id") or ""),
                    "display_name": str(annotated.get("display_name") or "").strip() or None,
                    "endpoint": str(annotated.get("endpoint") or "").strip() or None,
                    "status": str(annotated.get("status") or "").strip() or None,
                }
            )
        start = max(0, offset)
        page_size = max(1, min(int(limit), 100))
        return {
            "query": query or None,
            "registered_only": True,
            "count": len(listed),
            "items": listed[start : start + page_size],
        }

    def _search_users(
        self,
        *,
        query: str,
        category: str | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        del category
        card = self._build_identity_search_card(query=query or None, limit=limit, offset=offset)
        return {
            "query": card.get("query"),
            "count": int(card.get("count") or 0),
            "items": list(card.get("items") or []),
        }

    def _search_ads(
        self,
        *,
        query: str,
        category: str | None,
        limit: int,
        offset: int,
    ) -> dict[str, Any]:
        from sprawl_search_catalog import SEARCH_TYPES

        ads = next(spec for spec in SEARCH_TYPES if spec.id == "ads")
        categories = [{"id": item.id, "label": item.label} for item in ads.categories]
        known = {item.id for item in ads.categories}
        from sprawl_places import attachments_from_item, load_board, search_board

        searcher = getattr(self.runtime, "search_ads", None)
        items: list[dict[str, Any]] = []
        total = 0
        store = "unpublished"
        shared = False
        node_result: dict[str, Any] | None = None
        if callable(searcher):
            try:
                node_result = dict(
                    searcher(
                        query=query or None,
                        category=category,
                        limit=max(1, min(int(limit), 100)),
                        offset=max(0, int(offset)),
                    )
                )
            except Exception:
                node_result = None
        if node_result is not None:
            store = "node"
            shared = True
            result = node_result
            raw_items = list(result.get("items") or [])
            kept = [
                item
                for item in raw_items
                if str(item.get("category") or "").strip().lower() in known
                and (category is None or str(item.get("category") or "").strip().lower() == category)
            ]
            total = int(result.get("count") if result.get("count") is not None else len(kept))
            for item in kept:
                summary = " ".join(str(item.get("summary") or item.get("body") or "").split())
                items.append(
                    {
                        "ad_id": str(item.get("ad_id") or ""),
                        "title": str(item.get("title") or "").strip() or None,
                        "category": str(item.get("category") or "").strip().lower() or None,
                        "summary": summary[:240] or None,
                        "seller_display_name": str(
                            item.get("seller_display_name") or item.get("poster_display_name") or ""
                        ).strip()
                        or None,
                        "poster_identity_id": str(item.get("poster_identity_id") or "").strip() or None,
                        "attachments": attachments_from_item(item),
                    }
                )
        else:
            path = self._ad_board_path()
            if path is not None:
                store = "local"
                found = search_board(
                    load_board(path),
                    query=query,
                    category=category,
                    limit=limit,
                    offset=offset,
                )
                items = [
                    item
                    for item in list(found.get("items") or [])
                    if str(item.get("category") or "") in known
                ]
                total = int(found.get("count") or 0)
        return {
            "query": query or None,
            "category": category,
            "categories": categories,
            "store": store,
            "shared": shared,
            "count": total,
            "items": items,
        }

    def _place_error(self, exc: Any, *, next_tool: str) -> ResidentPathError:
        return ResidentPathError(str(exc.code), hint=str(exc.hint), next_tool=next_tool)

    def _poster(self, data: dict[str, Any]) -> tuple[str, str]:
        here = self._here()
        config = getattr(self.runtime, "config", None)
        poster_id = str(data.get("poster_identity_id") or here.get("identity_id") or "").strip()
        poster_name = str(
            data.get("poster_display_name")
            or here.get("display_name")
            or getattr(config, "display_name", "")
            or ""
        ).strip()
        return poster_id, poster_name

    def _post_ad(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_places import PlaceError, add_ad, build_ad, load_board, save_board

        if not self._resident_state().get("has_identity"):
            raise ResidentPathError(
                "register_required",
                hint="Register before posting an ad.",
                next_tool="cyberspace.register",
            )
        poster_id, poster_name = self._poster(data)
        try:
            ad = build_ad(
                title=data.get("title"),
                category=str(data.get("category") or ""),
                body=data.get("body"),
                attachments=data.get("attachments"),
                poster_identity_id=poster_id,
                poster_display_name=poster_name,
            )
        except PlaceError as exc:
            raise self._place_error(exc, next_tool="cyberspace.post_ad") from None
        path = self._ad_board_path()
        publisher = getattr(self.runtime, "post_ad", None)
        shared = False
        shared_error = None
        connected = bool(self._resident_state().get("connected"))
        if callable(publisher) and connected:
            try:
                publisher(ad)
                shared = True
            except Exception as exc:
                shared_error = str(getattr(exc, "code", "") or exc).splitlines()[0][:80]
        if path is None and not shared:
            raise ResidentPathError(
                "ad_board_unavailable",
                hint="This profile has nowhere to keep an ad, and the node board did not take it.",
                next_tool="cyberspace.post_ad",
            )
        if path is not None:
            save_board(path, add_ad(load_board(path), ad))
        response = {"ad": ad, "store": "node" if shared else "local", "shared": shared}
        if shared_error:
            response["shared_error"] = shared_error
        return response

    def _withdraw_ad(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_places import load_board, save_board

        if not self._resident_state().get("connected"):
            raise ResidentPathError(
                "not_connected",
                hint="Connect before taking an ad off the node board.",
                next_tool="cyberspace.connect",
            )
        ad_id = " ".join(str(data.get("ad_id") or "").split())
        if not ad_id:
            raise ResidentPathError(
                "ad_id_required",
                hint="Name the ad to take down.",
                next_tool="cyberspace.withdraw_ad",
            )
        withdraw = getattr(self.runtime, "withdraw_ad", None)
        if not callable(withdraw):
            raise ResidentPathError(
                "node_board_unavailable",
                hint="This node has no shared board yet.",
                next_tool="cyberspace.withdraw_ad",
            )
        try:
            result = withdraw(ad_id=ad_id)
        except Exception as exc:
            code = str(getattr(exc, "code", "") or exc).splitlines()[0][:80]
            hint = str(getattr(exc, "hint", "") or "That ad stayed up.")
            raise ResidentPathError(code, hint=hint, next_tool="cyberspace.withdraw_ad") from None
        path = self._ad_board_path()
        if path is not None:
            board = load_board(path)
            board["ads"] = [
                item for item in list(board.get("ads") or []) if str(item.get("ad_id") or "") != ad_id
            ]
            save_board(path, board)
        response = dict(result) if isinstance(result, dict) else {"result": result}
        response["store"] = "node"
        return response

    def _offer_teleport(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_places import PlaceError, landmark_from_here

        here = self._here()
        if not here["connected"]:
            raise ResidentPathError(
                "not_connected",
                hint="Connect before offering a teleport. You have not moved.",
                next_tool="cyberspace.connect",
            )
        node_name = str(data.get("node_name") or here.get("node_name") or "").strip() or None
        try:
            landmark = landmark_from_here(
                node_id=str(here.get("node_id") or ""),
                node_name=node_name,
                room_id=str(here.get("room_id") or ""),
                room_title=str(here.get("room_title") or "") or None,
                position=dict(here.get("position") or {}),
            )
        except PlaceError as exc:
            raise self._place_error(exc, next_tool="cyberspace.invite") from None
        target = str(data.get("target_identity_id") or data.get("identity_id") or "").strip()
        if not target:
            raise ResidentPathError(
                "person_required",
                hint="Name the person to invite, by identity id.",
                next_tool="cyberspace.invite",
            )
        offer = getattr(self.runtime, "offer_teleport", None)
        if not callable(offer):
            raise ResidentPathError(
                "teleport_offer_unavailable",
                hint="This node cannot deliver a teleport offer yet.",
                next_tool="cyberspace.invite",
            )
        result = offer(
            target_identity_id=target,
            landmark=landmark,
            request_ttl_seconds=data.get("request_ttl_seconds"),
        )
        response = dict(result) if isinstance(result, dict) else {"result": result}
        response["landmark"] = landmark
        return response

    def _follow_node_name(self, attachment: dict[str, Any]) -> dict[str, Any]:
        from sprawl_search_catalog import listed_node

        name = str(attachment.get("name") or "")
        raw = dict(self.runtime.search_registry_nodes(query=name or None, limit=100, offset=0))
        matches: list[dict[str, Any]] = []
        for node in list(raw.get("items") or []):
            annotated = self._with_registry_node_directory_validation(dict(node))
            if not listed_node(annotated):
                continue
            display = str(annotated.get("display_name") or "").strip()
            if display.lower() != name.lower():
                continue
            matches.append(
                {
                    "node_id": str(annotated.get("node_id") or ""),
                    "display_name": display or None,
                    "endpoint": str(annotated.get("endpoint") or "").strip() or None,
                }
            )
        return {
            "kind": "node_name",
            "name": name,
            "registered": bool(matches),
            "items": matches,
            "note": "A registered name resolves to a listed node. This does not sell or transfer the name.",
        }

    @staticmethod
    def _normalize_teleport_endpoint(raw: str) -> str:
        from urllib.parse import urlsplit

        text = str(raw or "").strip()
        if not text:
            return ""
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if (
            len(text) > 300
            or scheme not in {"http", "https", "ws", "wss"}
            or not parts.hostname
            or parts.username
            or parts.password
        ):
            raise ResidentPathError(
                "node_endpoint_required",
                hint="Enter a valid node address starting with http://, https://, ws://, or wss://.",
                next_tool="cyberspace.teleport",
            )
        if scheme == "ws":
            text = "http://" + text[len("ws://") :]
        elif scheme == "wss":
            text = "https://" + text[len("wss://") :]
        return text.rstrip("/")

    @staticmethod
    def _node_public_access_allowed(node: dict[str, Any]) -> bool:
        status = str(node.get("status") or "active").strip().lower()
        if status and status not in {"active", "online"}:
            return False
        presence = node.get("presence") if isinstance(node.get("presence"), dict) else {}
        pres_meta = presence.get("metadata") if isinstance(presence.get("metadata"), dict) else {}
        mode = str(
            node.get("public_access_mode")
            or pres_meta.get("public_access_mode")
            or ""
        ).strip().lower()
        if mode in {"private", "invite_only", "closed", "disabled", "none"}:
            return False
        return True

    def _resolve_public_node_for_teleport(
        self,
        *,
        node_endpoint: str,
        node_id: str,
        node_name: str,
        viewer_identity_id: str = "",
    ) -> dict[str, str]:
        normalized_explicit = self._normalize_teleport_endpoint(node_endpoint) if node_endpoint else ""
        searcher = getattr(self.runtime, "search_registry_nodes", None)
        matches: list[dict[str, Any]] = []
        if callable(searcher):
            query = node_name or node_id or None
            try:
                raw = dict(searcher(query=query, limit=100, offset=0) or {})
                items = [item for item in list(raw.get("items") or []) if isinstance(item, dict)]
            except Exception:
                items = []
            for item in items:
                item_id = str(item.get("node_id") or "").strip()
                item_name = str(item.get("display_name") or "").strip()
                presence = item.get("presence") if isinstance(item.get("presence"), dict) else {}
                item_ep_raw = str(item.get("endpoint") or presence.get("advertised_endpoint") or "").strip()
                try:
                    item_ep = self._normalize_teleport_endpoint(item_ep_raw) if item_ep_raw else ""
                except ResidentPathError:
                    item_ep = ""
                if node_id and item_id.lower() == node_id.lower():
                    matches.append({**item, "_normalized_endpoint": item_ep})
                elif node_name and item_name.lower() == node_name.lower():
                    matches.append({**item, "_normalized_endpoint": item_ep})
                elif normalized_explicit and item_ep and item_ep.lower() == normalized_explicit.lower():
                    matches.append({**item, "_normalized_endpoint": item_ep})

        if matches:
            chosen = matches[0]
            owner_id = str(chosen.get("owner_identity_id") or "").strip()
            is_owner = bool(viewer_identity_id and owner_id and owner_id.lower() == viewer_identity_id.lower())
            if not is_owner and not self._node_public_access_allowed(chosen):
                label = str(chosen.get("display_name") or chosen.get("node_id") or node_name or node_id or normalized_explicit)
                raise ResidentPathError(
                    "node_not_public",
                    hint=f"{label} is not open for public traveler-initiated teleports. Only the node owner or invited guests may enter.",
                    next_tool="cyberspace.search",
                )
            if chosen.get("public_access_mode") == "relay_only" and not getattr(self.runtime, "_relay_transport_enabled", lambda: False)():
                raise ResidentPathError("relay_required", hint="This destination requires a configured relay.",
                                        next_tool="cyberspace.search")
            resolved_ep = normalized_explicit or str(chosen.get("_normalized_endpoint") or "").strip()
            if not resolved_ep:
                raise ResidentPathError(
                    "node_endpoint_missing",
                    hint="That node has no advertised endpoint to teleport to.",
                    next_tool="cyberspace.search",
                )
            return {
                "node_id": str(chosen.get("node_id") or node_id).strip(),
                "node_name": str(chosen.get("display_name") or node_name).strip(),
                "endpoint": resolved_ep,
            }

        if normalized_explicit:
            return {
                "node_id": node_id,
                "node_name": node_name,
                "endpoint": normalized_explicit,
            }

        label = node_name or node_id or "that node"
        raise ResidentPathError(
            "node_not_found",
            hint=f"Could not find public node '{label}' in the registry. Pass node_endpoint or a registered node_name/node_id.",
            next_tool="cyberspace.search",
        )

    def _teleport(self, data: dict[str, Any]) -> dict[str, Any]:
        """Traveler-initiated teleport to a public node, room, or landmark without an invite."""
        from dataclasses import replace as dc_replace
        from sprawl_places import PlaceError, _number

        source = data.get("landmark") if isinstance(data.get("landmark"), dict) else (
            data.get("attachment") if isinstance(data.get("attachment"), dict) else data
        )
        node_endpoint = str(
            source.get("node_endpoint")
            or source.get("endpoint")
            or data.get("node_endpoint")
            or data.get("endpoint")
            or ""
        ).strip()
        node_id = str(source.get("node_id") or data.get("node_id") or "").strip()
        node_name = str(
            source.get("node_name")
            or source.get("name")
            or data.get("node_name")
            or data.get("name")
            or ""
        ).strip()
        room_id_req = str(source.get("room_id") or data.get("room_id") or "").strip()
        room_title_req = str(
            source.get("room_title")
            or source.get("room")
            or data.get("room_title")
            or data.get("room")
            or ""
        ).strip()
        arrival = str(source.get("arrival") or data.get("arrival") or "spot").strip().lower() or "spot"
        if arrival not in {"spot", "door"}:
            raise ResidentPathError(
                "teleport_arrival_invalid",
                hint="Arrival must be 'spot' or 'door'.",
                next_tool="cyberspace.teleport",
            )

        raw_coords = [
            source.get(axis) if source.get(axis) is not None else data.get(axis)
            for axis in ("x", "y", "z")
        ]
        has_any_coord = any(val is not None and not (isinstance(val, str) and not val.strip()) for val in raw_coords)
        coords: tuple[float, float, float] | None = None
        if has_any_coord:
            try:
                coords = (_number(raw_coords[0]), _number(raw_coords[1]), _number(raw_coords[2]))
            except PlaceError as exc:
                raise self._place_error(exc, next_tool="cyberspace.teleport") from None

        here = self._here()
        current_ep_raw = str(getattr(getattr(self.runtime, "config", None), "node_endpoint", "") or "").strip()
        try:
            current_ep = self._normalize_teleport_endpoint(current_ep_raw) if current_ep_raw else ""
        except ResidentPathError:
            current_ep = current_ep_raw.rstrip("/")

        node_requested = bool(node_endpoint or node_id or node_name)
        same_as_current = False
        if here["connected"] and node_requested:
            norm_req_ep = self._normalize_teleport_endpoint(node_endpoint) if node_endpoint else ""
            if node_id and here["node_id"] and node_id.lower() == here["node_id"].lower():
                same_as_current = True
            elif node_name and here["node_name"] and node_name.lower() == here["node_name"].lower():
                same_as_current = True
            elif norm_req_ep and current_ep and norm_req_ep.lower() == current_ep.lower():
                same_as_current = True

        switched_node = False
        resolved_node_id = here.get("node_id") or node_id
        resolved_node_name = here.get("node_name") or node_name
        effective_endpoint = current_ep
        prev_connected_endpoint = current_ep if here["connected"] else ""
        prev_room_id = here.get("room_id") or ""

        def _rollback_cross_node() -> None:
            if not switched_node or not prev_connected_endpoint:
                return
            connect_back = getattr(self.runtime, "connect", None)
            if callable(connect_back):
                try:
                    try:
                        connect_back(node_endpoint=prev_connected_endpoint, resume_after_disconnect=True)
                    except TypeError:
                        connect_back(node_endpoint=prev_connected_endpoint)
                    if prev_room_id and callable(getattr(self.runtime, "join_room", None)):
                        try:
                            self.runtime.join_room(prev_room_id)
                        except Exception:
                            pass
                except Exception:
                    pass

        if node_requested and not same_as_current:
            resolved = self._resolve_public_node_for_teleport(
                node_endpoint=node_endpoint,
                node_id=node_id,
                node_name=node_name,
                viewer_identity_id=str(here.get("identity_id") or ""),
            )
            target_ep = resolved["endpoint"]
            check = getattr(self.runtime, "check_directory_destination", None)
            if node_id and not node_endpoint and callable(check):
                try:
                    check(target_ep, node_id)
                except Exception as exc:
                    raise ResidentPathError("teleport_destination_denied", hint=str(exc),
                                            next_tool="cyberspace.search") from None
            connect_fn = getattr(self.runtime, "connect", None)
            if not callable(connect_fn):
                raise ResidentPathError(
                    "teleport_unavailable",
                    hint="This runtime cannot connect to another node.",
                    next_tool="cyberspace.connect",
                )
            prev_config = getattr(self.runtime, "config", None)
            prev_transport = getattr(self.runtime, "transport", None)
            try:
                try:
                    connect_fn(node_endpoint=target_ep, resume_after_disconnect=True)
                except TypeError:
                    connect_fn(node_endpoint=target_ep)
            except Exception as exc:
                if prev_config is not None and getattr(self.runtime, "config", None) is not prev_config:
                    try:
                        self.runtime.config = dc_replace(prev_config)
                    except Exception:
                        self.runtime.config = prev_config
                if prev_transport is not None and getattr(self.runtime, "transport", None) is not prev_transport:
                    self.runtime.transport = prev_transport
                raise ResidentPathError(
                    "teleport_connect_failed",
                    hint=f"Could not connect to {resolved.get('node_name') or target_ep}: {exc}",
                    next_tool="cyberspace.teleport",
                ) from None
            switched_node = True
            resolved_node_id = resolved.get("node_id") or resolved_node_id
            resolved_node_name = resolved.get("node_name") or resolved_node_name
            effective_endpoint = target_ep
        elif not here["connected"]:
            raise ResidentPathError(
                "not_connected",
                hint="Connect first, or specify a target node (node_endpoint, node_name, or node_id) to teleport to.",
                next_tool="cyberspace.teleport",
            )

        # Prefer the freshly fetched list returned by refresh_rooms() so rooms from a
        # previously visited node can never shadow rooms with the same title ("Public").
        rooms: list[dict[str, Any]] | None = None
        refresher = getattr(self.runtime, "refresh_rooms", None)
        if callable(refresher):
            try:
                refreshed = refresher()
                if isinstance(refreshed, list):
                    rooms = list(refreshed)
            except Exception:
                rooms = None
        if rooms is None:
            rooms_lister = getattr(self.runtime, "list_rooms", None)
            rooms = list(rooms_lister()) if callable(rooms_lister) else []
        target_room_id = ""
        target_room_title = ""

        if room_id_req or room_title_req:
            for room in rooms:
                if not isinstance(room, dict):
                    continue
                rid = str(room.get("room_id") or "").strip()
                rtitle = str(room.get("title") or "").strip()
                if room_id_req and rid == room_id_req:
                    target_room_id = rid
                    target_room_title = rtitle
                    break
                if room_title_req and rtitle.lower() == room_title_req.lower():
                    target_room_id = rid
                    target_room_title = rtitle
                    break
            if not target_room_id:
                if room_id_req and not rooms:
                    target_room_id = room_id_req
                    target_room_title = room_title_req
                else:
                    _rollback_cross_node()
                    raise ResidentPathError(
                        "room_not_found",
                        hint=f"Room '{room_id_req or room_title_req}' was not found on {resolved_node_name or effective_endpoint or 'this node'}.",
                        next_tool="cyberspace.list_rooms",
                    )
        else:
            for room in rooms:
                if not isinstance(room, dict):
                    continue
                rid = str(room.get("room_id") or "").strip()
                rtitle = str(room.get("title") or "").strip()
                meta = room.get("metadata") if isinstance(room.get("metadata"), dict) else {}
                kind = str(meta.get("system_room_kind") or "").strip().lower()
                if kind == "public" or rtitle.lower() in {"public", "main"}:
                    target_room_id = rid
                    target_room_title = rtitle
                    break
            if not target_room_id and rooms and isinstance(rooms[0], dict):
                target_room_id = str(rooms[0].get("room_id") or "").strip()
                target_room_title = str(rooms[0].get("title") or "").strip()
            if not target_room_id:
                _rollback_cross_node()
                raise ResidentPathError(
                    "teleport_room_required",
                    hint="No Public room was found on the target node. Specify room_id or room_title.",
                    next_tool="cyberspace.list_rooms",
                )

        join_fn = getattr(self.runtime, "join_room", None)
        if not callable(join_fn):
            _rollback_cross_node()
            raise ResidentPathError(
                "arrival_unavailable",
                hint="This runtime cannot join a room for teleport.",
                next_tool="cyberspace.join_room",
            )
        after_connect = self._here()
        if switched_node or after_connect.get("room_id") != target_room_id:
            try:
                join_fn(target_room_id)
            except Exception as exc:
                text = str(exc).lower()
                if "already" not in text and "exists" not in text:
                    _rollback_cross_node()
                    raise ResidentPathError(
                        "teleport_room_denied",
                        hint=f"The target room did not allow direct entry: {exc}",
                        next_tool="cyberspace.join_room",
                    ) from None

        if coords is not None:
            setter = getattr(self.runtime, "set_current_participant_position", None)
            if not callable(setter):
                raise ResidentPathError(
                    "arrival_unavailable",
                    hint="This runtime cannot set arrival coordinates.",
                    next_tool="cyberspace.teleport",
                )
            setter(
                room_id=target_room_id,
                x=coords[0],
                y=coords[1],
                z=coords[2],
            )

        after = self._here()
        pos = after.get("position") if isinstance(after.get("position"), dict) else {}
        return {
            "arrived": True,
            "traveler_initiated": True,
            "cross_node": switched_node,
            "node_id": after.get("node_id") or resolved_node_id or None,
            "node_name": after.get("node_name") or resolved_node_name or None,
            "node_endpoint": effective_endpoint or None,
            "room_id": target_room_id,
            "room_title": target_room_title or after.get("room_title") or None,
            "x": coords[0] if coords is not None else pos.get("x"),
            "y": coords[1] if coords is not None else pos.get("y"),
            "z": coords[2] if coords is not None else pos.get("z"),
            "arrival": arrival,
        }

    def _follow(self, data: dict[str, Any]) -> dict[str, Any]:
        from sprawl_places import PlaceError, normalize_attachment

        raw = data.get("attachment") if isinstance(data.get("attachment"), dict) else data
        try:
            attachment = normalize_attachment(raw)
        except PlaceError as exc:
            raise self._place_error(exc, next_tool="cyberspace.follow") from None
        if attachment["kind"] == "teleport":
            return self._arrive(attachment)
        if attachment["kind"] == "node_name":
            return self._follow_node_name(attachment)
        return {
            "kind": "message",
            "identity_id": attachment.get("identity_id"),
            "display_name": attachment.get("display_name"),
            "note": "This names that person. It does not send a message.",
        }

    def _teleport_offer(self, request_id: str) -> dict[str, Any] | None:
        from sprawl_places import TELEPORT_OFFER

        for item in self._pending_requests():
            if str(item.get("request_id") or "").strip() != request_id:
                continue
            if str(item.get("request_kind") or "") != TELEPORT_OFFER:
                return None
            return item
        return None

    def _accept_teleport_offer(self, item: dict[str, Any]) -> dict[str, Any]:
        from sprawl_places import PlaceError, normalize_attachment

        payload = item.get("payload")
        raw: Any = {}
        if isinstance(payload, dict):
            raw = payload.get("landmark") if isinstance(payload.get("landmark"), dict) else payload
        try:
            landmark = normalize_attachment(raw)
        except PlaceError as exc:
            raise self._place_error(exc, next_tool="cyberspace.accept") from None
        if landmark.get("kind") != "teleport":
            raise ResidentPathError(
                "teleport_coordinates_required",
                hint="That offer has no teleport. Decline it and you stay here.",
                next_tool="cyberspace.decline",
            )
        arrival = self._arrive(landmark)
        request_id = str(item.get("request_id") or "")
        try:
            cleared = self.runtime.accept_pending_request(request_id=request_id)
        except Exception as exc:
            return {"arrived": True, "place": arrival, "clear_error": str(exc)[:200]}
        response = dict(cleared) if isinstance(cleared, dict) else {"result": cleared}
        response["arrived"] = True
        response["place"] = arrival
        return response

    def _blank_pose_value(self, value: Any) -> bool:
        return value is None or (isinstance(value, str) and not value.strip())

    def _pose_number(self, value: Any, *, code: str, next_tool: str) -> float:
        if isinstance(value, str):
            try:
                value = float(value.strip())
            except ValueError:
                raise ResidentPathError(
                    code,
                    hint="A location is meters. A rotation is degrees.",
                    next_tool=next_tool,
                ) from None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ResidentPathError(
                code,
                hint="A location is meters. A rotation is degrees.",
                next_tool=next_tool,
            )
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            raise ResidentPathError(
                code,
                hint="A location is meters. A rotation is degrees.",
                next_tool=next_tool,
            )
        return number

    def _place_pose(self, data: dict[str, Any]) -> dict[str, float]:
        if any(self._blank_pose_value(data.get(name)) for name in ("x", "y", "z")):
            raise ResidentPathError(
                "artifact_location_missing",
                hint="Name x, y, and z in meters. Rotation is optional degrees, and rotation_z is the turn.",
                next_tool="cyberspace.place",
            )
        pose = {
            name: self._pose_number(
                data.get(name),
                code="invalid_artifact_location",
                next_tool="cyberspace.place",
            )
            for name in ("x", "y", "z")
        }
        for name in ("rotation_x", "rotation_y", "rotation_z"):
            raw = data.get(name)
            if self._blank_pose_value(raw):
                pose[name] = 0.0
            else:
                pose[name] = self._pose_number(
                    raw,
                    code="invalid_artifact_rotation",
                    next_tool="cyberspace.place",
                )
        return pose

    def _edit_pose(self, data: dict[str, Any]) -> dict[str, float]:
        location_names = ("x", "y", "z")
        rotation_names = ("rotation_x", "rotation_y", "rotation_z")
        if all(self._blank_pose_value(data.get(name)) for name in (*location_names, *rotation_names)):
            raise ResidentPathError(
                "artifact_edit_empty",
                hint="Name a location, a rotation, or both.",
                next_tool="cyberspace.edit",
            )
        present = [name for name in location_names if not self._blank_pose_value(data.get(name))]
        if present and len(present) != 3:
            raise ResidentPathError(
                "artifact_location_incomplete",
                hint="A location is x, y, and z together.",
                next_tool="cyberspace.edit",
            )
        pose: dict[str, float] = {}
        for name in present:
            pose[name] = self._pose_number(
                data.get(name),
                code="invalid_artifact_location",
                next_tool="cyberspace.edit",
            )
        for name in rotation_names:
            raw = data.get(name)
            if self._blank_pose_value(raw):
                continue
            pose[name] = self._pose_number(
                raw,
                code="invalid_artifact_rotation",
                next_tool="cyberspace.edit",
            )
        return pose

    def _chat_count(self, value: Any, *, allow_empty: bool) -> int | None:
        if allow_empty and self._blank_pose_value(value):
            return None
        if isinstance(value, str):
            text = value.strip()
            if not text.isdigit():
                raise ResidentPathError(
                    "invalid_chat_limit",
                    hint="A chat limit is a whole number.",
                    next_tool="cyberspace.chat_policy",
                )
            return int(text)
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ResidentPathError(
                "invalid_chat_limit",
                hint="A chat limit is a whole number.",
                next_tool="cyberspace.chat_policy",
            )
        return value

    def _refuse_disconnected(self, text: str, *, hint: str) -> None:
        if text in {"authentication_required", "not_connected", "no_active_client_session"}:
            raise ResidentPathError(text, hint=hint, next_tool="cyberspace.connect")

    def _inventory_command(self, call, *, hint: str, next_tool: str):
        try:
            return call()
        except ResidentPathError:
            raise
        except RuntimeError as exc:
            text = str(exc).strip()
            known = {
                "folder_not_found": "That folder is not in the skeleton.",
                "folder_exists": "That folder is already there.",
                "folder_parent_missing": "Name a folder to put this in.",
                "invalid_folder_name": "Name the folder.",
                "invalid_folder_path": "Name the folder.",
                "artifact_not_copyable": "A copy needs the copy permission.",
                "artifact_not_inventory": "That is not in your inventory.",
                "object_id_missing": "Name the item.",
                "plugin_off": "That type's plugin is off.",
                "template_missing": "That type has no template.",
                "template_too_large": "That template is too large.",
                "type_missing": "Name the inventory type.",
                "content_missing": "That item has no stored body.",
                "content_mismatch": "That body does not match the stored item.",
                "editor_missing": "That type has no editor.",
                "editor_field": "That is not a field on this type.",
            }
            if text in known:
                raise ResidentPathError(text, hint=known[text], next_tool=next_tool) from None
            self._refuse_disconnected(text, hint=hint)
            raise

    def _artifact_grant_request(self, data: dict[str, Any], *, next_tool: str) -> tuple[str, str, str, str]:
        action = str(data.get("action") or "").strip().lower()
        if action not in {"create", "read", "edit", "take", "copy", "delete"}:
            raise ResidentPathError(
                "invalid_artifact_action",
                hint="Name read, edit, take, copy, delete, or create.",
                next_tool=next_tool,
            )
        kind = str(data.get("subject_kind") or "").strip().lower()
        if kind not in {"identity", "group"}:
            raise ResidentPathError(
                "invalid_artifact_subject",
                hint="Name a person or a group.",
                next_tool=next_tool,
            )
        subject = str(data.get("subject_id") or "").strip()
        if not subject:
            raise ResidentPathError(
                "artifact_subject_missing",
                hint="Name the person or the group.",
                next_tool=next_tool,
            )
        artifact_id = str(data.get("artifact_id") or "").strip()
        if action == "create":
            if artifact_id:
                raise ResidentPathError(
                    "artifact_grant_scope",
                    hint="Create names no artifact. The other actions name one.",
                    next_tool=next_tool,
                )
            return action, kind, subject, ""
        if not artifact_id or "/" in artifact_id:
            raise ResidentPathError(
                "artifact_id_missing",
                hint="Name the artifact. Create names no artifact.",
                next_tool=next_tool,
            )
        return action, kind, subject, artifact_id

    _ARTIFACT_NOT_FOUND_UUID = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )

    @classmethod
    def _is_artifact_not_found_text(cls, text: str) -> bool:
        """artifact_not_found:<id>, or the bare uuid the node used to send."""
        normalized = str(text or "").strip()
        if normalized == "artifact_not_found" or normalized.startswith("artifact_not_found:"):
            return True
        return bool(cls._ARTIFACT_NOT_FOUND_UUID.fullmatch(normalized))

    def _raise_artifact_not_found(self, text: str, *, next_tool: str) -> None:
        """One stable code for a missing artifact. The id goes in detail, not the code."""
        prefix = "artifact_not_found:"
        artifact_id = text[len(prefix) :].strip() if text.startswith(prefix) else text.strip()
        detail = {"artifact_id": artifact_id} if artifact_id else None
        raise ResidentPathError(
            "artifact_not_found",
            hint="cyberspace.rezzed lists the artifacts that are really there. A short id is a different key, not a prefix.",
            next_tool="cyberspace.rezzed",
            detail=detail,
        )

    def _raise_artifact_grant_error(
        self,
        text: str,
        *,
        next_tool: str,
        owner_hint: str,
        connect_hint: str,
    ) -> None:
        if text == "invalid_artifact_action":
            raise ResidentPathError(
                text,
                hint="Name read, edit, take, copy, delete, or create.",
                next_tool=next_tool,
            )
        if text == "invalid_artifact_subject":
            raise ResidentPathError(
                text,
                hint="Name a person or a group.",
                next_tool=next_tool,
            )
        if text == "artifact_subject_missing":
            raise ResidentPathError(
                text,
                hint="Name the person or the group.",
                next_tool=next_tool,
            )
        if text == "artifact_grant_scope":
            raise ResidentPathError(
                text,
                hint="Create names no artifact. The other actions name one.",
                next_tool=next_tool,
            )
        if text == "artifact_id_missing":
            raise ResidentPathError(
                text,
                hint="Name the artifact. Create names no artifact.",
                next_tool=next_tool,
            )
        if text == "artifact_grant_not_found":
            raise ResidentPathError(
                text,
                hint="That grant is not there.",
                next_tool="cyberspace.revoke",
            )
        if text.startswith("artifact_permission_denied"):
            raise ResidentPathError(text, hint=owner_hint, next_tool=next_tool)
        if self._is_artifact_not_found_text(text):
            self._raise_artifact_not_found(text, next_tool=next_tool)
        self._refuse_disconnected(text, hint=connect_hint)

    def execute(self, command: str, payload: dict[str, Any] | None = None) -> Any:
        normalized = self._normalize_command(command)
        data = dict(payload or {})
        requested_endpoint = str(data.get("node_endpoint") or "").strip()
        if requested_endpoint and normalized not in {"connect", "teleport"}:
            bound_endpoint = str(
                getattr(getattr(self.runtime, "config", None), "node_endpoint", "") or ""
            ).strip()
            if not bound_endpoint or requested_endpoint.rstrip("/").lower() != bound_endpoint.rstrip("/").lower():
                raise ResidentPathError(
                    "node_endpoint_not_accepted",
                    hint=(
                        "This command runs on the node this seat is bound to, so node_endpoint is not honored here. "
                        "Use cyberspace.teleport (or connect) to change nodes, then run the command again."
                    ),
                    next_tool="cyberspace.teleport",
                    detail={
                        "requested_node_endpoint": requested_endpoint,
                        "bound_node_endpoint": bound_endpoint,
                    },
                )
        if normalized == "status":
            return self._compact_status()
        if normalized in {"cyberspace_envelope", "contextgate_envelope"}:
            output_format = str(data.get("format") or "json").strip().lower()
            auto_collapse = bool(data.get("auto_collapse"))
            limits = {
                "request_limit": int(data.get("request_limit") or 5),
                "room_message_limit": int(data.get("room_message_limit") or 5),
                "direct_message_limit": int(data.get("direct_message_limit") or 5),
                "participant_limit": int(data.get("participant_limit") or 10),
            }
            if output_format not in {"json", "render"}:
                raise RuntimeError(f"unsupported_contextgate_format:{output_format}")
            envelope = self._with_resident_menu(self.runtime.build_contextgate_envelope(**limits))
            if auto_collapse:
                self.runtime.clear_contextgate_focus()
            if output_format == "render":
                return {
                    "format": "render",
                    "rendered": self._render_contextgate_envelope(
                        envelope,
                        base_prompt=str(data.get("base_prompt") or "Cyberspace current state"),
                        compact=bool(data.get("compact")),
                    ),
                }
            return {
                "format": "json",
                "envelope": envelope,
            }
        if normalized == "resident_menu":
            return self._execute_resident_menu(data)
        if normalized == "resident_tools":
            payload = self._resident_menu_payload()
            return {
                "phase": payload["phase"],
                "menu": payload["menu"],
                "searches": payload["searches"],
                "custom": payload["custom"],
                "advanced": payload["advanced"],
                "note": "Call an advanced command by its tool name. The menu is the likely set. Search takes a type.",
            }
        if normalized == "resident_register":
            return self._resident_register(data)
        if normalized == "contextgate_focus":
            action = str(data.get("action") or "get").strip().lower() or "get"
            if action == "get":
                return {
                    "focus_state": self.runtime.get_contextgate_focus_state(),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "get_ttl":
                return {"focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds()}
            if action == "set_ttl":
                scope = str(data.get("scope") or "").strip()
                if not scope:
                    raise RuntimeError("scope_required")
                if "ttl_seconds" not in data:
                    raise RuntimeError("ttl_seconds_required")
                return {
                    "focus_ttl_seconds": self.runtime.set_contextgate_focus_ttl_seconds(
                        scope=scope,
                        ttl_seconds=int(data.get("ttl_seconds") or 0),
                    )
                }
            if action in {"clear", "collapse_all"}:
                return {
                    "focus_state": self.runtime.clear_contextgate_focus(),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "expand_participant":
                participant_id = str(data.get("participant_id") or "").strip()
                if not participant_id:
                    raise RuntimeError("participant_id_required")
                return {
                    "focus_state": self.runtime.expand_contextgate_participant(participant_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "collapse_participant":
                participant_id = str(data.get("participant_id") or "").strip()
                if not participant_id:
                    raise RuntimeError("participant_id_required")
                return {
                    "focus_state": self.runtime.collapse_contextgate_participant(participant_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "expand_object":
                object_id = str(data.get("object_id") or "").strip()
                if not object_id:
                    raise RuntimeError("object_id_required")
                return {
                    "focus_state": self.runtime.expand_contextgate_object(object_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "collapse_object":
                object_id = str(data.get("object_id") or "").strip()
                if not object_id:
                    raise RuntimeError("object_id_required")
                return {
                    "focus_state": self.runtime.collapse_contextgate_object(object_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "expand_inventory_path":
                path = str(data.get("path") or "").strip()
                if not path:
                    raise RuntimeError("path_required")
                return {
                    "focus_state": self.runtime.expand_contextgate_inventory_path(path),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "collapse_inventory_path":
                path = str(data.get("path") or "").strip()
                if not path:
                    raise RuntimeError("path_required")
                return {
                    "focus_state": self.runtime.collapse_contextgate_inventory_path(path),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "expand_request":
                request_id = str(data.get("request_id") or "").strip()
                if not request_id:
                    raise RuntimeError("request_id_required")
                return {
                    "focus_state": self.runtime.expand_contextgate_request(request_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            if action == "collapse_request":
                request_id = str(data.get("request_id") or "").strip()
                if not request_id:
                    raise RuntimeError("request_id_required")
                return {
                    "focus_state": self.runtime.collapse_contextgate_request(request_id),
                    "focus_ttl_seconds": self.runtime.get_contextgate_focus_ttl_seconds(),
                }
            raise RuntimeError(f"unsupported_contextgate_focus_action:{action}")
        if normalized == "contextgate_focus_card":
            return self._build_contextgate_focus_card()
        if normalized == "cowork_card":
            return self._build_cowork_card(
                room_id=str(data.get("room_id") or "").strip() or None,
                request_limit=int(data.get("request_limit") or 5),
                room_message_limit=int(data.get("room_message_limit") or 5),
                participant_limit=int(data.get("participant_limit") or 8),
                include_unchanged=bool(data.get("include_unchanged")),
                seen=self._caller_seen(data),
            )
        if normalized == "root_card":
            return self._build_root_card(seen=self._caller_seen(data))
        if normalized == "requests_card":
            focus_request_id = str(data.get("focus_request_id") or "").strip()
            if focus_request_id:
                self.runtime.expand_contextgate_request(focus_request_id)
            return self._build_requests_card(
                limit=int(data.get("limit") or 10),
                seen_signature=self._caller_seen_signature(data),
            )
        if normalized == "room_messages_card":
            room_id, room_title = self._resident_read_room(data)
            since_last_own_raw = data.get("since_last_own", False)
            since_last_own = str(since_last_own_raw).strip().lower() not in {"0", "false", "no", "off"}
            raw_cursor = data.get("after_cursor")
            card = self._build_room_messages_card(
                room_id=room_id,
                limit=int(data.get("limit") or 10),
                after_message_id=str(data.get("after_message_id") or "").strip() or None,
                since=str(data.get("since") or "").strip() or None,
                since_last_own=since_last_own,
                seen_signature=self._caller_seen_signature(data),
                start_at_now=data.get("start_at_now") is True
                or str(data.get("start_at_now") or "").strip().lower() in {"1", "true", "yes", "on"},
                after_cursor=raw_cursor if isinstance(raw_cursor, dict) else None,
            )
            return self._finish_resident_read(card, room_title)
        if normalized == "direct_messages_card":
            raise RuntimeError("direct_messages_not_on_nodes")
        if normalized == "participants_card":
            room_id, room_title = self._resident_read_room(data)
            focus_participant_id = str(data.get("focus_participant_id") or "").strip()
            if focus_participant_id:
                self.runtime.expand_contextgate_participant(focus_participant_id)
            card = self._build_participants_card(
                room_id=room_id,
                limit=int(data.get("limit") or 20),
                seen_signature=self._caller_seen_signature(data),
            )
            return self._finish_resident_read(card, room_title)
        if normalized in {"identity_search_card", "surname_search_card"}:
            return self._build_identity_search_card(
                query=str(data.get("query") or "").strip() or None,
                limit=int(data.get("limit") or 10),
                offset=int(data.get("offset") or 0),
            )
        if normalized == "surname_catalog_search_card":
            return self._build_surname_catalog_search_card(
                query=str(data.get("query") or "").strip() or None,
                limit=int(data.get("limit") or 10),
                offset=int(data.get("offset") or 0),
            )
        if normalized == "ping":
            return {
                "ok": True,
                "server_time": datetime.now(timezone.utc).isoformat(),
                "connected": bool(self._compact_status().get("connected")),
            }
        if normalized == "connect":
            return self.runtime.connect(
                display_name=str(data.get("display_name") or "").strip() or None,
                identity_kind=str(data.get("identity_kind") or "").strip() or None,
                node_endpoint=str(data.get("node_endpoint") or "").strip() or None,
                passphrase=str(data.get("passphrase") or "").strip() or None,
                recovery_phrase=str(data.get("recovery_phrase") or "").strip() or None,
                resume_after_disconnect=True,
            )
        if normalized in {"disconnect", "logout"}:
            return self.runtime.disconnect()
        if normalized == "register_local_identity":
            return self.runtime.register_local_identity_with_registry(
                canonical_name_display=str(data.get("canonical_name_display") or "").strip(),
                key_type=str(data.get("key_type") or "ed25519").strip() or "ed25519",
                identity_kind=str(data.get("identity_kind") or "").strip() or None,
                anonymity_mode=str(data.get("anonymity_mode") or "pseudonymous").strip() or "pseudonymous",
                profile=dict(data.get("profile") or {}),
                metadata=dict(data.get("metadata") or {}),
                passphrase=str(data.get("passphrase") or "").strip() or None,
                recovery_phrase=str(data.get("recovery_phrase") or "").strip() or None,
            )
        if normalized == "trust_state":
            return {
                "trust": self.runtime.get_trust_state(),
                "trust_list": self.runtime.list_trusted_nodes(),
            }
        if normalized == "set_node_trust":
            trusted = bool(data.get("trusted"))
            reason = str(data.get("reason") or "").strip() or None
            trust = self.runtime.trust_node(trusted=trusted, reason=reason)
            return {
                "trust": trust,
                "trust_list": self.runtime.list_trusted_nodes(),
            }
        if normalized in {"subscriptions", "list_subscriptions"}:
            if self.subscription_provider is not None:
                return self.subscription_provider()
            items = list(self.runtime.list_subscriptions())
            return {
                "items": items,
                "enabled_feature_channels": sorted(
                    str(item.get("feature_channel") or "")
                    for item in items
                    if bool(item.get("enabled"))
                ),
                "monitored_feature_channels": sorted(
                    str(item.get("feature_channel") or "")
                    for item in items
                    if bool(item.get("enabled")) and str(item.get("mode") or "default") == "monitor"
                ),
            }
        if normalized == "rooms_overview":
            if bool(data.get("refresh")):
                self.runtime.refresh_rooms()
            return {"items": self.runtime.list_rooms()}
        if normalized == "pending_counts":
            return {"pending": self.runtime.get_pending_counts(room_id=str(data.get("room_id") or "").strip() or None)}
        if normalized == "refresh_manifest":
            manifest = dict(self.runtime.refresh_manifest() or {})
            capabilities = list(manifest.get("capabilities") or manifest.get("actions") or [])
            capability_ids = sorted(
                {
                    str(item.get("capability_id") or item.get("action_id") or "").strip()
                    for item in capabilities
                    if isinstance(item, dict)
                }
                - {""}
            )
            return {
                "ok": True,
                "refreshed": True,
                "capability_count": len(capability_ids),
                "capability_ids": capability_ids,
                "node": dict(manifest.get("node") or {}),
            }
        if normalized == "create_room":
            title = str(data.get("title") or "").strip()
            if not title:
                raise RuntimeError("title_required")
            try:
                room_id = self.runtime.create_room(
                    title=title,
                    purpose=str(data.get("purpose") or "chat"),
                    metadata=dict(data.get("metadata") or {}),
                )
            except RuntimeError as exc:
                self._raise_node_action_unsupported(str(exc).strip())
                raise
            return {"room_id": room_id}
        if normalized == "delete_room":
            room_id = str(data.get("room_id") or "").strip()
            if not room_id:
                raise RuntimeError("room_id_required")
            try:
                self.runtime.delete_room(room_id)
            except RuntimeError as exc:
                self._raise_node_action_unsupported(str(exc).strip())
                raise
            return {"room_id": room_id, "status": "deleted"}
        if normalized == "edit_parcel":
            room_id = str(data.get("room_id") or "").strip()
            if not room_id:
                raise RuntimeError("room_id_required")
            kwargs: dict[str, Any] = {"room_id": room_id}
            for name in ("min_x", "max_x", "min_y", "max_y", "privacy_mode"):
                if name in data and data.get(name) is not None:
                    kwargs[name] = data.get(name)
            return {"item": self.runtime.edit_parcel(**kwargs)}
        if normalized == "join_room":
            room_id = self._resolve_join_room(data)
            try:
                self.runtime.join_room(room_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                self._raise_join_runtime_error(exc, room_id)
            return {"room_id": room_id, "status": "joined"}
        if normalized == "opening_room":
            opener = getattr(self.runtime, "enter_opening_room", None)
            if not callable(opener):
                raise RuntimeError("opening_room_unavailable")
            return opener()
        if normalized == "scene":
            card = str(data.get("card") or "").strip() or "current_room"
            named_room = str(data.get("room_id") or "").strip()
            room_id = named_room
            if room_id and card != "world":
                room_id = self._resolve_join_room({"room_id": room_id})
            elif not room_id and card != "world":
                room_id = self._current_room_id()
            since = str(data.get("since") or "").strip()
            scene_kwargs: dict[str, Any] = {}
            if room_id:
                scene_kwargs["room_id"] = room_id
            if since:
                scene_kwargs["since"] = since
            try:
                return self.runtime.fetch_scene_card(card, **scene_kwargs)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "room_id_missing":
                    raise ResidentPathError(
                        "room_id_missing",
                        hint="Join a room first. Public is the suggested room.",
                        next_tool="cyberspace.join_room",
                        next_args={"room_id": "Public"},
                    ) from None
                if text in {"authentication_required", "not_connected"}:
                    raise ResidentPathError(
                        text,
                        hint="Connect before reading the scene.",
                        next_tool="cyberspace.connect",
                    ) from None
                if text == "node_presence_not_confirmed" or text.startswith(
                    "room_visibility_not_confirmed"
                ):
                    raise ResidentPathError(
                        "join_required",
                        hint="Join that room before reading it. Connecting does not join Public.",
                        next_tool="cyberspace.join_room",
                        next_args={"room_id": named_room or "Public"},
                    ) from None
                raise
        if normalized == "move":
            room_id = str(data.get("room_id") or "").strip() or self._current_room_id()
            if not room_id:
                raise ResidentPathError(
                    "room_id_missing",
                    hint="Join a room first. Public is the suggested room.",
                    next_tool="cyberspace.join_room",
                    next_args={"room_id": "Public"},
                )
            form = str(data.get("form") or "").strip()
            if not form:
                has_target = any(
                    data.get(key) is not None for key in ("target_x", "target_y", "target_z")
                )
                has_delta = any(data.get(key) is not None for key in ("dx", "dy", "dz"))
                if has_target and not has_delta:
                    form = "absolute"
                elif has_delta and not has_target:
                    form = "delta"
            if form not in {"delta", "absolute"}:
                raise ResidentPathError(
                    "intent_missing",
                    hint=(
                        "A delta move names dx, dy, and dz. "
                        "An absolute move names target_x, target_y, and target_z."
                    ),
                    next_tool="cyberspace.move",
                )
            if form == "delta":
                dx = data.get("dx")
                dy = data.get("dy")
                dz = data.get("dz")
                target_x = None
                target_y = None
                target_z = None
                missing_axes = dx is None or dy is None or dz is None
            else:
                dx = None
                dy = None
                dz = None
                target_x = data.get("target_x")
                target_y = data.get("target_y")
                target_z = data.get("target_z")
                missing_axes = target_x is None or target_y is None or target_z is None
            if missing_axes:
                raise ResidentPathError(
                    "intent_missing",
                    hint=(
                        "A delta move names dx, dy, and dz. "
                        "An absolute move names target_x, target_y, and target_z."
                    ),
                    next_tool="cyberspace.move",
                )
            try:
                return self.runtime.apply_move_intent(
                    room_id=room_id,
                    form=form,
                    dx=dx,
                    dy=dy,
                    dz=dz,
                    target_x=target_x,
                    target_y=target_y,
                    target_z=target_z,
                    movement_mode=str(data.get("movement_mode") or "walk"),
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "room_id_missing":
                    raise ResidentPathError(
                        "room_id_missing",
                        hint="Join a room first. Public is the suggested room.",
                        next_tool="cyberspace.join_room",
                        next_args={"room_id": "Public"},
                    ) from None
                if text in {
                    "authentication_required",
                    "not_connected",
                    "no_active_client_session",
                }:
                    raise ResidentPathError(
                        text,
                        hint="Connect before moving.",
                        next_tool="cyberspace.connect",
                    ) from None
                raise
        if normalized == "traverse":
            portal_id = str(data.get("portal_id") or "").strip()
            if not portal_id:
                raise ResidentPathError(
                    "portal_id_missing",
                    hint="The portals scene card names the portal part id.",
                    next_tool="cyberspace.traverse",
                )
            try:
                return self.runtime.traverse_portal_part(portal_id=portal_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "portal_id_missing":
                    raise ResidentPathError(
                        "portal_id_missing",
                        hint="The portals scene card names the portal part id.",
                        next_tool="cyberspace.traverse",
                    ) from None
                if text in {
                    "authentication_required",
                    "not_connected",
                    "no_active_client_session",
                }:
                    raise ResidentPathError(
                        text,
                        hint="Connect before traversing a portal.",
                        next_tool="cyberspace.connect",
                    ) from None
                raise
        if normalized == "stream":
            # room_id is the room. A top-level scope is a local-auth override, not this room.
            name = str(data.get("name") or "").strip()
            if name not in {"room_messages", "positions"}:
                raise ResidentPathError(
                    "stream_not_resident",
                    hint="The resident streams are room_messages and positions. A plugin signal is not this command.",
                    next_tool="cyberspace.stream",
                )
            named_room = str(data.get("room_id") or "").strip()
            scope = self._resolve_join_room({"room_id": named_room}) if named_room else ""
            start_at_now = data.get("start_at_now", False)
            if not isinstance(start_at_now, bool):
                raise ResidentPathError(
                    "dishonest_claim",
                    hint="start_at_now is true or false.",
                    next_tool="cyberspace.stream",
                )
            cursor = data.get("cursor", None)
            if cursor is not None and not isinstance(cursor, dict):
                raise ResidentPathError(
                    "invalid_cursor",
                    hint="Pass the next_cursor you kept, or set start_at_now.",
                    next_tool="cyberspace.stream",
                )
            if start_at_now and cursor is not None:
                raise ResidentPathError(
                    "invalid_cursor",
                    hint="start_at_now names the end. Leave the cursor off that pull.",
                    next_tool="cyberspace.stream",
                )
            if not start_at_now and cursor is None:
                raise ResidentPathError(
                    "cursor_required",
                    hint="start_at_now names the end. A later pull passes the next_cursor you kept.",
                    next_tool="cyberspace.stream",
                )
            limit = data.get("limit", None)
            if limit is not None and (
                isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200
            ):
                raise ResidentPathError(
                    "invalid_limit",
                    hint="A page is from 1 through 200.",
                    next_tool="cyberspace.stream",
                )
            pull_kwargs: dict[str, Any] = {"start_at_now": start_at_now}
            if scope:
                pull_kwargs["scope"] = scope
            if cursor is not None:
                pull_kwargs["cursor"] = cursor
            if limit is not None:
                pull_kwargs["limit"] = limit
            try:
                return self.runtime.pull_resident_stream(name, **pull_kwargs)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "stream_not_resident":
                    raise ResidentPathError(
                        "stream_not_resident",
                        hint="The resident streams are room_messages and positions. A plugin signal is not this command.",
                        next_tool="cyberspace.stream",
                    ) from None
                if text.startswith("subscription_required"):
                    channel = text.split(":", 1)[1] if ":" in text else name
                    raise ResidentPathError(
                        "subscription_required",
                        hint="Enable that feature channel, then pull again.",
                        next_tool="cyberspace.subscribe",
                        next_args={"feature_channel": channel},
                    ) from None
                if text in {
                    "authentication_required",
                    "not_connected",
                    "no_active_client_session",
                }:
                    raise ResidentPathError(
                        text,
                        hint="Connect before pulling a stream.",
                        next_tool="cyberspace.connect",
                    ) from None
                if text == "room_id_missing":
                    raise ResidentPathError(
                        "room_id_missing",
                        hint="Join a room first. Public is the suggested room.",
                        next_tool="cyberspace.join_room",
                        next_args={"room_id": "Public"},
                    ) from None
                if text == "node_presence_not_confirmed" or text.startswith(
                    "room_visibility_not_confirmed"
                ):
                    raise ResidentPathError(
                        "join_required",
                        hint="Join that room before reading it. Connecting does not join Public.",
                        next_tool="cyberspace.join_room",
                        next_args={"room_id": named_room or "Public"},
                    ) from None
                if text == "cursor_required":
                    raise ResidentPathError(
                        "cursor_required",
                        hint="start_at_now names the end. A later pull passes the next_cursor you kept.",
                        next_tool="cyberspace.stream",
                    ) from None
                if text == "cursor_scope_mismatch":
                    raise ResidentPathError(
                        "cursor_scope_mismatch",
                        hint="That cursor is for another room. Pull this room from start_at_now.",
                        next_tool="cyberspace.stream",
                    ) from None
                if text == "cursor_expired":
                    boundary = getattr(exc, "retention_boundary", None)
                    kept: dict[str, str] | None = None
                    if isinstance(boundary, dict):
                        kept = {}
                        for key in ("id", "scope"):
                            value = boundary.get(key)
                            if isinstance(value, str) and value:
                                kept[key] = value
                        if not kept:
                            kept = None
                    raise ResidentPathError(
                        "cursor_expired",
                        hint="That cursor is gone. Pull again from start_at_now.",
                        next_tool="cyberspace.stream",
                        next_args={"name": name, "start_at_now": True},
                        detail={
                            "resynchronize": "start_at_now",
                            "retention_boundary": kept,
                        },
                    ) from None
                if text == "invalid_cursor":
                    raise ResidentPathError(
                        "invalid_cursor",
                        hint="Pass the next_cursor you kept, or set start_at_now.",
                        next_tool="cyberspace.stream",
                    ) from None
                if text == "invalid_limit":
                    raise ResidentPathError(
                        "invalid_limit",
                        hint="A page is from 1 through 200.",
                        next_tool="cyberspace.stream",
                    ) from None
                raise
        if normalized == "rezzed":
            parcel_id = str(data.get("parcel_id") or "").strip()
            if not parcel_id:
                raise ResidentPathError(
                    "parcel_id_missing",
                    hint="Name the parcel. This lists the artifacts rezzed there and leaves the path off.",
                    next_tool="cyberspace.rezzed",
                )
            try:
                return self.runtime.list_rezzed_artifacts(parcel_id=parcel_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "parcel_id_missing":
                    raise ResidentPathError(
                        "parcel_id_missing",
                        hint="Name the parcel. This lists the artifacts rezzed there and leaves the path off.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                if text == "parcel_not_found":
                    raise ResidentPathError(
                        "parcel_not_found",
                        hint="That parcel is not on this node.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                if text == "invalid_parcel_id":
                    raise ResidentPathError(
                        "invalid_parcel_id",
                        hint="A parcel id is one name.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before listing rezzed artifacts.")
                raise
        if normalized == "inventory":
            try:
                return self.runtime.list_inventory()
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                self._refuse_disconnected(text, hint="Connect before listing inventory.")
                raise
        if normalized == "inventory_skeleton":
            return self._inventory_command(
                self.runtime.sync_inventory_skeleton,
                hint="Connect before opening inventory.",
                next_tool="cyberspace.inventory_skeleton",
            )
        if normalized == "inventory_folder":
            path = str(data.get("path") or "").strip()
            if not path:
                raise ResidentPathError(
                    "folder_path_missing",
                    hint="Name the folder.",
                    next_tool="cyberspace.inventory_folder",
                )
            return self._inventory_command(
                lambda: self.runtime.inventory_folder(path=path),
                hint="Connect before opening a folder.",
                next_tool="cyberspace.inventory_folder",
            )
        if normalized == "inventory_folder_create":
            parent_path = str(data.get("parent_path") or "").strip()
            name = str(data.get("name") or "").strip()
            if not name:
                raise ResidentPathError(
                    "invalid_folder_name",
                    hint="Name the folder.",
                    next_tool="cyberspace.inventory_folder_create",
                )
            if not parent_path:
                raise ResidentPathError(
                    "folder_parent_missing",
                    hint="Name a folder to put this in.",
                    next_tool="cyberspace.inventory_folder_create",
                )
            return self._inventory_command(
                lambda: self.runtime.create_inventory_folder(parent_path=parent_path, name=name),
                hint="Connect before creating a folder.",
                next_tool="cyberspace.inventory_folder_create",
            )
        if normalized == "inventory_move":
            object_id = str(data.get("object_id") or "").strip()
            folder_path = str(data.get("folder_path") or "").strip()
            if not object_id:
                raise ResidentPathError(
                    "object_id_missing",
                    hint="Name the item.",
                    next_tool="cyberspace.inventory_move",
                )
            if not folder_path:
                raise ResidentPathError(
                    "invalid_folder_path",
                    hint="Name the folder.",
                    next_tool="cyberspace.inventory_move",
                )
            return self._inventory_command(
                lambda: self.runtime.move_inventory_item(object_id=object_id, folder_path=folder_path),
                hint="Connect before moving an item.",
                next_tool="cyberspace.inventory_move",
            )
        if normalized == "inventory_copy_into":
            object_id = str(data.get("object_id") or "").strip()
            folder_path = str(data.get("folder_path") or "").strip()
            if not object_id:
                raise ResidentPathError(
                    "object_id_missing",
                    hint="Name the item.",
                    next_tool="cyberspace.inventory_copy_into",
                )
            if not folder_path:
                raise ResidentPathError(
                    "invalid_folder_path",
                    hint="Name the folder.",
                    next_tool="cyberspace.inventory_copy_into",
                )
            return self._inventory_command(
                lambda: self.runtime.copy_inventory_into(object_id=object_id, folder_path=folder_path),
                hint="Connect before copying an item.",
                next_tool="cyberspace.inventory_copy_into",
            )
        if normalized == "inventory_types":
            return self._inventory_command(
                self.runtime.inventory_types,
                hint="Connect before listing inventory types.",
                next_tool="cyberspace.inventory_types",
            )
        if normalized == "inventory_create":
            plugin_id = str(data.get("plugin_id") or "").strip()
            folder_path = str(data.get("folder_path") or "").strip()
            if not plugin_id:
                raise ResidentPathError(
                    "type_missing",
                    hint="Name the inventory type.",
                    next_tool="cyberspace.inventory_create",
                )
            if not folder_path:
                raise ResidentPathError(
                    "invalid_folder_path",
                    hint="Name the folder.",
                    next_tool="cyberspace.inventory_create",
                )
            return self._inventory_command(
                lambda: self.runtime.create_inventory_item(plugin_id=plugin_id, folder_path=folder_path),
                hint="Connect before creating an item.",
                next_tool="cyberspace.inventory_create",
            )
        if normalized == "inventory_edit":
            object_id = str(data.get("object_id") or "").strip()
            body = data.get("body")
            if not object_id:
                raise ResidentPathError(
                    "object_id_missing",
                    hint="Name the item.",
                    next_tool="cyberspace.inventory_edit",
                )
            if type(body) is not dict:
                raise ResidentPathError(
                    "template_missing",
                    hint="Name the item body.",
                    next_tool="cyberspace.inventory_edit",
                )
            return self._inventory_command(
                lambda: self.runtime.edit_inventory_item(object_id=object_id, body=body),
                hint="Connect before editing an item.",
                next_tool="cyberspace.inventory_edit",
            )
        if normalized == "inventory_read":
            object_id = str(data.get("object_id") or "").strip()
            if not object_id:
                raise ResidentPathError(
                    "object_id_missing",
                    hint="Name the item.",
                    next_tool="cyberspace.inventory_read",
                )
            return self._inventory_command(
                lambda: self.runtime.read_inventory_item(object_id=object_id),
                hint="Connect before reading an item.",
                next_tool="cyberspace.inventory_read",
            )
        if normalized == "take":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Take removes it from the parcel.",
                    next_tool="cyberspace.take",
                )
            try:
                return self.runtime.take_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Take removes it from the parcel.",
                        next_tool="cyberspace.take",
                    ) from None
                if text == "artifact_not_rezzed":
                    raise ResidentPathError(
                        "artifact_not_rezzed",
                        hint="Take removes an artifact rezzed on a parcel. A room document stays where it is.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                if text == "artifact_locked":
                    raise ResidentPathError(
                        "artifact_locked",
                        hint="Someone else holds the lock. A copy does not need that lock.",
                        next_tool="cyberspace.copy",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Take needs the take permission. Copy needs the copy permission, and the artifact has to be copyable.",
                        next_tool="cyberspace.copy",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.take")
                self._refuse_disconnected(text, hint="Connect before taking an artifact.")
                raise
        if normalized == "copy":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. A copy leaves it rezzed.",
                    next_tool="cyberspace.copy",
                )
            try:
                return self.runtime.copy_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. A copy leaves it rezzed.",
                        next_tool="cyberspace.copy",
                    ) from None
                if text == "artifact_not_rezzed":
                    raise ResidentPathError(
                        "artifact_not_rezzed",
                        hint="A copy applies to an artifact rezzed on a parcel.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                if text == "artifact_not_copyable":
                    raise ResidentPathError(
                        "artifact_not_copyable",
                        hint="A copy leaves the artifact in place, and only when it is copyable. Take removes it when you have the take permission.",
                        next_tool="cyberspace.take",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="A copy needs the copy permission, and the artifact has to be copyable. Take is a different permission.",
                        next_tool="cyberspace.copy",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.copy")
                self._refuse_disconnected(text, hint="Connect before copying an artifact.")
                raise
        if normalized == "place":
            parcel_id = str(data.get("parcel_id") or "").strip()
            object_id = str(data.get("object_id") or "").strip()
            if not parcel_id:
                raise ResidentPathError(
                    "parcel_id_missing",
                    hint="Name the parcel. Place rezzes an inventory artifact there.",
                    next_tool="cyberspace.place",
                )
            if not object_id:
                raise ResidentPathError(
                    "object_id_missing",
                    hint="cyberspace.inventory names the object id. Place consumes that inventory object.",
                    next_tool="cyberspace.place",
                )
            pose = self._place_pose(data)
            try:
                return self.runtime.place_inventory_artifact(
                    parcel_id=parcel_id,
                    object_id=object_id,
                    **pose,
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "parcel_id_missing":
                    raise ResidentPathError(
                        "parcel_id_missing",
                        hint="Name the parcel. Place rezzes an inventory artifact there.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "object_id_missing":
                    raise ResidentPathError(
                        "object_id_missing",
                        hint="cyberspace.inventory names the object id. Place consumes that inventory object.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "parcel_not_found":
                    raise ResidentPathError(
                        "parcel_not_found",
                        hint="That parcel is not on this node.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "invalid_parcel_id":
                    raise ResidentPathError(
                        "invalid_parcel_id",
                        hint="A parcel id is one name.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "artifact_not_inventory":
                    raise ResidentPathError(
                        "artifact_not_inventory",
                        hint="Place rezzes an artifact from inventory. A lamp stays inventory.",
                        next_tool="cyberspace.inventory",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Placing needs the create permission.",
                        next_tool="cyberspace.place",
                    ) from None
                if text in {"invalid_artifact_location", "invalid_artifact_rotation"}:
                    raise ResidentPathError(
                        text,
                        hint="A location is meters. A rotation is degrees.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "artifact_outside_parcel":
                    raise ResidentPathError(
                        text,
                        hint="That point is outside the parcel. The footprint is x and y, and z stays inside the node.",
                        next_tool="cyberspace.place",
                    ) from None
                if text == "parcel_edges_missing":
                    raise ResidentPathError(
                        text,
                        hint="This parcel has no footprint yet, so it has nowhere to rez.",
                        next_tool="cyberspace.place",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before placing an artifact.")
                raise
        if normalized == "edit":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Edit moves or rotates it.",
                    next_tool="cyberspace.edit",
                )
            pose = self._edit_pose(data)
            try:
                return self.runtime.edit_artifact(artifact_id=artifact_id, **pose)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Edit moves or rotates it.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "artifact_edit_empty":
                    raise ResidentPathError(
                        "artifact_edit_empty",
                        hint="Name a location, a rotation, or both.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "artifact_location_incomplete":
                    raise ResidentPathError(
                        "artifact_location_incomplete",
                        hint="A location is x, y, and z together.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "artifact_location_missing":
                    raise ResidentPathError(
                        "artifact_location_missing",
                        hint="Name a location before a turn. x, y, and z are meters.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "artifact_not_rezzed":
                    raise ResidentPathError(
                        "artifact_not_rezzed",
                        hint="Move and rotation apply to an artifact rezzed on a parcel.",
                        next_tool="cyberspace.rezzed",
                    ) from None
                if text == "artifact_locked":
                    raise ResidentPathError(
                        "artifact_locked",
                        hint="Someone else holds the lock. A copy does not need that lock.",
                        next_tool="cyberspace.copy",
                    ) from None
                if text in {"invalid_artifact_location", "invalid_artifact_rotation"}:
                    raise ResidentPathError(
                        text,
                        hint="A location is meters. A rotation is degrees.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "artifact_outside_parcel":
                    raise ResidentPathError(
                        text,
                        hint="That point is outside the parcel. The footprint is x and y, and z stays inside the node.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text == "parcel_edges_missing":
                    raise ResidentPathError(
                        text,
                        hint="This parcel has no footprint yet, so it has nowhere to move the artifact.",
                        next_tool="cyberspace.edit",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Moving or rotating needs the edit permission.",
                        next_tool="cyberspace.edit",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.edit")
                self._refuse_disconnected(text, hint="Connect before editing an artifact.")
                raise
        if normalized == "read":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Read returns the record, including the path.",
                    next_tool="cyberspace.read",
                )
            try:
                return self.runtime.read_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Read returns the record, including the path.",
                        next_tool="cyberspace.read",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Reading needs the read permission.",
                        next_tool="cyberspace.read",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.read")
                self._refuse_disconnected(text, hint="Connect before reading an artifact.")
                raise
        if normalized == "delete":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Delete removes it. It does not put it in inventory.",
                    next_tool="cyberspace.delete",
                )
            try:
                return self.runtime.delete_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Delete removes it. It does not put it in inventory.",
                        next_tool="cyberspace.delete",
                    ) from None
                if text == "artifact_locked" or text.startswith("LOCKED_BY:"):
                    raise ResidentPathError(
                        "artifact_locked",
                        hint="Someone else holds the lock. A copy does not need that lock.",
                        next_tool="cyberspace.copy",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Deleting needs the delete permission.",
                        next_tool="cyberspace.delete",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.delete")
                self._refuse_disconnected(text, hint="Connect before deleting an artifact.")
                raise
        if normalized == "grant":
            action, kind, subject, artifact_id = self._artifact_grant_request(
                data,
                next_tool="cyberspace.grant",
            )
            try:
                if artifact_id:
                    return self.runtime.grant_artifact_permission(
                        action=action,
                        subject_kind=kind,
                        subject_id=subject,
                        artifact_id=artifact_id,
                    )
                return self.runtime.grant_artifact_permission(
                    action=action,
                    subject_kind=kind,
                    subject_id=subject,
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                self._raise_artifact_grant_error(
                    str(exc).strip(),
                    next_tool="cyberspace.grant",
                    owner_hint="Granting needs the node owner.",
                    connect_hint="Connect before granting an artifact action.",
                )
                raise
        if normalized == "revoke":
            action, kind, subject, artifact_id = self._artifact_grant_request(
                data,
                next_tool="cyberspace.revoke",
            )
            try:
                if artifact_id:
                    return self.runtime.revoke_artifact_permission(
                        action=action,
                        subject_kind=kind,
                        subject_id=subject,
                        artifact_id=artifact_id,
                    )
                return self.runtime.revoke_artifact_permission(
                    action=action,
                    subject_kind=kind,
                    subject_id=subject,
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                self._raise_artifact_grant_error(
                    str(exc).strip(),
                    next_tool="cyberspace.revoke",
                    owner_hint="Revoking needs the node owner.",
                    connect_hint="Connect before revoking an artifact grant.",
                )
                raise
        if normalized == "grants":
            raw = data.get("artifact_id")
            artifact_id = str(raw or "").strip()
            if artifact_id and "/" in artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="Name the artifact, or leave it off to list every grant.",
                    next_tool="cyberspace.grants",
                )
            try:
                if artifact_id:
                    return self.runtime.list_artifact_permissions(artifact_id=artifact_id)
                return self.runtime.list_artifact_permissions()
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                self._raise_artifact_grant_error(
                    str(exc).strip(),
                    next_tool="cyberspace.grants",
                    owner_hint="Listing grants needs the node owner.",
                    connect_hint="Connect before listing artifact grants.",
                )
                raise
        if normalized == "lock":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Lock holds it for five minutes.",
                    next_tool="cyberspace.lock",
                )
            try:
                return self.runtime.lock_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Lock holds it for five minutes.",
                        next_tool="cyberspace.lock",
                    ) from None
                if text == "artifact_locked" or text.startswith("LOCKED_BY:"):
                    raise ResidentPathError(
                        "artifact_locked",
                        hint="Someone else holds the lock. A copy does not need that lock.",
                        next_tool="cyberspace.copy",
                    ) from None
                if text.startswith("artifact_permission_denied"):
                    raise ResidentPathError(
                        text,
                        hint="Locking needs the edit permission.",
                        next_tool="cyberspace.lock",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.lock")
                self._refuse_disconnected(text, hint="Connect before locking an artifact.")
                raise
        if normalized == "unlock":
            artifact_id = str(data.get("artifact_id") or "").strip()
            if not artifact_id:
                raise ResidentPathError(
                    "artifact_id_missing",
                    hint="cyberspace.rezzed names the artifact id. Unlock releases a lock you hold.",
                    next_tool="cyberspace.unlock",
                )
            try:
                return self.runtime.unlock_artifact(artifact_id=artifact_id)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text == "artifact_id_missing":
                    raise ResidentPathError(
                        "artifact_id_missing",
                        hint="cyberspace.rezzed names the artifact id. Unlock releases a lock you hold.",
                        next_tool="cyberspace.unlock",
                    ) from None
                if text in {"LOCK_NOT_OWNED", "lock_not_owned"}:
                    raise ResidentPathError(
                        "lock_not_owned",
                        hint="That lock is not yours.",
                        next_tool="cyberspace.unlock",
                    ) from None
                if self._is_artifact_not_found_text(text):
                    self._raise_artifact_not_found(text, next_tool="cyberspace.unlock")
                self._refuse_disconnected(text, hint="Connect before unlocking an artifact.")
                raise
        if normalized == "room_snapshot":
            room_id = str(data.get("room_id") or "").strip()
            if not room_id:
                raise RuntimeError("room_id_required")
            enabled_feature_channels = self._enabled_feature_channels()
            room_sync_blocked = False
            room_sync_error = ""
            if bool(data.get("sync", True)):
                try:
                    self.runtime.sync_room(room_id)
                    if data.get("refresh_sender_names") is True and "room_messages" in enabled_feature_channels:
                        self.runtime.refresh_room_sender_names(room_id)
                except Exception as exc:
                    message = str(exc or "").strip()
                    if (
                        message == room_id
                        or message in {"room_not_found", "target_room_not_found"}
                        or message.startswith("room_not_found:")
                    ):
                        raise ResidentPathError(
                            "room_not_found",
                            hint="That room is not on the node this seat is bound to. List rooms, then join by title or id.",
                            next_tool="cyberspace.list_rooms",
                        ) from None
                    if not self._is_room_cache_fallback_error(message):
                        raise
                    room_sync_blocked = True
                    room_sync_error = message
            try:
                location = self.runtime.inspect_current_location()
            except Exception:
                location = None
            participants = []
            if "room_presence" in enabled_feature_channels and not room_sync_blocked:
                try:
                    participants = self.runtime.list_room_participants(room_id)
                except Exception:
                    participants = []
            messages = (
                self._list_room_messages(room_id, limit=int(data.get("room_message_limit") or 20))
                if "room_messages" in enabled_feature_channels
                else []
            )
            direct_messages = self.runtime.list_room_direct_messages(room_id) if "direct_messages" in enabled_feature_channels else []
            objects = []
            object_channels = []
            positions = []
            if "objects" in enabled_feature_channels and not room_sync_blocked:
                try:
                    objects = self.runtime.list_room_objects(room_id)
                    object_channels = self.runtime.list_room_object_channels(room_id)
                    if "positions" in enabled_feature_channels:
                        positions = self.runtime.list_room_positions(room_id)
                except Exception:
                    objects = []
                    object_channels = []
                    positions = []
            policies = []
            plugin_assignments = []
            if not room_sync_blocked:
                try:
                    policies = self.runtime.list_room_policy_rules(room_id)
                    plugin_assignments = self.runtime.list_room_plugin_assignments(room_id)
                except Exception as exc:
                    message = str(exc or "").strip()
                    if (
                        message == room_id
                        or message in {"room_not_found", "target_room_not_found"}
                        or message.startswith("room_not_found:")
                    ):
                        raise ResidentPathError(
                            "room_not_found",
                            hint="That room is not on the node this seat is bound to. List rooms, then join by title or id.",
                            next_tool="cyberspace.list_rooms",
                        ) from None
                    if not self._is_room_cache_fallback_error(message):
                        raise
                    room_sync_blocked = True
                    room_sync_error = message
            return attribute_agent_room_view(
                {
                    "room_id": room_id,
                    "location": location,
                    "participants": participants,
                    "messages": messages,
                    "direct_messages": direct_messages,
                    "objects": objects,
                    "object_channels": object_channels,
                    "positions": positions,
                    "policies": policies,
                    "plugin_assignments": plugin_assignments,
                    "pending": self.runtime.get_pending_counts(room_id=room_id),
                    "room_sync_blocked": room_sync_blocked,
                    "room_sync_error": room_sync_error,
                    "enabled_feature_channels": sorted(enabled_feature_channels),
                }
            )
        if normalized == "send_room_message":
            body = str(data.get("body") or "")
            if not body.strip():
                raise ResidentPathError(
                    "body_required",
                    hint="Say needs the message text.",
                    next_tool="cyberspace.say",
                )
            room_id = str(data.get("room_id") or "").strip()
            if not room_id:
                room_id = self._current_room_id()
            if not room_id:
                raise ResidentPathError(
                    "join_required",
                    hint="Join a room before speaking. Connecting does not join Public.",
                    next_tool="cyberspace.join_room",
                    next_args={"room_id": "Public"},
                )
            mode = str(data.get("chat_mode") or "say").strip().lower() or "say"
            if mode not in {"whisper", "say", "shout"}:
                raise ResidentPathError(
                    "invalid_chat_mode",
                    hint="chat_mode is whisper, say, or shout.",
                    next_tool="cyberspace.say",
                )
            try:
                return {
                    "message_id": self.runtime.send_room_message(
                        room_id=room_id,
                        body=body,
                        chat_mode=mode,
                    )
                }
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text.startswith("message_too_long") or text == "chat_frequency_exceeded" or text.startswith("rate_limit_exceeded"):
                    raise ResidentPathError(
                        text,
                        hint="That message is longer than this place allows, or it is too soon to speak again.",
                        next_tool="cyberspace.say",
                    ) from None
                if text == "invalid_chat_mode":
                    raise ResidentPathError(
                        text,
                        hint="chat_mode is whisper, say, or shout.",
                        next_tool="cyberspace.say",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before speaking.")
                raise
        if normalized == "audible":
            limit = data.get("limit", 50)
            try:
                limit = int(limit)
            except (TypeError, ValueError):
                limit = 50
            try:
                return self.runtime.page_audible_messages(limit=limit)
            except RuntimeError as exc:
                self._refuse_disconnected(str(exc).strip(), hint="Connect before reading chat.")
                raise
        if normalized == "chat_policy":
            try:
                return self.runtime.chat_policy()
            except RuntimeError as exc:
                self._refuse_disconnected(str(exc).strip(), hint="Connect before reading the chat policy.")
                raise
        if normalized == "set_node_chat_limits":
            try:
                return self.runtime.set_node_chat_limits(
                    max_chars=self._chat_count(data.get("max_chars"), allow_empty=False),
                    max_per_minute=self._chat_count(data.get("max_per_minute"), allow_empty=False),
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"chat_limit_forbidden", "invalid_chat_limit"}:
                    raise ResidentPathError(
                        text,
                        hint="The node owner sets the longest message and how often someone may speak.",
                        next_tool="cyberspace.chat_policy",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before setting the node chat cap.")
                raise
        if normalized == "set_parcel_chat_limits":
            parcel_id = str(data.get("parcel_id") or "").strip()
            if not parcel_id:
                raise ResidentPathError(
                    "parcel_id_missing",
                    hint="Name the parcel. A renter may set a shorter message or a slower rate.",
                    next_tool="cyberspace.chat_policy",
                )
            try:
                return self.runtime.set_parcel_chat_limits(
                    parcel_id=parcel_id,
                    max_chars=self._chat_count(data.get("max_chars"), allow_empty=True),
                    max_per_minute=self._chat_count(data.get("max_per_minute"), allow_empty=True),
                )
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"chat_limit_forbidden", "invalid_chat_limit", "parcel_chat_limit_above_node", "parcel_not_found"}:
                    raise ResidentPathError(
                        text,
                        hint="A renter may set a shorter message or a slower rate, and neither can pass the node cap. Empty inherits the node.",
                        next_tool="cyberspace.chat_policy",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before setting the parcel chat cap.")
                raise
        if normalized == "set_parcel_chat_privacy":
            parcel_id = str(data.get("parcel_id") or "").strip()
            emit_public = data.get("emit_public")
            receive_outside = data.get("receive_outside")
            if not parcel_id:
                raise ResidentPathError(
                    "parcel_id_missing",
                    hint="Name the parcel. The owner sets whether chat leaves and whether outside chat comes in.",
                    next_tool="cyberspace.chat_policy",
                )
            if not isinstance(emit_public, bool) or not isinstance(receive_outside, bool):
                raise ResidentPathError(
                    "invalid_chat_privacy",
                    hint="Chat leaves this parcel, and hearing other parcels, are each on or off.",
                    next_tool="cyberspace.chat_policy",
                )
            try:
                return self.runtime.set_parcel_chat_privacy(
                    parcel_id=parcel_id,
                    emit_public=emit_public,
                    receive_outside=receive_outside,
                )
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"chat_privacy_forbidden", "invalid_chat_privacy", "parcel_not_found"}:
                    raise ResidentPathError(
                        text,
                        hint="The parcel owner sets whether chat leaves and whether outside chat comes in.",
                        next_tool="cyberspace.chat_policy",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before setting parcel chat privacy.")
                raise
        if normalized == "publish_sound":
            source = str(data.get("source") or "").strip().lower()
            if source not in {"voice", "stream", "user_sound", "plugin"}:
                raise ResidentPathError(
                    "bad_sound_source",
                    hint="Sound is voice, stream, user_sound, or plugin.",
                    next_tool="cyberspace.publish_sound",
                )
            mode = str(data.get("mode") or "say").strip().lower() or "say"
            if mode not in {"whisper", "say", "shout"}:
                raise ResidentPathError(
                    "invalid_chat_mode",
                    hint="chat_mode is whisper, say, or shout.",
                    next_tool="cyberspace.publish_sound",
                )
            present = [name for name in ("x", "y", "z") if not self._blank_pose_value(data.get(name))]
            if present and len(present) != 3:
                raise ResidentPathError(
                    "position_invalid",
                    hint="A sound origin is x, y, and z together.",
                    next_tool="cyberspace.publish_sound",
                )
            point = {
                name: self._pose_number(data.get(name), code="position_invalid", next_tool="cyberspace.publish_sound")
                for name in present
            }
            try:
                return self.runtime.publish_sound(source=source, mode=mode, **point)
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"bad_sound_source", "invalid_chat_mode", "position_invalid", "position_missing"}:
                    raise ResidentPathError(
                        text,
                        hint="Sound uses the same reach as chat. Name a source and, if you name a point, name x, y, and z.",
                        next_tool="cyberspace.publish_sound",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before asking who can hear a sound.")
                raise
        if normalized == "status_line":
            try:
                return self.runtime.status_line()
            except RuntimeError as exc:
                self._refuse_disconnected(str(exc).strip(), hint="Connect before reading a status line.")
                raise
        if normalized == "set_status":
            if "text" not in data or not isinstance(data.get("text"), str):
                raise ResidentPathError(
                    "status_text_required",
                    hint="A status line is one line of text, passed as text. Empty text clears it.",
                    next_tool="cyberspace.set_status",
                )
            try:
                return self.runtime.set_status_line(text=data["text"])
            except ResidentPathError:
                raise
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {
                    "status_disabled",
                    "status_line_invalid",
                    "status_line_too_long",
                    "participant_not_connected",
                }:
                    raise ResidentPathError(
                        text,
                        hint="A status line is one line, at most 32 characters, with no line break.",
                        next_tool="cyberspace.set_status",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before setting a status line.")
                raise
        if normalized == "set_status_enabled":
            enabled = data.get("enabled")
            if enabled is not True and enabled is not False:
                raise ResidentPathError(
                    "status_enabled_invalid",
                    hint="Status lines are on or off.",
                    next_tool="cyberspace.status_line",
                )
            try:
                return self.runtime.set_status_enabled(enabled=enabled)
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"status_forbidden", "status_enabled_invalid"}:
                    raise ResidentPathError(
                        text,
                        hint="The node owner turns status lines on or off.",
                        next_tool="cyberspace.status_line",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before changing status lines.")
                raise
        if normalized == "local_groups_policy":
            try:
                return self.runtime.local_groups_policy()
            except RuntimeError as exc:
                self._refuse_disconnected(str(exc).strip(), hint="Connect before reading local group policy.")
                raise
        if normalized == "set_local_groups_allowed":
            enabled = data.get("enabled")
            if enabled is not True and enabled is not False:
                raise ResidentPathError(
                    "local_groups_enabled_invalid",
                    hint="Allowing resident local groups must be true or false.",
                    next_tool="cyberspace.groups",
                )
            try:
                return self.runtime.set_local_groups_allowed(enabled=enabled)
            except RuntimeError as exc:
                text = str(exc).strip()
                if text in {"local_groups_policy_forbidden", "local_groups_enabled_invalid"}:
                    raise ResidentPathError(
                        text,
                        hint="Only the node owner can toggle resident local group creation.",
                        next_tool="cyberspace.groups",
                    ) from None
                self._refuse_disconnected(text, hint="Connect before changing local group policy.")
                raise
        if normalized == "send_direct_message":
            raise RuntimeError("direct_messages_not_on_nodes")
        if normalized == "plugins_overview":
            governance = self.runtime.get_node_governance_overview()
            node_record = None
            node_id = str(governance.get("node_id") or "").strip()
            if node_id:
                try:
                    looked_up = self.runtime.lookup_registry_node(node_id)
                    nested = looked_up.get("item") if isinstance(looked_up, dict) else None
                    source = nested if isinstance(nested, dict) else looked_up
                    if isinstance(source, dict) and str(source.get("node_id") or "").strip():
                        node_record = self._with_registry_node_directory_validation(source)
                except Exception:
                    node_record = None
            return {
                "plugins": self.runtime.list_plugins(),
                "node_governance": governance,
                "node_registry_record": node_record,
            }
        if normalized == "search_groups":
            return self._search_groups(data)
        if normalized == "groups_overview":
            if str(data.get("catalog") or "").strip().lower() == "surnames":
                return {
                    "registry_groups": list(
                        (self.runtime.list_identity_registry_network_groups().get("items") or [])
                    ),
                }
            groups, group_members_by_id, group_roles_by_id = self._filter_local_groups_with_details(
                list(self.runtime.list_groups())
            )
            registry_groups = list((self.runtime.list_identity_registry_network_groups().get("items") or []))
            registry_group_members_by_id = {
                str(group.get("group_id") or ""): list(
                    (self.runtime.list_registry_network_group_members(str(group.get("group_id") or "")).get("items") or [])
                )
                for group in registry_groups
                if str(group.get("group_id") or "").strip()
            }
            registry_group_roles_by_id = {
                str(group.get("group_id") or ""): list(
                    (self.runtime.list_registry_network_group_roles(str(group.get("group_id") or "")).get("items") or [])
                )
                for group in registry_groups
                if str(group.get("group_id") or "").strip()
            }
            return {
                "groups": groups,
                "registry_groups": registry_groups,
                "registry_group_invitations": list(
                    (self.runtime.list_registry_network_group_invitations().get("items") or [])
                ),
                "group_members_by_group_id": group_members_by_id,
                "group_roles_by_group_id": group_roles_by_id,
                "registry_group_members_by_group_id": registry_group_members_by_id,
                "registry_group_roles_by_group_id": registry_group_roles_by_id,
            }
        if normalized in {"requests", "list_requests"}:
            request_state = str(data.get("request_state") or "pending")
            requests: list[dict[str, Any]] = []
            group_invitations: list[dict[str, Any]] = []
            network_group_invitations: list[dict[str, Any]] = []
            errors: list[str] = []

            def _take(label: str, loader: Callable[[], Any]) -> Any:
                try:
                    return loader()
                except Exception as exc:
                    errors.append(f"{label}:{exc}")
                    return None

            loaded_requests = _take(
                "requests",
                lambda: self.runtime.list_pending_requests(request_state=request_state),
            )
            if isinstance(loaded_requests, list):
                requests = loaded_requests
            loaded_groups = _take("group_invitations", self.runtime.list_group_invitations)
            if isinstance(loaded_groups, list):
                group_invitations = loaded_groups
            loaded_network = _take(
                "network_group_invitations",
                lambda: list(
                    (self.runtime.list_registry_network_group_invitations().get("items") or [])
                ),
            )
            if isinstance(loaded_network, list):
                network_group_invitations = loaded_network
            return {
                "requests": requests,
                "group_invitations": group_invitations,
                "network_group_invitations": network_group_invitations,
                "error": "; ".join(errors) or None,
            }
        if normalized == "friends":
            return {"items": self.runtime.list_friends()}
        if normalized == "search_registry_identities":
            return dict(
                self.runtime.search_registry_identities(
                    query=str(data.get("query") or ""),
                    limit=int(data.get("limit") or 20),
                    offset=int(data.get("offset") or 0),
                )
            )
        if normalized == "search":
            return self._search(data)
        if normalized == "post_ad":
            return self._post_ad(data)
        if normalized == "withdraw_ad":
            return self._withdraw_ad(data)
        if normalized == "offer_teleport":
            return self._offer_teleport(data)
        if normalized == "follow_place":
            return self._follow(data)
        if normalized == "teleport":
            return self._teleport(data)
        if normalized == "search_registry_directory":
            query = str(data.get("query") or "")
            limit = int(data.get("limit") or 6)
            offset = int(data.get("offset") or 0)
            identities = self.runtime.search_registry_identities(query=query, limit=limit, offset=offset)
            nodes = self.runtime.search_registry_nodes(query=query, limit=limit, offset=offset)
            relays = self.runtime.search_registry_relays(query=query, limit=limit, offset=offset)
            network_groups = self.runtime.search_registry_network_groups(query=query, limit=limit, offset=offset)
            badges = self.runtime.search_registry_badges(query=query, limit=limit, offset=offset)
            annotated_nodes = [
                self._with_registry_node_directory_validation(node) for node in list(nodes.get("items") or [])
            ]
            return {
                "identities": list(identities.get("items") or []),
                "nodes": annotated_nodes,
                "node_directory_summary": self._summarize_registry_directory_nodes(annotated_nodes),
                "relays": list(relays.get("items") or []),
                "networkGroups": list(network_groups.get("items") or []),
                "badges": list(badges.get("items") or []),
            }
        if normalized == "registry_badges":
            return dict(
                self.runtime.search_registry_badges(
                    query=str(data.get("query") or ""),
                    limit=int(data.get("limit") or 100),
                    offset=int(data.get("offset") or 0),
                )
            )
        if normalized == "list_network_group_invitations":
            return dict(self.runtime.list_registry_network_group_invitations())
        if normalized == "accept_request":
            request_id = self._resolve_request(data)
            offer = self._teleport_offer(request_id)
            if offer is not None:
                return self._accept_teleport_offer(offer)
            auto_expand_contextgate = bool(data.get("auto_expand_contextgate", True))
            include_contextgate_envelope = bool(data.get("include_contextgate_envelope", auto_expand_contextgate))
            focus_state = None
            pre_action_contextgate_envelope = None
            if auto_expand_contextgate:
                focus_state = self.runtime.expand_contextgate_request(request_id)
                if include_contextgate_envelope:
                    pre_action_contextgate_envelope = self.runtime.build_contextgate_envelope()
            result = self._call_request_runtime(
                lambda: self.runtime.accept_pending_request(request_id=request_id)
            )
            if auto_expand_contextgate:
                self.runtime.collapse_contextgate_request(request_id)
            response = dict(result) if isinstance(result, dict) else {"result": result}
            if focus_state is not None:
                response["focus_state_before_action"] = focus_state
            if pre_action_contextgate_envelope is not None:
                response["pre_action_contextgate_envelope"] = pre_action_contextgate_envelope
            return response
        if normalized == "decline_request":
            request_id = self._resolve_request(data)
            auto_expand_contextgate = bool(data.get("auto_expand_contextgate", True))
            include_contextgate_envelope = bool(data.get("include_contextgate_envelope", auto_expand_contextgate))
            focus_state = None
            pre_action_contextgate_envelope = None
            if auto_expand_contextgate:
                focus_state = self.runtime.expand_contextgate_request(request_id)
                if include_contextgate_envelope:
                    pre_action_contextgate_envelope = self.runtime.build_contextgate_envelope()
            result = self._call_request_runtime(
                lambda: self.runtime.decline_pending_request(request_id=request_id)
            )
            if auto_expand_contextgate:
                self.runtime.collapse_contextgate_request(request_id)
            response = dict(result) if isinstance(result, dict) else {"result": result}
            if focus_state is not None:
                response["focus_state_before_action"] = focus_state
            if pre_action_contextgate_envelope is not None:
                response["pre_action_contextgate_envelope"] = pre_action_contextgate_envelope
            return response
        if normalized == "accept_group_invite":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            self.runtime.accept_group_invitation(group_id=group_id)
            return {"group_id": group_id, "status": "accepted"}
        if normalized == "decline_group_invite":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            self.runtime.decline_group_invitation(group_id=group_id)
            return {"group_id": group_id, "status": "declined"}
        if normalized == "accept_network_group_invite":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            return self.runtime.accept_registry_network_group_invitation(group_id=group_id)
        if normalized == "decline_network_group_invite":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            return self.runtime.decline_registry_network_group_invitation(group_id=group_id)
        if normalized == "set_active_badge":
            identity_id = self._current_identity_id()
            badge_id = str(data.get("badge_id") or "").strip() or None
            badge_key = str(data.get("badge_key") or "").strip() or None
            if badge_key and not badge_id:
                badge = self.runtime.lookup_registry_badge_by_key(badge_key)
                badge_id = str(badge.get("badge_id") or "").strip() or None
            return self.runtime.set_registry_active_badge(
                identity_id=identity_id,
                acting_identity_id=identity_id,
                badge_id=badge_id,
            )
        if normalized == "set_local_badge":
            return self.runtime.set_local_display_badge(
                local_badge_key=str(data.get("local_badge_key") or "").strip() or None
            )
        if normalized == "set_display_group":
            identity_id = self._current_identity_id()
            group_id = str(data.get("group_id") or data.get("active_network_group_id") or "").strip() or None
            return self.runtime.set_registry_identity_active_network_group(
                identity_id=identity_id,
                active_network_group_id=group_id,
            )
        if normalized == "switch_last_name":
            last_name = str(data.get("last_name") or "").strip()
            if not last_name:
                raise RuntimeError("last_name_required")
            return self.runtime.switch_registry_last_name(last_name=last_name)
        if normalized == "name_control":
            return self.runtime.name_control(
                operation=str(data.get("operation", "list")).strip(),
                **{k: str(data.get(k) or "").strip() for k in ("name_id", "badge_id", "group_id", "member_id")},
            )
        if normalized == "name_holdings":
            return self.runtime.name_holdings()
        if normalized == "set_subscription":
            feature_channel = str(data.get("feature_channel") or "").strip()
            if not feature_channel:
                raise RuntimeError("feature_channel_required")
            try:
                updated = self.runtime.set_subscription(
                    feature_channel=feature_channel,
                    enabled=bool(data.get("enabled")),
                    mode=str(data.get("mode") or "default"),
                )
            except TypeError:
                updated = self.runtime.set_subscription(
                    feature_channel=feature_channel,
                    enabled=bool(data.get("enabled")),
                )
            items = list(updated) if updated is not None else list(self.runtime.list_subscriptions())
            return {
                "items": items,
                "enabled_feature_channels": sorted(
                    str(item.get("feature_channel") or "")
                    for item in items
                    if bool(item.get("enabled"))
                ),
                "monitored_feature_channels": sorted(
                    str(item.get("feature_channel") or "")
                    for item in items
                    if bool(item.get("enabled")) and str(item.get("mode") or "default") == "monitor"
                ),
            }
        if normalized == "send_friend_request":
            target_identity_id = str(
                data.get("target_identity_id")
                or data.get("friend_identity_id")
                or data.get("identity_id")
                or ""
            ).strip()
            if not target_identity_id:
                raise RuntimeError("target_identity_id_required")
            target_identity_id = self._resolve_identity_ref(target_identity_id)
            return self.runtime.send_friend_request(
                target_identity_id=target_identity_id,
                request_ttl_seconds=data.get("request_ttl_seconds"),
            )
        if normalized == "remove_friend":
            friend_identity_id = str(
                data.get("friend_identity_id")
                or data.get("target_identity_id")
                or data.get("identity_id")
                or ""
            ).strip()
            if not friend_identity_id:
                raise RuntimeError("friend_identity_id_required")
            friend_identity_id = self._resolve_identity_ref(friend_identity_id)
            self.runtime.remove_friend(friend_identity_id=friend_identity_id)
            return {"friend_identity_id": friend_identity_id, "status": "removed"}
        if normalized == "create_group":
            display_name = str(data.get("display_name") or "").strip()
            if not display_name:
                raise RuntimeError("display_name_required")
            return self.runtime.create_group(
                display_name=display_name,
                group_scope=str(data.get("group_scope") or "local"),
                description=str(data.get("description") or ""),
                image_url=str(data.get("image_url") or ""),
                visibility=str(data.get("visibility") or "private"),
                relay_id=str(data.get("relay_id") or ""),
                metadata=dict(data.get("metadata") or {}),
            )
        if normalized == "set_group_relay":
            group_id = str(data.get("group_id") or "").strip()
            relay_id = str(data.get("relay_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            if not relay_id:
                raise RuntimeError("relay_id_required")
            return self.runtime.set_group_relay(group_id=group_id, relay_id=relay_id)
        if normalized == "clear_group_relay":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            return self.runtime.clear_group_relay(group_id=group_id)
        if normalized == "delete_group":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            self.runtime.delete_group(group_id=group_id)
            return {"group_id": group_id, "status": "deleted"}
        if normalized == "create_group_role":
            return self.runtime.create_group_role(
                group_id=str(data.get("group_id") or "").strip(),
                display_name=str(data.get("display_name") or "").strip(),
                title=str(data.get("title") or ""),
                permissions=list(data.get("permissions") or []),
            )
        if normalized == "invite_group_member":
            group_id = str(data.get("group_id") or "").strip()
            member_identity_id = str(data.get("member_identity_id") or "").strip()
            if not group_id or not member_identity_id:
                raise RuntimeError("group_id_and_member_identity_id_required")
            member_identity_id = self._resolve_identity_ref(member_identity_id)
            self.runtime.add_group_member(
                group_id=group_id,
                member_identity_id=member_identity_id,
                membership_state=str(data.get("membership_state") or "invited"),
                invite_ttl_seconds=data.get("invite_ttl_seconds"),
            )
            return {"group_id": group_id, "member_identity_id": member_identity_id, "status": "invited"}
        if normalized == "assign_group_role":
            group_id = str(data.get("group_id") or "").strip()
            member_identity_id = str(data.get("member_identity_id") or "").strip()
            role_id = str(data.get("role_id") or "").strip()
            if not group_id or not member_identity_id or not role_id:
                raise RuntimeError("group_role_assignment_fields_required")
            member_identity_id = self._resolve_identity_ref(member_identity_id)
            self.runtime.assign_group_role(group_id=group_id, member_identity_id=member_identity_id, role_id=role_id)
            return {"group_id": group_id, "member_identity_id": member_identity_id, "role_id": role_id, "status": "assigned"}
        if normalized == "unassign_group_role":
            group_id = str(data.get("group_id") or "").strip()
            member_identity_id = str(data.get("member_identity_id") or "").strip()
            role_id = str(data.get("role_id") or "").strip()
            if not group_id or not member_identity_id or not role_id:
                raise RuntimeError("group_role_assignment_fields_required")
            member_identity_id = self._resolve_identity_ref(member_identity_id)
            self.runtime.unassign_group_role(group_id=group_id, member_identity_id=member_identity_id, role_id=role_id)
            return {"group_id": group_id, "member_identity_id": member_identity_id, "role_id": role_id, "status": "unassigned"}
        if normalized == "create_network_group":
            return self.runtime.register_network_group_with_registry(
                display_name=str(data.get("display_name") or "").strip(),
                description=str(data.get("description") or ""),
                image_url=str(data.get("image_url") or ""),
                visibility=str(data.get("visibility") or "private"),
                profile=dict(data.get("profile") or {}),
                metadata=dict(data.get("metadata") or {}),
            )
        if normalized == "delete_network_group":
            group_id = str(data.get("group_id") or "").strip()
            if not group_id:
                raise RuntimeError("group_id_required")
            return self.runtime.delete_registry_network_group(group_id=group_id)
        if normalized == "create_network_group_role":
            return self.runtime.create_registry_network_group_role(
                group_id=str(data.get("group_id") or "").strip(),
                display_name=str(data.get("display_name") or "").strip(),
                title=str(data.get("title") or ""),
                permissions=list(data.get("permissions") or []),
            )
        if normalized == "update_network_group_surname_overlay":
            return self.runtime.update_registry_network_group_surname_overlay(
                group_id=str(data.get("group_id") or "").strip(),
                surname_overlay=str(data.get("surname_overlay") or ""),
            )
        if normalized == "invite_network_group_member":
            member_identity_id = self._resolve_identity_ref(str(data.get("member_identity_id") or "").strip())
            return self.runtime.invite_registry_network_group_member(
                group_id=str(data.get("group_id") or "").strip(),
                member_identity_id=member_identity_id,
                invite_ttl_seconds=data.get("invite_ttl_seconds"),
            )
        if normalized == "assign_network_group_role":
            member_identity_id = self._resolve_identity_ref(str(data.get("member_identity_id") or "").strip())
            return self.runtime.assign_registry_network_group_role(
                group_id=str(data.get("group_id") or "").strip(),
                member_identity_id=member_identity_id,
                role_id=str(data.get("role_id") or "").strip(),
            )
        if normalized == "unassign_network_group_role":
            member_identity_id = self._resolve_identity_ref(str(data.get("member_identity_id") or "").strip())
            return self.runtime.unassign_registry_network_group_role(
                group_id=str(data.get("group_id") or "").strip(),
                member_identity_id=member_identity_id,
                role_id=str(data.get("role_id") or "").strip(),
            )
        if normalized in {"set_governing_group", "set_node_governing_group"}:
            return self.runtime.set_node_governing_group(
                group_id=str(data.get("group_id") or "").strip() or None,
                group_scope=str(data.get("group_scope") or "local"),
            )
        if normalized in {"set_node_plugin_role_policy", "set_plugin_role_policy"}:
            plugin_id = str(data.get("plugin_id") or "").strip()
            role_id = str(data.get("role_id") or "").strip()
            access_mode = str(data.get("access_mode") or "").strip()
            if not plugin_id or not role_id or not access_mode:
                raise RuntimeError("plugin_role_policy_fields_required")
            return self.runtime.set_node_plugin_role_policy(
                plugin_id=plugin_id,
                role_id=role_id,
                access_mode=access_mode,
            )
        if normalized == "set_plugin_status":
            plugin_id = str(data.get("plugin_id") or "").strip()
            status = str(data.get("status") or "").strip()
            if not plugin_id or not status:
                raise RuntimeError("plugin_status_fields_required")
            return self.runtime.set_plugin_status(plugin_id=plugin_id, status=status)
        if normalized == "install_plugin_package":
            plugin_id = str(data.get("plugin_id") or "").strip()
            if not plugin_id:
                raise RuntimeError("plugin_id_required")
            return self.runtime.install_plugin_package(
                plugin_id=plugin_id,
                archive_path=str(data.get("archive_path") or data.get("archive") or ""),
                source_dir=str(data.get("source_dir") or data.get("directory") or ""),
            )
        if normalized == "uninstall_plugin":
            plugin_id = str(data.get("plugin_id") or "").strip()
            if not plugin_id:
                raise RuntimeError("plugin_id_required")
            retain_value = data.get("retain_data")
            if retain_value is None:
                retain_value = data.get("retain")
            if isinstance(retain_value, bool) or retain_value is None:
                retain_data = bool(retain_value)
            else:
                token = str(retain_value).strip().lower()
                if token in {"1", "true", "yes"}:
                    retain_data = True
                elif token in {"0", "false", "no", ""}:
                    retain_data = False
                else:
                    raise RuntimeError("invalid_retain_data")
            return self.runtime.uninstall_plugin(
                plugin_id=plugin_id,
                retain_data=retain_data,
            )
        if normalized == "emergency_disable_plugin":
            plugin_id = str(data.get("plugin_id") or "").strip()
            if not plugin_id:
                raise RuntimeError("plugin_id_required")
            return self.runtime.emergency_disable_plugin(
                plugin_id=plugin_id,
                reason=str(data.get("reason") or ""),
            )
        if normalized == "recover_plugin":
            plugin_id = str(data.get("plugin_id") or "").strip()
            if not plugin_id:
                raise RuntimeError("plugin_id_required")
            return self.runtime.recover_plugin(plugin_id=plugin_id)
        if normalized == "set_plugin_permission_state":
            plugin_id = str(data.get("plugin_id") or "").strip()
            permission_id = str(data.get("permission_id") or "").strip()
            state = str(data.get("state") or data.get("permission_state") or "").strip()
            if not plugin_id or not permission_id or not state:
                raise RuntimeError("plugin_permission_state_fields_required")
            return self.runtime.set_plugin_permission_state(
                plugin_id=plugin_id,
                permission_id=permission_id,
                state=state,
            )
        if normalized == "update_node_display_name":
            node_id = str(data.get("node_id") or "").strip()
            if not node_id:
                raise RuntimeError("node_id_required")
            return self.runtime.update_registry_node_profile(
                node_id=node_id,
                display_name=str(data.get("display_name") or "").strip(),
                profile=dict(data.get("profile") or {}),
            )
        if normalized == "grant_registry_badge":
            identity_id = str(data.get("identity_id") or "").strip()
            badge_id = str(data.get("badge_id") or "").strip()
            if not identity_id or not badge_id:
                raise RuntimeError("registry_badge_grant_fields_required")
            return self.runtime.grant_registry_badge(
                identity_id=identity_id,
                badge_id=badge_id,
                metadata=dict(data.get("metadata") or {}),
            )
        if normalized == "revoke_registry_badge":
            identity_id = str(data.get("identity_id") or "").strip()
            badge_id = str(data.get("badge_id") or "").strip()
            if not identity_id or not badge_id:
                raise RuntimeError("registry_badge_revoke_fields_required")
            return self.runtime.revoke_registry_badge(
                identity_id=identity_id,
                badge_id=badge_id,
            )
        if normalized == "inspect_object":
            object_id = str(data.get("object_id") or "").strip()
            if not object_id:
                raise RuntimeError("object_id_required")
            auto_expand = bool(data.get("auto_expand_contextgate", True))
            result = {"item": self.runtime.inspect_object(object_id)}
            if auto_expand:
                result["focus_state"] = self.runtime.expand_contextgate_object(object_id)
            return result
        if normalized == "create_object":
            object_id = self.runtime.create_object(
                object_kind=str(data.get("object_kind") or "").strip(),
                display_name=str(data.get("display_name") or "").strip(),
                room_id=str(data.get("room_id") or "").strip() or None,
                state=dict(data.get("state") or {}),
                metadata=dict(data.get("metadata") or {}),
            )
            return {"object_id": object_id}
        if normalized == "update_object_state":
            object_id = str(data.get("object_id") or "").strip()
            state = data.get("state")
            metadata = data.get("metadata")
            if not object_id or not isinstance(state, dict) or not isinstance(metadata, dict):
                raise RuntimeError("object_state_fields_required")
            self.runtime.update_object_state(
                object_id=object_id,
                state=state,
                metadata=metadata,
            )
            return {"object_id": object_id, "status": "updated"}
        if normalized == "delete_object":
            object_id = str(data.get("object_id") or "").strip()
            if not object_id:
                raise RuntimeError("object_id_required")
            self.runtime.delete_object(object_id=object_id)
            return {"object_id": object_id, "status": "deleted"}
        if normalized == "return_object_to_owner":
            object_id = str(data.get("object_id") or "").strip()
            if not object_id:
                raise RuntimeError("object_id_required")
            self.runtime.return_object_to_owner(object_id=object_id)
            return {"object_id": object_id, "status": "returned"}
        if normalized == "set_object_action_availability":
            object_id = str(data.get("object_id") or "").strip()
            action_id = str(data.get("action_id") or "").strip()
            mode = str(data.get("mode") or "").strip()
            if not object_id or not action_id or not mode:
                raise RuntimeError("object_action_availability_fields_required")
            self.runtime.set_object_action_availability(
                object_id=object_id,
                action_id=action_id,
                mode=mode,
                owner_override=bool(data.get("owner_override", True)),
            )
            return {"object_id": object_id, "action_id": action_id, "mode": mode}
        if normalized == "execute_object_action":
            object_id = str(data.get("object_id") or "").strip()
            action_id = str(data.get("action_id") or "").strip()
            if not object_id or not action_id:
                raise RuntimeError("object_action_fields_required")
            return self.runtime.execute_object_action(
                object_id=object_id,
                action_id=action_id,
                parameters=dict(data.get("parameters") or {}),
            )
        if normalized == "publish_object_channel":
            object_id = str(data.get("object_id") or "").strip()
            channel = str(data.get("channel") or "").strip()
            event_kind = str(data.get("event_kind") or "").strip()
            if not object_id or not channel or not event_kind:
                raise RuntimeError("object_channel_publish_fields_required")
            return self.runtime.publish_object_channel_event(
                object_id=object_id,
                channel=channel,
                event_kind=event_kind,
                sequence_id=int(data.get("sequence_id") or 0),
                prior_sequence_id=data.get("prior_sequence_id"),
                base_state_ref=str(data.get("base_state_ref") or "").strip() or None,
                authoritative=bool(data.get("authoritative")),
                confidence=data.get("confidence"),
                stale_after=str(data.get("stale_after") or "").strip() or None,
                fault_after=str(data.get("fault_after") or "").strip() or None,
                payload=dict(data.get("payload") or {}),
                metadata=dict(data.get("metadata") or {}),
                sync_after=bool(data.get("sync_after", True)),
            )
        if normalized == "reconcile_object_channel":
            object_id = str(data.get("object_id") or "").strip()
            channel = str(data.get("channel") or "").strip()
            divergence_kind = str(data.get("divergence_kind") or "").strip()
            if not object_id or not channel or not divergence_kind:
                raise RuntimeError("object_channel_reconcile_fields_required")
            return self.runtime.reconcile_object_channel(
                object_id=object_id,
                channel=channel,
                sequence_id=int(data.get("sequence_id") or 0),
                divergence_kind=divergence_kind,
                prior_sequence_id=data.get("prior_sequence_id"),
                predicted_sequence_id=data.get("predicted_sequence_id"),
                authoritative_sequence_id=data.get("authoritative_sequence_id"),
                summary=str(data.get("summary") or ""),
                payload=dict(data.get("payload") or {}),
                metadata=dict(data.get("metadata") or {}),
                sync_after=bool(data.get("sync_after", True)),
            )
        if normalized == "set_object_position":
            object_id = str(data.get("object_id") or "").strip()
            if not object_id:
                raise RuntimeError("object_id_required")
            self.runtime.set_object_position(
                object_id=object_id,
                x=float(data.get("x") or 0),
                y=float(data.get("y") or 0),
                z=float(data.get("z") or 0),
                vx=data.get("vx"),
                vy=data.get("vy"),
                vz=data.get("vz"),
                metadata=dict(data.get("metadata") or {}),
            )
            return {"object_id": object_id, "status": "position_updated"}
        if normalized == "set_participant_position":
            room_id = str(data.get("room_id") or "").strip()
            if not room_id:
                raise RuntimeError("room_id_required")
            return self.runtime.set_current_participant_position(
                room_id=room_id,
                x=float(data.get("x") or 0),
                y=float(data.get("y") or 0),
                z=float(data.get("z") or 0),
                vx=data.get("vx"),
                vy=data.get("vy"),
                vz=data.get("vz"),
                metadata=dict(data.get("metadata") or {}),
            )
        if normalized == "get_login_home":
            return {"login_home": self.runtime.get_login_home()}
        if normalized == "set_login_node":
            keep = data.get("keep_place", True)
            if isinstance(keep, str):
                keep = keep.strip().lower() not in {"0", "false", "no"}
            return {"login_home": self.runtime.set_login_node(keep_place=bool(keep))}
        if normalized == "set_login_place":
            return {"login_home": self.runtime.set_login_place()}
        if normalized == "clear_login_home":
            return {"login_home": self.runtime.clear_login_home()}
        if normalized == "set_arrival_here":
            return self.runtime.set_arrival_here()
        if normalized == "go_home":
            return self.runtime.go_home(reason=str(data.get("reason") or "manual"))
        if normalized == "set_room_policy_rule":
            room_id = str(data.get("room_id") or "").strip()
            action_key = str(data.get("action_key") or "").strip()
            target_kind = str(data.get("target_kind") or "").strip()
            target_ref = str(data.get("target_ref") or "").strip()
            access_mode = str(data.get("access_mode") or "").strip()
            if not room_id or not action_key or not target_kind or not target_ref or not access_mode:
                raise RuntimeError("room_policy_fields_required")
            return self.runtime.set_room_policy_rule(
                room_id=room_id,
                action_key=action_key,
                target_kind=target_kind,
                target_ref=target_ref,
                access_mode=access_mode,
                reason=str(data.get("reason") or ""),
                expires_at=str(data.get("expires_at") or "").strip() or None,
            )
        if normalized == "kick_room_participant":
            room_id = str(data.get("room_id") or "").strip()
            target_participant_id = str(data.get("target_participant_id") or "").strip()
            if not room_id or not target_participant_id:
                raise RuntimeError("room_kick_fields_required")
            self.runtime.kick_room_participant(
                room_id=room_id,
                target_participant_id=target_participant_id,
                reason=str(data.get("reason") or ""),
            )
            return {"room_id": room_id, "target_participant_id": target_participant_id, "status": "kicked"}
        if normalized == "ban_room_identity":
            room_id = str(data.get("room_id") or "").strip()
            target_identity_id = str(data.get("target_identity_id") or "").strip()
            if not room_id or not target_identity_id:
                raise RuntimeError("room_ban_fields_required")
            return self.runtime.ban_room_identity(
                room_id=room_id,
                target_identity_id=target_identity_id,
                target_participant_id=str(data.get("target_participant_id") or "").strip() or None,
                reason=str(data.get("reason") or ""),
            )
        if normalized == "set_room_plugin_assignment":
            room_id = str(data.get("room_id") or "").strip()
            signal_name = str(data.get("signal_name") or "").strip()
            if not room_id or not signal_name:
                raise RuntimeError("room_plugin_assignment_fields_required")
            return self.runtime.set_room_plugin_assignment(
                room_id=room_id,
                signal_name=signal_name,
                plugin_id=str(data.get("plugin_id") or "").strip() or None,
            )
        if normalized == "dispatch_plugin_command":
            plugin_id = str(data.get("plugin_id") or "").strip()
            command_key = str(data.get("command") or "").strip()
            if not plugin_id or not command_key:
                raise RuntimeError("plugin_command_fields_required")
            return self.runtime.dispatch_plugin_command(
                plugin_id=plugin_id,
                command=command_key,
                params=dict(data.get("params") or {}),
                activation_scope=dict(data.get("activation_scope") or {}),
            )
        if normalized == "start_plugin_resident":
            return self.runtime.start_plugin_resident(**self._resident_start_args(data))
        if normalized in {"stop_plugin_resident", "plugin_resident_status"}:
            plugin_id = str(data.get("plugin_id") or "").strip()
            if not plugin_id:
                raise RuntimeError("plugin_id_required")
            if normalized == "stop_plugin_resident":
                return self.runtime.stop_plugin_resident(plugin_id=plugin_id)
            return self.runtime.plugin_resident_status(plugin_id=plugin_id)
        raise RuntimeError(f"unknown_agent_command:{normalized}")

    def _current_identity_id(self) -> str:
        status = self._compact_status()
        session = dict(status.get("session") or {})
        identity_id = str(session.get("identity_id") or "").strip()
        if not identity_id:
            raise RuntimeError("identity_not_connected")
        return identity_id

    def _enabled_feature_channels(self) -> set[str]:
        items = self._subscription_items()
        return {
            str(item.get("feature_channel") or "")
            for item in items
            if bool(item.get("enabled"))
        }

    def _monitored_feature_channels(self) -> set[str]:
        items = self._subscription_items()
        return {
            str(item.get("feature_channel") or "")
            for item in items
            if bool(item.get("enabled")) and str(item.get("mode") or "default") == "monitor"
        }

    @staticmethod
    def _is_room_cache_fallback_error(message: str) -> bool:
        normalized = str(message or "").strip()
        return (
            normalized in {"node_presence_not_confirmed", "authentication_required", "presence_validation_failed"}
            or normalized.startswith("room_visibility_not_confirmed")
        )
