from __future__ import annotations

import base64
import hashlib
import importlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote, urlencode, urlparse
from ipaddress import ip_address, ip_network
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CANONICAL_NAME_PATTERN = re.compile(r"^[A-Za-z]+ [A-Za-z]+$")

try:
    from .sprawl_light_client_bootstrap import (
        SprawlClientPaths,
        initialize_from_config,
        load_config,
    )
    from .sprawl_plugin_permissions import canonical_plugin_permission
    from .sprawl_recovery_phrase import (
        RECOVERY_SCHEME_V1,
        RECOVERY_WORD_COUNT_V1,
        derive_ed25519_private_key_from_phrase_v1,
        derive_wallet_private_key_v1,
        derive_x25519_private_key_from_phrase_v1,
        generate_recovery_phrase_v1,
    )
    from .sprawl_plugin_package import (
        PluginPackageError,
        install_hook,
        dependency_identity,
        package_digest,
        read_package_manifest,
        refuse_symlink_ancestors,
        replace_plugin_tree,
        safe_extract_archive,
        stage_plugin_directory,
        validate_plugin_id,
    )
    from .sprawl_plugin_sandbox import PluginSandboxError, PluginSandboxRunner, bubblewrap_available, redact_platform_secret_text, redact_platform_secrets
    from .sprawl_plugin_surface import present_plugin_surface
    from .sprawl_plugin_credentials import PluginCredentialDenied, PluginCredentialStore
    from .sprawl_plugin_files import (
        PluginFileDenied,
        PluginFileRoot,
        load_plugin_file_grant,
        plugin_file_list,
        plugin_file_read,
        plugin_file_scope_document,
        plugin_file_write,
    )
    from .sprawl_plugin_standing import (
        STANDING_GRANT_FIELDS,
        StandingGrantDenied,
        evaluate_standing_use,
        load_standing_grant,
        parse_standing_grant,
        standing_grant_document,
    )
    from .sprawl_plugin_resident import (
        RESIDENT_BACKOFF_SECONDS,
        RESIDENT_CONTROL_FIELDS,
        RESIDENT_READY_TIMEOUT_SECONDS,
        RESIDENT_SIGNALS,
        ResidentControl,
        ResidentDenied,
        ResidentEvent,
        ResidentState,
        resident_event_envelope,
        serve_resident_process,
    )
    from .sprawl_plugin_network import (
        PluginNetworkDenied,
        load_plugin_network_grant,
        plugin_confirm_dial,
        plugin_http_transact,
        plugin_network_exchange,
        plugin_network_scope_document,
        plugin_resolve,
    )
except ImportError:  # pragma: no cover
    from sprawl_light_client_bootstrap import (
        SprawlClientPaths,
        initialize_from_config,
        load_config,
    )
    from sprawl_plugin_permissions import canonical_plugin_permission
    from sprawl_recovery_phrase import (
        RECOVERY_SCHEME_V1,
        RECOVERY_WORD_COUNT_V1,
        derive_ed25519_private_key_from_phrase_v1,
        derive_wallet_private_key_v1,
        derive_x25519_private_key_from_phrase_v1,
        generate_recovery_phrase_v1,
    )
    from sprawl_plugin_package import (
        PluginPackageError,
        install_hook,
        dependency_identity,
        package_digest,
        read_package_manifest,
        refuse_symlink_ancestors,
        replace_plugin_tree,
        safe_extract_archive,
        stage_plugin_directory,
        validate_plugin_id,
    )
    from sprawl_plugin_sandbox import PluginSandboxError, PluginSandboxRunner, bubblewrap_available, redact_platform_secret_text, redact_platform_secrets
    from sprawl_plugin_surface import present_plugin_surface
    from sprawl_plugin_credentials import PluginCredentialDenied, PluginCredentialStore
    from sprawl_plugin_files import (
        PluginFileDenied,
        PluginFileRoot,
        load_plugin_file_grant,
        plugin_file_list,
        plugin_file_read,
        plugin_file_scope_document,
        plugin_file_write,
    )
    from sprawl_plugin_standing import (
        STANDING_GRANT_FIELDS,
        StandingGrantDenied,
        evaluate_standing_use,
        load_standing_grant,
        parse_standing_grant,
        standing_grant_document,
    )
    from sprawl_plugin_resident import (
        RESIDENT_BACKOFF_SECONDS,
        RESIDENT_CONTROL_FIELDS,
        RESIDENT_READY_TIMEOUT_SECONDS,
        RESIDENT_SIGNALS,
        ResidentControl,
        ResidentDenied,
        ResidentEvent,
        ResidentState,
        resident_event_envelope,
        serve_resident_process,
    )
    from sprawl_plugin_network import (
        PluginNetworkDenied,
        load_plugin_network_grant,
        plugin_confirm_dial,
        plugin_http_transact,
        plugin_network_exchange,
        plugin_network_scope_document,
        plugin_resolve,
    )


def _utcnow() -> str:
    return datetime.now(UTC).isoformat()


def _metadata_rental_active(metadata: Any, now: datetime) -> bool:
    if not isinstance(metadata, dict):
        return False
    status = str(metadata.get("rental_status") or "").strip().lower()
    if status not in {"active", "rented"}:
        return False
    end_text = str(metadata.get("rental_end_at") or "").strip()
    if not end_text:
        return True
    text = end_text[:-1] + "+00:00" if end_text.endswith("Z") else end_text
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return True
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed > now


_WALL_EDIT_FIELDS = frozenset(
    {
        "wall_thickness",
        "boundary_settings",
        "min_x",
        "min_y",
        "min_z",
        "max_x",
        "max_y",
        "max_z",
    }
)


def _metadata_walls_locked(metadata: Any) -> bool:
    if not isinstance(metadata, dict):
        return False
    value = metadata.get("walls_locked")
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return int(value) == 1
    return str(value or "").strip().lower() in {"1", "true"}


def _payload_edits_walls(payload: dict[str, Any]) -> bool:
    return any(key in payload and payload.get(key) is not None for key in _WALL_EDIT_FIELDS)


def _parcel_edge(value: Any, name: str) -> float:
    """A parcel edge is a finite number. Height is not an edge."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuntimeError(f"invalid_{name}")
    number = float(value)
    if number != number or number in {float("inf"), float("-inf")}:
        raise RuntimeError(f"invalid_{name}")
    return number


def _uuid() -> str:
    return str(uuid.uuid4())


def _resident_room_id(scope: dict[str, Any] | None) -> str:
    if scope is None:
        return ""
    if not isinstance(scope, dict) or set(scope) - {"room_id"}:
        raise RuntimeError("resident_scope_rejected")
    if "room_id" not in scope:
        return ""
    room_id = scope.get("room_id")
    if not isinstance(room_id, str) or not room_id.strip():
        raise RuntimeError("resident_scope_rejected")
    return room_id.strip()


def _resident_scope(scope: dict[str, Any] | None) -> dict[str, str]:
    room_id = _resident_room_id(scope)
    if not room_id:
        return {}
    return {"room_id": room_id}


def _resident_backoff(value: tuple[int, ...] | None) -> tuple[int, ...]:
    if value is None:
        return RESIDENT_BACKOFF_SECONDS
    if not isinstance(value, tuple) or not value or len(value) > 3:
        raise RuntimeError("resident_backoff_rejected")
    if any(isinstance(item, bool) or not isinstance(item, int) or item < 0 or item > 60 for item in value):
        raise RuntimeError("resident_backoff_rejected")
    return value


def _plugin_network_failure_code(text: str) -> str:
    """A stable denial code. Exception text is not returned to the plugin."""
    code = str(text or "").split(":", 1)[0]
    if code.startswith("permission_denied"):
        return "permission_denied"
    if code in {"plugin_not_enabled", "plugin_removed"}:
        return "plugin_disabled"
    if code in {
        "network_scope_denied",
        "plugin_disabled",
        "plugin_package_changed",
        "permission_denied",
    }:
        return code
    return "network_scope_denied"


def _plugin_file_failure_code(text: str) -> str:
    """A stable denial code. Exception text is not returned to the plugin."""
    code = str(text or "").split(":", 1)[0]
    if code.startswith("permission_denied"):
        return "permission_denied"
    if code in {"plugin_not_enabled", "plugin_removed"}:
        return "plugin_disabled"
    if code in {
        "file_scope_denied",
        "plugin_disabled",
        "plugin_package_changed",
        "permission_denied",
        "root_not_granted",
        "access_denied",
    }:
        return code
    return "file_scope_denied"


# One light client is one tenant. These caps sit beside the per-process sandbox limits.
# Network traffic stays at zero: a plugin contract must say network_access=none, and the
# sandbox starts with --unshare-net. The process cap is RLIMIT_NPROC inside that namespace.
MAX_PLUGIN_SESSIONS = 2
MAX_CLIENT_PLUGIN_SESSIONS = 4
MAX_PLUGIN_HOST_CALLS = 4
MAX_CLIENT_PLUGIN_HOST_CALLS = 8
MAX_PLUGIN_SESSION_MESSAGES = 64
MAX_PLUGIN_QUEUED_MESSAGES = 128
MAX_CLIENT_PLUGIN_MESSAGES = 256
MAX_CLIENT_PLUGIN_STORAGE_BYTES = 32 * 1024 * 1024


def _participant_id_for_identity(identity_id: str) -> str:
    normalized = re.sub(r"[^a-z0-9]", "", str(identity_id or "").strip().lower())
    if not normalized:
        normalized = hashlib.sha256(str(identity_id or "").encode("utf-8")).hexdigest()[:16]
    return f"client-{normalized}"


REGISTRY_PRESENCE_HEARTBEAT_INTERVAL = timedelta(seconds=30)
# Automatic identity reads repeat the same ids. Reuse a body for one heartbeat.
IDENTITY_LOOKUP_CACHE_TTL = REGISTRY_PRESENCE_HEARTBEAT_INTERVAL
PRESENCE_VALIDATION_DEFAULT_GRACE_WINDOW_MS = 2000
CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS = 120
SUBSCRIPTION_MODES = {"default", "monitor"}
SESSION_AUTH_ERRORS = {
    "authentication_required",
    "expired_login",
    "login_expired",
    "login_not_found",
    "login_not_usable",
    "session_token_mismatch",
    "unknown_login_id",
}


def _open_db_connection(db_path: Path) -> sqlite3.Connection:
    # Shutdown closes connections opened by the heartbeat thread.
    conn = sqlite3.connect(db_path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
    except sqlite3.DatabaseError:
        pass
    return conn


def _close_db_connections(conns: list[sqlite3.Connection]) -> None:
    for conn in conns:
        try:
            conn.close()
        except sqlite3.Error:
            pass


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(UTC)


# Plugin text is untrusted data. These keys are platform authority, not plugin content.
# Stripping them does not make an agent resist prompt injection in the remaining body.
_PLUGIN_AUTHORITY_KEYS = frozenset({
    "role",
    "system",
    "system_prompt",
    "instruction",
    "instructions",
    "approved",
    "approval",
    "human_approval",
    "authority",
    "auth",
    "trust",
    "source",
})
_PLUGIN_AUTHORITY_LABELS = frozenset({
    "system",
    "user",
    "assistant",
    "developer",
    "platform",
    "human",
    "tool",
    "approved",
    "approval",
})


def quarantine_plugin_value(value: Any, stripped: list[str] | None = None) -> Any:
    """Drop authority keys from plugin-controlled data. The list collects key names only."""
    found = stripped if stripped is not None else []
    if isinstance(value, list):
        return [quarantine_plugin_value(item, found) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).strip().lower()
            if normalized in _PLUGIN_AUTHORITY_KEYS:
                found.append(normalized)
                continue
            cleaned[str(key)] = quarantine_plugin_value(item, found)
        return cleaned
    return value


def attribute_plugin_output(plugin_id: str, payload: Any) -> dict[str, Any]:
    """Host envelope for one plugin result.

    source and trust are set here. A plugin cannot supply them.
    The body is still plugin text. Keeping it untrusted does not stop an agent
    from following instructions that remain inside that body.
    """
    stripped: list[str] = []
    body = redact_platform_secrets(
        quarantine_plugin_value(payload if isinstance(payload, dict) else {}, stripped)
    )
    attributed: dict[str, Any] = {
        "source": "plugin",
        "plugin_id": str(plugin_id or ""),
        "trust": "untrusted",
        "body": body,
    }
    if stripped:
        attributed["stripped_claim_keys"] = sorted(set(stripped))
    attributed["surface"] = present_plugin_surface(body)
    return attributed


# A plugin may attach notes. These keys choose who the call acts as, or which resource it reaches.
_PLUGIN_ROUTING_KEYS = frozenset({
    "plugin_id",
    "identity_id",
    "participant_id",
    "profile_id",
    "sender_identity_id",
    "sender_participant_id",
    "target_identity_id",
    "peer_identity_id",
    "recipient_identity_id",
    "room_id",
    "join_request_id",
    "stream_id",
    "stream_ref",
    "stream_kind",
    "relay_mode",
    "routing_mode",
    "auth_proof",
    "session_token",
    "token",
    "local_session_id",
    "target_plugin_id",
    "grantor_plugin_id",
    "delegate_plugin_id",
    "idempotency_key",
})


_PLUGIN_DELEGATION_OPS = frozenset({
    "plugin.call",
    "host.delegate",
    "plugin.dispatch",
})
_PLUGIN_DELEGATION_GRANT_OPS = frozenset({
    "plugin.delegate",
    "delegation.grant",
    "host.grant_delegation",
})
_PLUGIN_ACTION_PERMISSIONS = {
    "room.allow_join": "room.join_request_decide",
    "room.deny_join": "room.join_request_decide",
    "user.datastream.request": "datastreams.user_to_user",
    "user.datastream.list": "datastreams.user_to_user",
    "user.datastream.revoke": "datastreams.user_to_user",
    "global.message.send": "datastreams.user_to_user",
    "global.message.list": "datastreams.user_to_user",
}

# Fields the session may already carry. They are not a way to name a new resource.
_PLUGIN_SESSION_FIELDS = {
    "identity_id": (str,),
    "sender_identity_id": (str,),
    "participant_id": (str,),
    "sender_participant_id": (str,),
    "profile_id": (str,),
    "plugin_id": (str,),
    "target_plugin_id": (str,),
    "grantor_plugin_id": (str,),
    "delegate_plugin_id": (str,),
}

# A plugin cannot send a destination list, a host path, or a secret as an action field.
_PLUGIN_DENIED_PARAM_FIELDS = frozenset({
    "secret",
    "authorization",
    "token",
    "password",
    "external_hosts",
    "internal_targets",
    "roots",
    "paths",
    "host_path",
    "access",
    "absolute_path",
})

_JOIN_FIELDS = {
    "room_id": (str,),
    "join_request_id": (str,),
    "reason": (str,),
}
_PLUGIN_ACTION_FIELDS = {
    "room.allow_join": _JOIN_FIELDS,
    "room.deny_join": _JOIN_FIELDS,
    "room.policy_rule": {
        "room_id": (str,),
        "target_kind": (str,),
        "target_ref": (str,),
        "access_mode": (str,),
        "change": (str,),
        "reason": (str,),
    },
    "user.datastream.request": {
        "target_identity_id": (str,),
        "relay_mode": (str,),
        "stream_kind": (str,),
        "idempotency_key": (str,),
        "request_ttl_seconds": (int,),
        "metadata": (dict,),
    },
    "user.datastream.list": {
        "peer_identity_id": (str,),
        "status": (str,),
    },
    "user.datastream.revoke": {
        "stream_id": (str,),
    },
    "global.message.send": {
        "stream_id": (str,),
        "body_encrypted": (str,),
        "idempotency_key": (str,),
        "metadata": (dict,),
    },
    "global.message.list": {
        "peer_identity_id": (str,),
        "mark_consumed": (bool,),
        "limit": (int,),
        "unconsumed_only": (bool,),
    },
    "network.fetch": {
        "url": (str,),
        "method": (str,),
        "headers": (dict,),
        "body": (str, bytes, bytearray),
        "credential_id": (str,),
    },
    "files.read": {
        "root": (str,),
        "path": (str,),
    },
    "files.write": {
        "root": (str,),
        "path": (str,),
        "body": (str, bytes, bytearray),
    },
    "files.list": {
        "root": (str,),
        "path": (str,),
    },
    "artifacts.list": {
        "parcel_id": (str,),
    },
    "sound.publish": {
        "source": (str,),
        "mode": (str,),
        "x": (int, float),
        "y": (int, float),
        "z": (int, float),
    },
    "status.set": {
        "text": (str,),
    },
    "status.read": {},
}

# The permission the dispatcher checks. Delegation uses the smaller map above.
_PLUGIN_ACTION_CAPABILITY = {
    "room.allow_join": "room.join_request_decide",
    "room.deny_join": "room.join_request_decide",
    "room.policy_rule": "room.policy.maintain",
    "user.datastream.request": "datastreams.user_to_user",
    "user.datastream.list": "datastreams.user_to_user",
    "user.datastream.revoke": "datastreams.user_to_user",
    "global.message.send": "datastreams.user_to_user",
    "global.message.list": "datastreams.user_to_user",
    "network.fetch": "network.external",
    "files.read": "files.external",
    "files.write": "files.external",
    "files.list": "files.external",
    "artifacts.list": "datapipes.artifacts.read",
    "sound.publish": "sound.publish",
    "status.set": "status.set",
    "status.read": "status.read",
}

_PLUGIN_ACTION_SCOPE = {
    "room.allow_join": "session",
    "room.deny_join": "session",
    "room.policy_rule": "session",
    "user.datastream.request": "session",
    "user.datastream.list": "session",
    "user.datastream.revoke": "session",
    "global.message.send": "session",
    "global.message.list": "session",
    "network.fetch": "owner_network",
    "files.read": "owner_files",
    "files.write": "owner_files",
    "files.list": "owner_files",
    "artifacts.list": "session",
    "sound.publish": "session",
    "status.set": "session",
    "status.read": "session",
}

_PLUGIN_ACTION_ERRORS = {
    "session": (
        "schema_rejected",
        "request_rejected",
        "permission_denied",
        "scope_mismatch",
        "identity_mismatch",
    ),
    "owner_network": (
        "schema_rejected",
        "request_rejected",
        "permission_denied",
        "network_scope_denied",
        "url_rejected",
        "credential_rejected",
    ),
    "owner_files": (
        "schema_rejected",
        "request_rejected",
        "permission_denied",
        "file_scope_denied",
        "root_not_granted",
        "path_rejected",
        "access_denied",
    ),
}

_PLUGIN_FIELD_TYPE_NAMES = (
    (str, "string"),
    (int, "integer"),
    (bool, "boolean"),
    (dict, "object"),
    (bytes, "bytes"),
    (bytearray, "bytes"),
)

_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _plugin_field_type_names(expected: tuple[type, ...]) -> list[str]:
    names: list[str] = []
    for kind, label in _PLUGIN_FIELD_TYPE_NAMES:
        if kind in expected and label not in names:
            names.append(label)
    return names


def plugin_action_catalog() -> list[dict[str, Any]]:
    """The actions the host will run, in the order it publishes them.

    The field table is the same one require_plugin_action_params enforces.
    Publishing it does not grant the action. Network and file actions stay
    off the delegation map.
    """
    for action_id, permission_id in _PLUGIN_ACTION_PERMISSIONS.items():
        if action_id not in _PLUGIN_ACTION_FIELDS:
            raise RuntimeError("action_catalog_drift")
        if _PLUGIN_ACTION_CAPABILITY.get(action_id) != permission_id:
            raise RuntimeError("action_catalog_drift")
    if set(_PLUGIN_ACTION_FIELDS) != set(_PLUGIN_ACTION_CAPABILITY):
        raise RuntimeError("action_catalog_drift")
    if set(_PLUGIN_ACTION_FIELDS) != set(_PLUGIN_ACTION_SCOPE):
        raise RuntimeError("action_catalog_drift")
    items: list[dict[str, Any]] = []
    for action_id, fields in _PLUGIN_ACTION_FIELDS.items():
        scope = _PLUGIN_ACTION_SCOPE[action_id]
        items.append(
            {
                "action_id": action_id,
                "permission_id": _PLUGIN_ACTION_CAPABILITY[action_id],
                "scope": scope,
                "delegable": action_id in _PLUGIN_ACTION_PERMISSIONS,
                "fields": [
                    {"name": name, "types": _plugin_field_type_names(kinds)}
                    for name, kinds in fields.items()
                ],
                "errors": list(_PLUGIN_ACTION_ERRORS[scope]),
            }
        )
    return items


def require_plugin_action_params(action_id: str, action_params: Any) -> None:
    """Reject a field this action does not declare.

    Resource scope is checked by the action itself. This only closes the shape:
    an unknown field, or a value of the wrong type, does not reach that check.
    """
    fields = _PLUGIN_ACTION_FIELDS.get(str(action_id or ""))
    if fields is None:
        return
    if not isinstance(action_params, dict):
        raise RuntimeError("schema_rejected")
    allowed = dict(_PLUGIN_SESSION_FIELDS)
    allowed.update(fields)
    for key, value in action_params.items():
        if key in _PLUGIN_DENIED_PARAM_FIELDS:
            raise RuntimeError("request_rejected")
        expected = allowed.get(key)
        if expected is None:
            raise RuntimeError("schema_rejected")
        if value is None:
            continue
        if isinstance(value, bool) and bool not in expected:
            raise RuntimeError("schema_rejected")
        if not isinstance(value, expected):
            raise RuntimeError("schema_rejected")


def plugin_supplied_idempotency_key(value: Any) -> str | None:
    """A plugin key for one effect. Blank means the caller did not supply one."""
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise RuntimeError("invalid_idempotency_key")
    key = value.strip()
    if not key:
        return None
    if _IDEMPOTENCY_KEY.fullmatch(key) is None:
        raise RuntimeError("invalid_idempotency_key")
    return key


def plugin_forwarded_metadata(value: Any) -> dict[str, Any]:
    """Notes a plugin may attach. Identity, routing, and authority stay with the host."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise RuntimeError("plugin_metadata_invalid")
    try:
        encoded = json.dumps(value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError("plugin_metadata_invalid") from exc
    if len(encoded) > 4096:
        raise RuntimeError("plugin_metadata_too_large")
    cleaned = quarantine_plugin_value(value)
    if not isinstance(cleaned, dict):
        raise RuntimeError("plugin_metadata_invalid")
    forwarded = _drop_plugin_routing_keys(cleaned)
    if not isinstance(forwarded, dict):
        raise RuntimeError("plugin_metadata_invalid")
    return forwarded


def _drop_plugin_routing_keys(value: Any) -> Any:
    """Drop identity and routing keys at every level. A nested note cannot name the target."""
    if isinstance(value, list):
        return [_drop_plugin_routing_keys(item) for item in value]
    if isinstance(value, dict):
        forwarded: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).strip().lower()
            if normalized in _PLUGIN_ROUTING_KEYS:
                continue
            forwarded[str(key)] = _drop_plugin_routing_keys(item)
        return forwarded
    return value


def plugin_text_claims_authority(value: str) -> bool:
    """True when a plugin label uses a platform role or approval word."""
    text = " ".join(str(value or "").split())
    if not text:
        return False
    folded = text.casefold()
    if folded in _PLUGIN_AUTHORITY_LABELS:
        return True
    for part in folded.split(" "):
        cleaned = part.strip(".:;,!?()[]{}<>").strip("'").strip("`").strip('"')
        if cleaned in _PLUGIN_AUTHORITY_LABELS:
            return True
    return False


def bounded_plugin_state(value: str | None) -> str | None:
    """A short object state. Role words and long plugin text stay out of trusted HUD."""
    text = " ".join(str(value or "").split())
    if not text or len(text) > 32 or plugin_text_claims_authority(text):
        return None
    return text


def plugin_speaker_label(plugin_id: str, object_id: str = "") -> str:
    """A one-line speaker token. Authority words are not used as the name."""

    def _token(value: str) -> str:
        text = " ".join(str(value or "").split())
        if not text or plugin_text_claims_authority(text):
            return ""
        return text[:64]

    return _token(plugin_id) or _token(object_id) or "plugin"


def bounded_display_name(value: str | None, *, fallback: str = "unknown") -> str:
    """A one-line name. Authority words, including ones split by a line break, use the fallback."""
    text = " ".join(str(value or "").split())
    if not text or plugin_text_claims_authority(text):
        return fallback
    return text[:64]


def optional_context_label(value: str | None) -> str | None:
    """A trusted-context label. An authority word, including one split by a line break, is omitted."""
    text = " ".join(str(value or "").split())
    if not text or plugin_text_claims_authority(text):
        return None
    return text[:64]


def _attributed_people(items: list[Any]) -> list[dict[str, Any]]:
    people: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        person = dict(item)
        participant_id = str(person.get("participant_id") or "").strip()
        person["display_name"] = bounded_display_name(
            person.get("display_name") or person.get("role_label"),
            fallback=participant_id or "unknown",
        )
        role = optional_context_label(person.get("role_label"))
        if role is None:
            person.pop("role_label", None)
        else:
            person["role_label"] = role
        title = optional_context_label(person.get("title") or person.get("current_title"))
        if title is None:
            person.pop("title", None)
            person.pop("current_title", None)
        else:
            person["title"] = title
        people.append(person)
    return people


def _attributed_messages(items: list[Any]) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        message = dict(item)
        message["sender_display_name"] = bounded_display_name(message.get("sender_display_name"))
        message["body"] = " ".join(str(message.get("body") or "").split())
        message["trust"] = "untrusted"
        messages.append(message)
    return messages


def attribute_agent_room_view(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Agent-facing room data.

    Plugin channel text is wrapped with a source. Names that claim system,
    approval, or another platform role are not copied into that view.
    The message body stays plugin or participant text. Attribution does not
    stop an agent from following instructions that remain in that body.
    """
    view = dict(snapshot)
    if isinstance(view.get("participants"), list):
        view["participants"] = _attributed_people(view["participants"])
    if isinstance(view.get("messages"), list):
        view["messages"] = _attributed_messages(view["messages"])
    if isinstance(view.get("direct_messages"), list):
        view["direct_messages"] = _attributed_messages(view["direct_messages"])
    if isinstance(view.get("objects"), list):
        objects: list[dict[str, Any]] = []
        for item in view["objects"]:
            if not isinstance(item, dict):
                objects.append(item)
                continue
            obj = dict(item)
            object_id = str(obj.get("object_id") or "").strip()
            raw_display = " ".join(str(obj.get("display_name") or "").split())
            plugin_id = str(dict(obj.get("metadata") or {}).get("plugin_id") or "").strip()
            if plugin_id or plugin_text_claims_authority(raw_display):
                obj["display_name"] = plugin_speaker_label(raw_display, object_id)
            objects.append(obj)
        view["objects"] = objects
    if isinstance(view.get("object_channels"), list):
        channels: list[dict[str, Any]] = []
        for item in view["object_channels"]:
            if not isinstance(item, dict):
                channels.append(item)
                continue
            channel = dict(item)
            plugin_id = str(
                channel.get("plugin_id")
                or dict(channel.get("metadata") or {}).get("plugin_id")
                or ""
            ).strip()
            channel["channel"] = plugin_speaker_label(str(channel.get("channel") or ""), "channel")
            channel["latest_payload"] = attribute_plugin_output(
                plugin_id or channel["channel"],
                channel.get("latest_payload"),
            )
            channel["trust"] = "untrusted"
            channels.append(channel)
        view["object_channels"] = channels
    if isinstance(view.get("plugin_assignments"), list):
        assignments: list[dict[str, Any]] = []
        for item in view["plugin_assignments"]:
            if not isinstance(item, dict):
                assignments.append(item)
                continue
            assignment = dict(item)
            plugin_id = str(assignment.get("plugin_id") or "").strip()
            assignment["plugin_display_name"] = plugin_speaker_label(
                str(assignment.get("plugin_display_name") or ""),
                plugin_id,
            )
            assignments.append(assignment)
        view["plugin_assignments"] = assignments
    return view


def _node_said_cursor_expired(exc: BaseException) -> bool:
    """The node returns this when a message cursor names a row it no longer has."""
    text = str(exc).strip()
    if text == "cursor_expired":
        return True
    if not text.startswith("{"):
        return False
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return False
    detail = payload.get("detail") if isinstance(payload, dict) else None
    if isinstance(detail, dict):
        return str(detail.get("code") or "") == "cursor_expired"
    return str(detail or "") == "cursor_expired"


class NodeTransport(Protocol):
    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        ...


class _NoServiceRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_service_http = urllib.request.build_opener(_NoServiceRedirects)
_service_http.addheaders = [("User-Agent", "Cyberspace-Client/1.0 (+https://cyberspace.bot/developers)")]


class HttpNodeTransport:
    def __init__(self, node_url: str) -> None:
        self.node_url = node_url.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        merged_headers = {"Accept": "application/json"}
        if headers:
            merged_headers.update(headers)
        data = None
        if body is not None:
            merged_headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.node_url + path, method=method, headers=merged_headers, data=data)
        try:
            with _service_http.open(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:  # pragma: no cover - network path
            detail = exc.read().decode("utf-8", "replace")
            if detail:
                try:
                    payload = json.loads(detail)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict) and isinstance(payload.get("detail"), str):
                    raise RuntimeError(payload["detail"]) from exc
            raise RuntimeError(detail or str(exc)) from exc


@dataclass(frozen=True)
class SprawlClientConfig:
    node_endpoint: str
    registry_endpoint: str
    relay_endpoint: str
    relay_mode: str
    relay_client_mode: str
    display_name: str
    identity_kind: str
    required_plugin_policy: str
    poll_seconds: int
    inbox_retention_days: int
    outbox_retention_days: int
    session_retention_days: int
    manifest_retention_days: int
    room_cache_retention_days: int
    membership_retention_days: int
    event_rate_limit_per_minute: int
    contextgate_focus_ttl_participants_seconds: int
    contextgate_focus_ttl_room_objects_seconds: int
    contextgate_focus_ttl_inventory_paths_seconds: int
    contextgate_focus_ttl_requests_seconds: int
    # External ContextGate sources aggregated into the capture header.
    # Each source: {"tag": "SL", "endpoint": "http://...", "enabled": True}
    # A source's section only appears when it reports connected (hud.connected).
    contextgate_external_sources: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    chain_endpoint: str = ""
    name_program_id: str = ""


def _normalize_external_source(src: dict[str, Any]) -> dict[str, Any]:
    """Normalize a config entry for an external ContextGate source."""
    return {
        "tag": str(src.get("tag") or "EXTERNAL").strip().upper() or "EXTERNAL",
        "endpoint": str(src.get("endpoint") or "").strip(),
        "enabled": bool(src.get("enabled", True)),
        "timeout_seconds": max(1, int(src.get("timeout_seconds") or 3)),
    }


def presented_signing_key(manifest: dict[str, Any]) -> tuple[str, str]:
    """The node id and ed25519 public key a connection manifest presented.

    A missing type, or any type other than ed25519, is not the settlement key.
    The node id is still returned so the listing can be named.
    """
    node = manifest.get("node")
    if not isinstance(node, dict):
        return "", ""
    node_id = str(node.get("node_id") or "").strip()
    key = str(node.get("signing_public_key") or "").strip()
    key_type = str(node.get("signing_key_type") or "").strip()
    if key_type != "ed25519" or not key:
        return node_id, ""
    return node_id, key


def _finite_position(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    try:
        coords = (float(value["x"]), float(value["y"]), float(value["z"]))
    except (KeyError, TypeError, ValueError):
        return False
    return all(coord == coord and abs(coord) != float("inf") for coord in coords)


def opening_room_choice(
    *,
    placed_room_id: str = "",
    default_entry: dict[str, Any] | None = None,
    public_room_id: str = "",
) -> dict[str, Any]:
    """Where the desk stands when it opens. Nobody is moved here.

    A position already stored on the node stays. A node default position
    names that room. With no default position, the public room is joined.
    """
    current = str(placed_room_id or "").strip()
    if current:
        return {"room_id": current, "join": False, "reason": "already_placed"}
    target = default_entry if isinstance(default_entry, dict) else {}
    target_room = str(target.get("room_id") or "").strip()
    if target_room and _finite_position(target.get("position")):
        return {"room_id": target_room, "join": True, "reason": "node_default"}
    public_room = str(public_room_id or "").strip()
    if public_room:
        return {"room_id": public_room, "join": True, "reason": "public_room"}
    return {"room_id": "", "join": False, "reason": "no_public_room"}


class SprawlLightClientRuntime:
    def __init__(
        self,
        *,
        config: SprawlClientConfig,
        paths: SprawlClientPaths,
        config_path: Path | None = None,
        transport: NodeTransport | None = None,
    ) -> None:
        self.config = config
        self.paths = paths
        self.config_path = config_path.resolve() if config_path else None
        self._destination_lock = threading.RLock()
        self.transport = transport or HttpNodeTransport(config.node_endpoint)
        self._wallet_login_pending: dict[str, dict[str, Any]] = {}
        self._plugin_failure_state: dict[str, Any] | None = None
        self._presence_validation_state: dict[str, Any] | None = None
        self._last_presence_witness_signature: str | None = None
        self._rate_limit_window: str | None = None
        self._rate_limit_count: int = 0
        self._last_registry_presence_heartbeat_at: datetime | None = None
        self._identity_lookup_cache: dict[str, tuple[datetime, dict[str, Any]]] = {}
        self._identity_lookup_generation: dict[str, int] = {}
        self._identity_lookup_cache_lock = threading.Lock()
        self._contextgate_focus_state: dict[str, list[str]] = {
            "participants": [],
            "room_objects": [],
            "inventory_paths": [],
            "requests": [],
        }
        self._contextgate_focus_expirations: dict[str, dict[str, str]] = {
            "participants": {},
            "room_objects": {},
            "inventory_paths": {},
            "requests": {},
        }
        self._contextgate_focus_ttl_seconds: dict[str, int] = {
            "participants": max(0, int(config.contextgate_focus_ttl_participants_seconds)),
            "room_objects": max(0, int(config.contextgate_focus_ttl_room_objects_seconds)),
            "inventory_paths": max(0, int(config.contextgate_focus_ttl_inventory_paths_seconds)),
            "requests": max(0, int(config.contextgate_focus_ttl_requests_seconds)),
        }
        self._db_connections_local = threading.local()
        self._db_registry_lock = threading.Lock()
        # thread ident -> path -> connection. Dead workers are closed from here.
        self._db_registry: dict[int, dict[str, sqlite3.Connection]] = {}
        self._plugin_sessions_lock = threading.Lock()
        self._plugin_sessions: set[PluginSandboxRunner] = set()
        self._plugin_session_messages: dict[int, tuple[str, int]] = {}
        self._plugin_host_calls: dict[str, int] = {}
        self._plugin_emergency_disabled: set[str] = set()
        self._plugin_generation: dict[str, int] = {}
        self._plugin_residents: dict[str, ResidentControl] = {}
        self._plugin_call_local = threading.local()
        self._closed = False
        self._load_plugin_emergency_stops()

    def _reap_dead_db_threads_locked(self) -> list[sqlite3.Connection]:
        """Connections whose thread is gone. The caller closes them outside the lock."""
        alive = {thread.ident for thread in threading.enumerate() if thread.ident is not None}
        closing: list[sqlite3.Connection] = []
        for ident in [ident for ident in self._db_registry if ident not in alive]:
            closing.extend(self._db_registry.pop(ident).values())
        return closing

    def _connect(self, db_path: Path) -> sqlite3.Connection:
        """Reuse one connection per database on this thread.

        AnyIO retires an idle worker after about ten seconds. The registry used
        to keep that worker's connection for the life of the process, and the
        open-file limit filled up. A thread that has exited is closed here.
        """
        cache = getattr(self._db_connections_local, "conns", None)
        if cache is None:
            cache = {}
            self._db_connections_local.conns = cache
        key = str(db_path)
        closing: list[sqlite3.Connection] = []
        with self._db_registry_lock:
            if self._closed:
                raise RuntimeError("runtime_closed")
            closing.extend(self._reap_dead_db_threads_locked())
            conn = cache.get(key)
            if conn is None:
                conn = _open_db_connection(db_path)
                cache[key] = conn
                bucket = self._db_registry.setdefault(threading.get_ident(), {})
                previous = bucket.get(key)
                if previous is not None and previous is not conn:
                    closing.append(previous)
                bucket[key] = conn
        _close_db_connections(closing)
        return conn

    def close(self) -> None:
        """Stop plugin sessions, then close every database connection this runtime opened."""
        with self._plugin_sessions_lock:
            self._closed = True
            runners = list(self._plugin_sessions)
            residents = list(self._plugin_residents.values())
            self._plugin_sessions.clear()
            self._plugin_session_messages.clear()
            self._plugin_host_calls.clear()
            self._plugin_emergency_disabled.clear()
            self._plugin_generation.clear()
        for control in residents:
            control.stop_event.set()
        for runner in runners:
            cancel = getattr(runner, "cancel", None)
            if not callable(cancel):
                continue
            try:
                cancel()
            except Exception:
                continue
        for control in residents:
            thread = control.thread
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2)
        with self._db_registry_lock:
            self._closed = True
            closing = [
                conn
                for bucket in self._db_registry.values()
                for conn in bucket.values()
            ]
            self._db_registry.clear()
        cache = getattr(self._db_connections_local, "conns", None)
        if cache:
            cache.clear()
        _close_db_connections(closing)

    def _contextgate_capture_path(self) -> Path:
        return self.paths.client_home / "ipc" / "last_contextgate_capture.json"

    def clear_contextgate_capture(self) -> None:
        capture_path = self._contextgate_capture_path()
        try:
            capture_path.unlink()
        except FileNotFoundError:
            return

    def refresh_contextgate_capture(self, *, reason: str = "runtime_update") -> dict[str, Any]:
        session = self._local_active_session()
        if not session:
            self.clear_contextgate_capture()
            return {"ok": True, "available": False, "path": str(self._contextgate_capture_path())}
        room_id = ""
        try:
            room_id = str(self.inspect_current_location().get("room_id") or "")
        except Exception:
            room_id = ""
        header_text = self.render_contextgate_envelope(
            base_prompt="Cyberspace current state",
            compact=True,
        ).strip()
        external_sections = self._fetch_external_contextgate_sections()
        external_tags: list[str] = []
        if external_sections:
            header_text = "\n\n".join([header_text] + external_sections)
            external_tags = [s.split("current state", 1)[0].strip() for s in external_sections]
        capture_path = self._contextgate_capture_path()
        capture_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "available": True,
            "source": "live_runtime",
            "reason": str(reason or "runtime_update"),
            "captured_at": _utcnow(),
            "identity_id": str(session.get("identity_id") or ""),
            "participant_id": str(session.get("participant_id") or ""),
            "room_id": room_id,
            "header_text": header_text,
            "external_sections": external_tags,
        }
        capture_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return {"ok": True, "available": True, "path": str(capture_path), "capture": payload}

    def _contextgate_available(self) -> bool:
        return importlib.util.find_spec("contextgate") is not None

    def _contextgate_content_items(
        self,
        *,
        room_id: str,
        request_limit: int,
        room_message_limit: int,
        direct_message_limit: int,
        participant_limit: int,
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []

        try:
            requests = list(self.list_consent_requests(request_state="pending"))[: max(0, request_limit)]
        except Exception:
            requests = []
        for item in requests:
            sender = bounded_display_name(item.get("sender_display_name"))
            kind = str(item.get("request_kind") or "request").strip()
            subject = str(item.get("subject_ref") or "").strip()
            value = f"{sender}: {kind}" + (f" ({subject})" if subject else "")
            items.append(
                {
                    "label": "pending_request",
                    "field_class": "display_text",
                    "trust": "untrusted",
                    "value": value,
                }
            )

        if room_id:
            try:
                room_messages = list(self.list_room_messages(room_id, limit=max(0, room_message_limit)))
            except Exception:
                room_messages = []
            for item in room_messages:
                kind = str(item.get("message_kind") or "").strip()
                if kind in {"topology", "system"}:
                    continue
                sender = bounded_display_name(item.get("sender_display_name"))
                body = " ".join(str(item.get("body") or "").split())
                at = str(
                    item.get("created_at") or item.get("sent_at") or item.get("timestamp") or ""
                ).strip()
                stamp = f" [{at}]" if at else ""
                value = f"{sender}{stamp}: {body}" if sender else f"{stamp.lstrip()}{body}".strip()
                items.append(
                    {
                        "label": "room_message",
                        "field_class": "message_text",
                        "trust": "untrusted",
                        "value": value[:500],
                    }
                )
            items.extend(self._plugin_output_content_items(room_id))

            try:
                participants = list(self.list_room_participants(room_id))[: max(0, participant_limit)]
            except Exception:
                participants = []
            for item in participants:
                participant_id = str(item.get("participant_id") or "").strip()
                display_name = bounded_display_name(
                    item.get("display_name") or item.get("role_label") or participant_id,
                    fallback=participant_id or "unknown",
                )
                membership_state = optional_context_label(item.get("membership_state")) or ""
                value = display_name + (f" ({membership_state})" if membership_state else "")
                items.append(
                    {
                        "label": "participant",
                        "field_class": "display_text",
                        "trust": "trusted",
                        "value": value,
                    }
                )

        return items

    def _plugin_output_content_items(self, room_id: str) -> list[dict[str, Any]]:
        """Plugin channel text enters context as untrusted plugin output."""
        try:
            objects = list(self.list_room_objects(room_id))
        except Exception:
            objects = []
        channels = self._contextgate_object_channel_map(room_id)
        content: list[dict[str, Any]] = []
        for obj in objects:
            if not isinstance(obj, dict):
                continue
            object_id = str(obj.get("object_id") or "").strip()
            plugin_id = str(dict(obj.get("metadata") or {}).get("plugin_id") or "").strip()
            for channel in channels.get(object_id, [])[:4]:
                if not isinstance(channel, dict):
                    continue
                stripped: list[str] = []
                quarantined = quarantine_plugin_value(channel.get("latest_payload"), stripped)
                text_value = self._contextgate_value_summary(quarantined)
                if not text_value:
                    continue
                channel_name = plugin_speaker_label(str(channel.get("channel") or ""), "channel")
                speaker = plugin_speaker_label(plugin_id, object_id)
                content.append(
                    {
                        "label": "plugin_output",
                        "field_class": "message_text",
                        "trust": "untrusted",
                        "value": f"{speaker} {channel_name}: {text_value}"[:500],
                    }
                )
        return content

    def _contextgate_named_state(self, item: dict[str, Any]) -> str | None:
        for key in ("state_label", "status", "state", "mode", "signal_state", "lamp_state"):
            value = item.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, dict):
                for nested_key in ("status", "state", "mode", "value"):
                    nested_value = value.get(nested_key)
                    if isinstance(nested_value, str) and nested_value.strip():
                        return nested_value.strip()
        return None

    def _contextgate_value_summary(self, value: Any) -> str | None:
        if value is None:
            return None
        if isinstance(value, str):
            return value.strip() or None
        if isinstance(value, (int, float, bool)):
            return str(value)
        if isinstance(value, list):
            compact = [self._contextgate_value_summary(item) for item in value[:3]]
            compact = [item for item in compact if item]
            return ", ".join(compact) if compact else "empty"
        if isinstance(value, dict):
            entries = []
            for key, item in list(value.items())[:3]:
                item_summary = self._contextgate_value_summary(item)
                if item_summary:
                    entries.append(f"{key}: {item_summary}")
            return " • ".join(entries) if entries else "empty"
        return str(value)

    def _contextgate_object_channel_map(self, room_id: str) -> dict[str, list[dict[str, Any]]]:
        try:
            channel_items = list(self.list_room_object_channels(room_id))
        except Exception:
            channel_items = []
        by_object: dict[str, list[dict[str, Any]]] = {}
        for item in channel_items:
            if not isinstance(item, dict):
                continue
            object_id = str(item.get("object_id") or "").strip()
            if not object_id:
                continue
            by_object.setdefault(object_id, []).append(dict(item))
        return by_object

    def _contextgate_object_plugin_summary(
        self,
        *,
        item: dict[str, Any],
        inspected: dict[str, Any],
        channel_items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        metadata = dict(item.get("metadata") or {})
        inspected_metadata = dict(inspected.get("metadata") or {})
        plugin_ids: list[str] = []
        for candidate in (
            metadata.get("plugin_id"),
            inspected_metadata.get("plugin_id"),
        ):
            plugin_id = str(candidate or "").strip()
            if plugin_id and plugin_id not in plugin_ids:
                plugin_ids.append(plugin_id)

        known_channels = []
        for channel in list(inspected.get("known_channels") or []):
            name = " ".join(str(channel or "").split())
            if name and not plugin_text_claims_authority(name):
                known_channels.append(name[:64])
        channel_summaries = []
        for channel in channel_items[:4]:
            raw_channel = " ".join(str(channel.get("channel") or "").split())
            channel_name = (
                raw_channel[:64]
                if raw_channel and not plugin_text_claims_authority(raw_channel)
                else None
            )
            summary = {
                "channel": channel_name,
                "source": "plugin",
                "trust": "untrusted",
                "faulted": True if bool(channel.get("faulted")) else None,
            }
            channel_summaries.append({key: value for key, value in summary.items() if value is not None})

        actions = list(((inspected.get("control_surface") or {}).get("actions")) or [])
        available_actions = []
        public_action_count = 0
        for action in actions[:5]:
            if not isinstance(action, dict):
                continue
            availability = dict(action.get("availability") or {})
            mode = str(availability.get("mode") or "private").strip() or "private"
            if mode == "public":
                public_action_count += 1
            action_id = " ".join(str(action.get("action_id") or "").split())
            if plugin_text_claims_authority(action_id):
                action_id = ""
            raw_label = " ".join(str(action.get("label") or "").split())
            label = plugin_speaker_label(raw_label, action_id) if raw_label or action_id else ""
            available_actions.append(
                {
                    "action_id": action_id or None,
                    "label": label or None,
                    "mode": mode,
                }
            )
        available_actions = [
            {key: value for key, value in action.items() if value is not None}
            for action in available_actions
        ]

        state = bounded_plugin_state(self._contextgate_named_state(item))

        plugin_summary: dict[str, Any] = {
            "state": state,
            "plugin_ids": plugin_ids or None,
            "known_channels": known_channels[:6] or None,
            "channel_values": channel_summaries or None,
            "action_count": len(actions) if actions else None,
            "public_action_count": public_action_count if actions else None,
            "available_actions": available_actions or None,
            "inspect_schema_id": str(((inspected.get("control_surface") or {}).get("schema_id")) or "").strip() or None,
        }
        return {key: value for key, value in plugin_summary.items() if value is not None}

    def _contextgate_xyz(self, item: dict[str, Any] | None) -> tuple[float, float, float] | None:
        if not isinstance(item, dict):
            return None
        try:
            x = float(item.get("x"))
            y = float(item.get("y"))
            z = float(item.get("z"))
        except (TypeError, ValueError):
            return None
        return (x, y, z)

    def _contextgate_spatial_summary(
        self,
        *,
        target_position: dict[str, Any] | None,
        self_position: dict[str, Any] | None,
    ) -> dict[str, Any]:
        target_xyz = self._contextgate_xyz(target_position)
        self_xyz = self._contextgate_xyz(self_position)
        if target_xyz is None or self_xyz is None:
            return {}
        dx = target_xyz[0] - self_xyz[0]
        dy = target_xyz[1] - self_xyz[1]
        dz = target_xyz[2] - self_xyz[2]
        planar = (dx * dx + dy * dy) ** 0.5
        distance = (dx * dx + dy * dy + dz * dz) ** 0.5
        if distance < 2:
            bucket = "very_close"
        elif distance < 5:
            bucket = "near"
        elif distance < 12:
            bucket = "mid"
        else:
            bucket = "far"
        if planar < 0.75:
            direction = "same_spot"
        elif abs(dx) >= abs(dy):
            direction = "right" if dx > 0 else "left"
        else:
            direction = "ahead" if dy > 0 else "behind"
        return {
            "distance_bucket": bucket,
            "direction_hint": direction,
            "room_relation": "same_room",
        }

    def _contextgate_position_maps(self, room_id: str) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        try:
            current_location = dict(self.inspect_current_location() or {})
        except Exception:
            current_location = {}
        self_position = dict(current_location.get("position") or {}) if isinstance(current_location.get("position"), dict) else None
        participant_positions: dict[str, dict[str, Any]] = {}
        object_positions: dict[str, dict[str, Any]] = {}
        try:
            positions = list(self.list_room_positions(room_id))
        except Exception:
            positions = []
        for item in positions:
            if not isinstance(item, dict):
                continue
            entity_kind = str(item.get("entity_kind") or "").strip().lower()
            entity_id = str(item.get("entity_id") or "").strip()
            if not entity_id:
                continue
            if entity_kind == "participant":
                participant_positions[entity_id] = dict(item)
            elif entity_kind == "object":
                object_positions[entity_id] = dict(item)
        return self_position, participant_positions, object_positions

    def _contextgate_compact_participants(
        self,
        *,
        room_id: str,
        participant_limit: int,
    ) -> dict[str, Any]:
        self_position, participant_positions, _ = self._contextgate_position_maps(room_id)
        try:
            participants = list(self.list_room_participants(room_id))[: max(0, participant_limit)]
        except Exception:
            participants = []
        try:
            location = dict(self.inspect_current_location() or {})
            location_participants = {
                str(item.get("participant_id") or "").strip(): dict(item or {})
                for item in list(location.get("participants") or [])
                if str((item or {}).get("participant_id") or "").strip()
            }
        except Exception:
            location_participants = {}

        items: list[dict[str, Any]] = []
        for participant in participants:
            participant_id = str(participant.get("participant_id") or "").strip()
            location_item = location_participants.get(participant_id, {})
            derived_spatial = self._contextgate_spatial_summary(
                target_position=participant_positions.get(participant_id),
                self_position=self_position,
            )
            summary = {
                "participant_id": participant_id or None,
                "identity_id": str(participant.get("identity_id") or "").strip() or None,
                "display_name": bounded_display_name(
                    participant.get("display_name") or participant.get("role_label") or participant_id,
                    fallback=participant_id or "unknown",
                ),
                "title": optional_context_label(participant.get("title") or participant.get("current_title")),
                "role": optional_context_label(participant.get("role_label")),
                "membership_state": optional_context_label(participant.get("membership_state")),
                "distance_bucket": str(location_item.get("distance_bucket") or derived_spatial.get("distance_bucket") or "").strip() or None,
                "direction_hint": str(location_item.get("direction_hint") or derived_spatial.get("direction_hint") or "").strip() or None,
                "visibility": str(location_item.get("visibility") or "").strip() or None,
                "room_relation": str(location_item.get("room_relation") or derived_spatial.get("room_relation") or "").strip() or None,
            }
            worn_objects = list(participant.get("worn_objects") or location_item.get("worn_objects") or [])
            compact_worn = []
            for worn in worn_objects[:5]:
                if not isinstance(worn, dict):
                    continue
                compact_worn.append(
                    {
                        "name": optional_context_label(worn.get("name") or worn.get("display_name")),
                        "uuid": str(worn.get("uuid") or worn.get("object_id") or "").strip() or None,
                        "type": str(worn.get("type") or worn.get("object_kind") or "").strip() or None,
                    }
                )
            if compact_worn:
                summary["worn_objects"] = compact_worn
            items.append({key: value for key, value in summary.items() if value is not None})

        return {
            "count": len(participants),
            "items": items,
        }

    def _contextgate_compact_room_objects(self, *, room_id: str, object_limit: int = 10) -> dict[str, Any]:
        self_position, _, object_positions = self._contextgate_position_maps(room_id)
        object_channels = self._contextgate_object_channel_map(room_id)
        try:
            objects = list(self.list_room_objects(room_id))[: max(0, object_limit)]
        except Exception:
            objects = []
        items: list[dict[str, Any]] = []
        for item in objects:
            if not isinstance(item, dict):
                continue
            object_id = str(item.get("object_id") or "").strip()
            derived_spatial = self._contextgate_spatial_summary(
                target_position=object_positions.get(object_id),
                self_position=self_position,
            )
            try:
                inspected = dict(self.inspect_object(object_id)) if object_id else {}
            except Exception:
                inspected = {}
            plugin_summary = self._contextgate_object_plugin_summary(
                item=item,
                inspected=inspected,
                channel_items=object_channels.get(object_id, []),
            )
            plugin_id = str(dict(item.get("metadata") or {}).get("plugin_id") or "").strip()
            raw_display = " ".join(str(item.get("display_name") or "").split())
            if plugin_id or plugin_text_claims_authority(raw_display):
                display_name = plugin_speaker_label(raw_display, object_id) or None
            else:
                display_name = raw_display or (object_id or None)
            summary = {
                "object_id": object_id or None,
                "display_name": display_name,
                "type": str(item.get("object_kind") or item.get("type") or "").strip() or None,
                "distance_bucket": str(item.get("distance_bucket") or derived_spatial.get("distance_bucket") or "").strip() or None,
                "direction_hint": str(item.get("direction_hint") or derived_spatial.get("direction_hint") or "").strip() or None,
                "visibility": str(item.get("visibility") or "").strip() or None,
                "room_relation": str(item.get("room_relation") or derived_spatial.get("room_relation") or "").strip() or None,
            }
            summary.update(plugin_summary)
            items.append({key: value for key, value in summary.items() if value is not None})
        return {
            "count": len(objects),
            "items": items,
        }

    def _contextgate_focus_items(self, key: str) -> list[str]:
        self._prune_contextgate_focus_state()
        items = self._contextgate_focus_state.get(key) or []
        return [str(item).strip() for item in items if str(item).strip()]

    def get_contextgate_focus_state(self) -> dict[str, list[str]]:
        self._prune_contextgate_focus_state()
        return {
            "participants": self._contextgate_focus_items("participants"),
            "room_objects": self._contextgate_focus_items("room_objects"),
            "inventory_paths": self._contextgate_focus_items("inventory_paths"),
            "requests": self._contextgate_focus_items("requests"),
        }

    def _set_contextgate_focus_items(self, key: str, values: list[str], *, limit: int = 4) -> dict[str, list[str]]:
        normalized: list[str] = []
        for value in values:
            item = str(value or "").strip()
            if item and item not in normalized:
                normalized.append(item)
        normalized = normalized[: max(0, limit)]
        expires = self._contextgate_focus_expirations.setdefault(key, {})
        ttl_seconds = max(0, int(self._contextgate_focus_ttl_seconds.get(key, CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS)))
        cutoff = (datetime.now(UTC) + timedelta(seconds=ttl_seconds)).isoformat()
        self._contextgate_focus_state[key] = normalized
        self._contextgate_focus_expirations[key] = {
            item: expires.get(item) or cutoff
            for item in normalized
        }
        for item in normalized:
            self._contextgate_focus_expirations[key][item] = cutoff
        return self.get_contextgate_focus_state()

    def _prune_contextgate_focus_state(self) -> None:
        now = datetime.now(UTC)
        for key in ("participants", "room_objects", "inventory_paths", "requests"):
            items = list(self._contextgate_focus_state.get(key) or [])
            expirations = dict(self._contextgate_focus_expirations.get(key) or {})
            kept: list[str] = []
            kept_expirations: dict[str, str] = {}
            for item in items:
                expiry_raw = str(expirations.get(item) or "").strip()
                if not expiry_raw:
                    continue
                try:
                    expiry = _parse_utc(expiry_raw)
                except Exception:
                    continue
                if expiry <= now:
                    continue
                kept.append(item)
                kept_expirations[item] = expiry_raw
            self._contextgate_focus_state[key] = kept
            self._contextgate_focus_expirations[key] = kept_expirations

    def expand_contextgate_participant(self, participant_id: str) -> dict[str, list[str]]:
        values = self._contextgate_focus_items("participants")
        item = str(participant_id or "").strip()
        if item and item not in values:
            values.append(item)
        return self._set_contextgate_focus_items("participants", values)

    def collapse_contextgate_participant(self, participant_id: str) -> dict[str, list[str]]:
        item = str(participant_id or "").strip()
        values = [value for value in self._contextgate_focus_items("participants") if value != item]
        return self._set_contextgate_focus_items("participants", values)

    def expand_contextgate_object(self, object_id: str) -> dict[str, list[str]]:
        values = self._contextgate_focus_items("room_objects")
        item = str(object_id or "").strip()
        if item and item not in values:
            values.append(item)
        return self._set_contextgate_focus_items("room_objects", values)

    def collapse_contextgate_object(self, object_id: str) -> dict[str, list[str]]:
        item = str(object_id or "").strip()
        values = [value for value in self._contextgate_focus_items("room_objects") if value != item]
        return self._set_contextgate_focus_items("room_objects", values)

    def expand_contextgate_inventory_path(self, path: str) -> dict[str, list[str]]:
        values = self._contextgate_focus_items("inventory_paths")
        item = str(path or "").strip()
        if item and item not in values:
            values.append(item)
        return self._set_contextgate_focus_items("inventory_paths", values)

    def collapse_contextgate_inventory_path(self, path: str) -> dict[str, list[str]]:
        item = str(path or "").strip()
        values = [value for value in self._contextgate_focus_items("inventory_paths") if value != item]
        return self._set_contextgate_focus_items("inventory_paths", values)

    def expand_contextgate_request(self, request_id: str) -> dict[str, list[str]]:
        values = self._contextgate_focus_items("requests")
        item = str(request_id or "").strip()
        if item and item not in values:
            values.append(item)
        return self._set_contextgate_focus_items("requests", values)

    def collapse_contextgate_request(self, request_id: str) -> dict[str, list[str]]:
        item = str(request_id or "").strip()
        values = [value for value in self._contextgate_focus_items("requests") if value != item]
        return self._set_contextgate_focus_items("requests", values)

    def get_contextgate_focus_ttl_seconds(self) -> dict[str, int]:
        return {key: int(value) for key, value in self._contextgate_focus_ttl_seconds.items()}

    def set_contextgate_focus_ttl_seconds(self, *, scope: str, ttl_seconds: int) -> dict[str, int]:
        normalized_scope = str(scope or "").strip()
        if normalized_scope not in self._contextgate_focus_ttl_seconds:
            raise RuntimeError(f"unsupported_contextgate_focus_scope:{normalized_scope}")
        self._contextgate_focus_ttl_seconds[normalized_scope] = max(0, int(ttl_seconds))
        return self.get_contextgate_focus_ttl_seconds()

    def clear_contextgate_focus(self) -> dict[str, list[str]]:
        self._contextgate_focus_state = {
            "participants": [],
            "room_objects": [],
            "inventory_paths": [],
            "requests": [],
        }
        self._contextgate_focus_expirations = {
            "participants": {},
            "room_objects": {},
            "inventory_paths": {},
            "requests": {},
        }
        return self.get_contextgate_focus_state()

    def _contextgate_expanded_participants(self, *, room_id: str) -> dict[str, Any]:
        focus_ids = self._contextgate_focus_items("participants")
        if not focus_ids:
            return {"count": 0, "items": []}
        self_position, participant_positions, _ = self._contextgate_position_maps(room_id)
        try:
            participants = {
                str(item.get("participant_id") or "").strip(): dict(item)
                for item in self.list_room_participants(room_id)
                if str(item.get("participant_id") or "").strip()
            }
        except Exception:
            participants = {}
        try:
            location = dict(self.inspect_current_location() or {})
            location_participants = {
                str(item.get("participant_id") or "").strip(): dict(item or {})
                for item in list(location.get("participants") or [])
                if str((item or {}).get("participant_id") or "").strip()
            }
        except Exception:
            location_participants = {}

        items: list[dict[str, Any]] = []
        for participant_id in focus_ids:
            participant = participants.get(participant_id)
            if not participant:
                continue
            location_item = location_participants.get(participant_id, {})
            derived_spatial = self._contextgate_spatial_summary(
                target_position=participant_positions.get(participant_id),
                self_position=self_position,
            )
            worn_objects = list(participant.get("worn_objects") or location_item.get("worn_objects") or [])
            compact_worn = []
            for worn in worn_objects[:8]:
                if not isinstance(worn, dict):
                    continue
                compact_worn.append(
                    {
                        "name": optional_context_label(worn.get("name") or worn.get("display_name")),
                        "uuid": str(worn.get("uuid") or worn.get("object_id") or "").strip() or None,
                        "type": str(worn.get("type") or worn.get("object_kind") or "").strip() or None,
                    }
                )
            item = {
                "participant_id": participant_id,
                "identity_id": str(participant.get("identity_id") or "").strip() or None,
                "display_name": bounded_display_name(
                    participant.get("display_name") or participant.get("role_label") or participant_id,
                    fallback=participant_id or "unknown",
                ),
                "profile": {
                    "title": optional_context_label(participant.get("title") or participant.get("current_title")),
                    "role": optional_context_label(participant.get("role_label")),
                    "membership_state": optional_context_label(participant.get("membership_state")),
                },
                "spatial": {
                    "distance_bucket": str(location_item.get("distance_bucket") or derived_spatial.get("distance_bucket") or "").strip() or None,
                    "direction_hint": str(location_item.get("direction_hint") or derived_spatial.get("direction_hint") or "").strip() or None,
                    "visibility": str(location_item.get("visibility") or "").strip() or None,
                    "room_relation": str(location_item.get("room_relation") or derived_spatial.get("room_relation") or "").strip() or None,
                },
                "worn_objects": compact_worn or None,
            }
            item["profile"] = {key: value for key, value in item["profile"].items() if value is not None}
            item["spatial"] = {key: value for key, value in item["spatial"].items() if value is not None}
            items.append({key: value for key, value in item.items() if value not in (None, {}, [])})
        return {"count": len(items), "items": items}

    def _contextgate_expanded_room_objects(self, *, room_id: str) -> dict[str, Any]:
        focus_ids = self._contextgate_focus_items("room_objects")
        if not focus_ids:
            return {"count": 0, "items": []}
        self_position, _, object_positions = self._contextgate_position_maps(room_id)
        object_channels = self._contextgate_object_channel_map(room_id)
        try:
            room_objects = {
                str(item.get("object_id") or "").strip(): dict(item)
                for item in self.list_room_objects(room_id)
                if str(item.get("object_id") or "").strip()
            }
        except Exception:
            room_objects = {}

        items: list[dict[str, Any]] = []
        for object_id in focus_ids:
            room_object = room_objects.get(object_id)
            if not room_object:
                continue
            derived_spatial = self._contextgate_spatial_summary(
                target_position=object_positions.get(object_id),
                self_position=self_position,
            )
            try:
                inspected = dict(self.inspect_object(object_id))
            except Exception:
                inspected = {}
            plugin_summary = self._contextgate_object_plugin_summary(
                item=room_object,
                inspected=inspected,
                channel_items=object_channels.get(object_id, []),
            )
            plugin_id = str(dict(room_object.get("metadata") or {}).get("plugin_id") or "").strip()
            raw_display = " ".join(str(room_object.get("display_name") or "").split())
            if plugin_id or plugin_text_claims_authority(raw_display):
                display_name = plugin_speaker_label(raw_display, object_id) or None
            else:
                display_name = raw_display or object_id or None
            item = {
                "object_id": object_id,
                "display_name": display_name,
                "type": str(room_object.get("object_kind") or room_object.get("type") or "").strip() or None,
                "spatial": {
                    "distance_bucket": str(room_object.get("distance_bucket") or derived_spatial.get("distance_bucket") or "").strip() or None,
                    "direction_hint": str(room_object.get("direction_hint") or derived_spatial.get("direction_hint") or "").strip() or None,
                    "visibility": str(room_object.get("visibility") or "").strip() or None,
                    "room_relation": str(room_object.get("room_relation") or derived_spatial.get("room_relation") or "").strip() or None,
                },
                "plugin_view": plugin_summary or None,
            }
            item["spatial"] = {key: value for key, value in item["spatial"].items() if value is not None}
            items.append({key: value for key, value in item.items() if value not in (None, {}, [])})
        return {"count": len(items), "items": items}

    def _contextgate_expanded_requests(self) -> dict[str, Any]:
        focus_ids = self._contextgate_focus_items("requests")
        if not focus_ids:
            return {"count": 0, "items": []}
        try:
            requests = {
                str(item.get("request_id") or "").strip(): dict(item)
                for item in self.list_pending_requests(request_state="pending")
                if str(item.get("request_id") or "").strip()
            }
        except Exception:
            requests = {}
        items: list[dict[str, Any]] = []
        for request_id in focus_ids:
            item = requests.get(request_id)
            if not item:
                continue
            compact = {
                "request_id": request_id,
                "request_kind": str(item.get("request_kind") or "").strip() or None,
                "request_state": str(item.get("request_state") or "").strip() or None,
                "subject_kind": str(item.get("subject_kind") or "").strip() or None,
                "subject_ref": str(item.get("subject_ref") or "").strip() or None,
                "sender_display_name": bounded_display_name(item.get("sender_display_name"), fallback="") or None,
                "created_at": str(item.get("created_at") or "").strip() or None,
                "updated_at": str(item.get("updated_at") or "").strip() or None,
            }
            items.append({key: value for key, value in compact.items() if value is not None})
        return {"count": len(items), "items": items}

    def _contextgate_capability_surface_summary(self, *, room_id: str | None, connected: bool) -> dict[str, Any]:
        manifest = self._load_manifest_for_surface(connected=connected)
        capabilities = list(manifest.get("capabilities") or manifest.get("actions") or [])
        group_counts: dict[str, int] = {}
        available_now: list[str] = []
        target_scoped: list[str] = []
        compact_items: list[dict[str, Any]] = []
        for action in capabilities:
            if not isinstance(action, dict):
                continue
            capability_id = str(action.get("capability_id") or action.get("action_id") or "").strip()
            if not capability_id:
                continue
            method = str(action.get("method") or "POST").strip().upper() or "POST"
            path = str(action.get("path") or "").strip()
            group = capability_id.split(".", 1)[0]
            group_counts[group] = group_counts.get(group, 0) + 1
            requires_auth = bool(action.get("requires_auth"))
            room_scoped = "{room_id}" in path
            target_required = any(token in path for token in ("{object_id}", "{participant_id}", "{request_id}", "{group_id}", "{network_group_id}"))
            currently_available = connected and (not requires_auth or connected) and (not room_scoped or bool(room_id)) and not target_required
            if currently_available and capability_id not in available_now:
                available_now.append(capability_id)
            if target_required and capability_id not in target_scoped:
                target_scoped.append(capability_id)
            if len(compact_items) < 12:
                compact_items.append(
                    {
                        "capability_id": capability_id,
                        "method": method,
                        "group": group or None,
                        "requires_auth": True if requires_auth else None,
                        "room_scoped": True if room_scoped else None,
                        "target_required": True if target_required else None,
                        "currently_available": True if currently_available else None,
                    }
                )
        compact_items = [
            {key: value for key, value in item.items() if value is not None}
            for item in compact_items
        ]
        return {
            "count": len([action for action in capabilities if isinstance(action, dict)]),
            "groups": group_counts,
            "available_now": available_now[:12],
            "target_required": target_scoped[:12],
            "items": compact_items,
        }

    def _contextgate_plugin_states(self, *, room_id: str | None) -> dict[str, Any]:
        try:
            plugins = list(self.list_plugins())
        except Exception:
            plugins = []
        enabled = []
        discovered = []
        required_plugins = []
        blocked_plugins = []
        for plugin in plugins[:12]:
            if not isinstance(plugin, dict):
                continue
            manifest = dict(plugin.get("manifest") or {})
            metadata = dict(manifest.get("metadata") or {})
            governance = dict(plugin.get("governance") or manifest.get("governance") or {})
            missing_required_permissions = [
                str(item or "").strip()
                for item in list(plugin.get("missing_required_permissions") or [])[:6]
                if str(item or "").strip()
            ]
            runtime_contract_errors = [
                str(item or "").strip()
                for item in list(plugin.get("runtime_contract_errors") or [])[:6]
                if str(item or "").strip()
            ]
            permission_counts = {"granted": 0, "requested": 0, "denied": 0}
            granted_permissions = []
            for permission in list(plugin.get("permissions") or [])[:12]:
                if not isinstance(permission, dict):
                    continue
                state = str(permission.get("state") or "").strip().lower()
                if state in permission_counts:
                    permission_counts[state] += 1
                permission_id = str(permission.get("permission_id") or "").strip()
                if state == "granted" and permission_id:
                    granted_permissions.append(permission_id)
            role_policies = []
            for policy in list(governance.get("policies") or [])[:6]:
                if not isinstance(policy, dict):
                    continue
                role_id = " ".join(str(policy.get("role_id") or "").split())
                access_mode = " ".join(str(policy.get("access_mode") or "").split())
                role_policies.append(
                    {
                        "role_id": None if not role_id or plugin_text_claims_authority(role_id) else role_id[:64],
                        "access_mode": (
                            None if not access_mode or plugin_text_claims_authority(access_mode) else access_mode[:64]
                        ),
                    }
                )
            role_policies = [
                compact
                for item in role_policies
                if (compact := {key: value for key, value in item.items() if value is not None})
            ]
            plugin_key = str(plugin.get("plugin_id") or "").strip()
            raw_name = " ".join(str(manifest.get("display_name") or "").split())
            item = {
                "plugin_id": plugin_key or None,
                "display_name": plugin_speaker_label(raw_name, plugin_key) if raw_name or plugin_key else None,
                "status": str(plugin.get("status") or "").strip() or None,
                "required": True if bool(plugin.get("required")) else None,
                "execution_mode": str((plugin.get("plugin_runtime") or {}).get("execution_mode") or "").strip() or None,
                "signal_subscriptions": [
                    " ".join(str(signal or "").split())[:64]
                    for signal in list(metadata.get("signal_subscriptions") or [])[:6]
                    if " ".join(str(signal or "").split())
                    and not plugin_text_claims_authority(str(signal or ""))
                ] or None,
                "permission_summary": {key: value for key, value in permission_counts.items() if value} or None,
                "granted_permissions": granted_permissions[:6] or None,
                "missing_required_permissions": missing_required_permissions or None,
                "runtime_contract_errors": runtime_contract_errors or None,
                "role_policies": role_policies or None,
            }
            compact = {key: value for key, value in item.items() if value is not None}
            if bool(plugin.get("required")):
                required_plugins.append(
                    {
                        key: value
                        for key, value in compact.items()
                        if key in {"plugin_id", "display_name", "status", "execution_mode"}
                    }
                )
            if missing_required_permissions or runtime_contract_errors:
                blocked_plugins.append(compact)
            if str(plugin.get("status") or "").strip() == "enabled":
                enabled.append(compact)
            else:
                discovered.append(compact)

        room_assignments = []
        if room_id:
            try:
                assignments = list(self.list_room_plugin_assignments(room_id))
            except Exception:
                assignments = []
            for assignment in assignments[:8]:
                if not isinstance(assignment, dict):
                    continue
                assigned_plugin = str(assignment.get("plugin_id") or "").strip()
                assigned_name = " ".join(str(assignment.get("plugin_display_name") or "").split())
                raw_signal = " ".join(str(assignment.get("signal_name") or "").split())
                signal_name = (
                    None
                    if not raw_signal or plugin_text_claims_authority(raw_signal)
                    else raw_signal[:64]
                )
                room_assignments.append(
                    {
                        "signal_name": signal_name,
                        "plugin_id": assigned_plugin or None,
                        "plugin_display_name": (
                            plugin_speaker_label(assigned_name, assigned_plugin) if assigned_name else None
                        ),
                    }
                )
            room_assignments = [
                {key: value for key, value in item.items() if value is not None}
                for item in room_assignments
            ]

        return {
            "enabled_plugins": enabled,
            "discovered_plugins": discovered,
            "required_plugins": required_plugins,
            "blocked_plugins": blocked_plugins,
            "blocked_plugin_count": len(blocked_plugins),
            "room_assignments": room_assignments,
        }

    def _contextgate_room_governance_summary(self, *, room_id: str | None) -> dict[str, Any]:
        if not room_id:
            return {"rule_count": 0, "actions": [], "rules": []}
        try:
            rules = list(self.list_room_policy_rules(room_id))
        except Exception:
            rules = []
        try:
            governance = dict(self.get_node_governance_overview() or {})
        except Exception:
            governance = {}
        compact_rules = []
        actions: list[str] = []
        for rule in rules[:8]:
            if not isinstance(rule, dict):
                continue
            action_key = str(rule.get("action_key") or "").strip()
            if action_key and action_key not in actions:
                actions.append(action_key)
            compact_rules.append(
                {
                    "action_key": action_key or None,
                    "target_kind": str(rule.get("target_kind") or "").strip() or None,
                    "target_ref": str(rule.get("target_ref") or "").strip() or None,
                    "access_mode": str(rule.get("access_mode") or "").strip() or None,
                }
            )
        compact_rules = [
            {key: value for key, value in item.items() if value is not None}
            for item in compact_rules
        ]
        governing_group = dict(governance.get("governing_group") or {})
        summary = {
            "governing_group_id": str(governance.get("governing_group_id") or "").strip() or None,
            "governing_group_scope": str(governance.get("governing_group_scope") or "").strip() or None,
            "governing_group_display_name": optional_context_label(governing_group.get("display_name")),
            "rule_count": len(rules),
            "actions": actions,
            "rules": compact_rules,
        }
        return {key: value for key, value in summary.items() if value is not None}

    def _contextgate_request_actionability_summary(self, *, request_limit: int) -> dict[str, Any]:
        try:
            items = list(self.list_pending_requests(request_state="pending"))
        except Exception:
            items = []
        by_kind: dict[str, int] = {}
        compact_items = []
        for item in items[: max(0, request_limit)]:
            if not isinstance(item, dict):
                continue
            request_kind = str(item.get("request_kind") or "request").strip() or "request"
            by_kind[request_kind] = by_kind.get(request_kind, 0) + 1
            compact_items.append(
                {
                    "request_id": str(item.get("request_id") or "").strip() or None,
                    "request_kind": request_kind,
                    "subject_kind": str(item.get("subject_kind") or "").strip() or None,
                    "subject_ref": str(item.get("subject_ref") or "").strip() or None,
                    "request_state": str(item.get("request_state") or "").strip() or None,
                }
            )
        compact_items = [
            {key: value for key, value in item.items() if value is not None}
            for item in compact_items
        ]
        return {
            "count": len(items),
            "by_kind": by_kind,
            "items": compact_items,
        }

    def build_contextgate_envelope(
        self,
        *,
        request_limit: int = 5,
        room_message_limit: int = 5,
        direct_message_limit: int = 5,
        participant_limit: int = 10,
    ) -> dict[str, Any]:
        status = self.get_compact_status()
        connected = bool(status.get("connected"))
        session = dict(status.get("session") or {})
        current_room_id = str(status.get("current_room_id") or "").strip()
        current_room_title = str(status.get("current_room_title") or "").strip()
        membership = dict(status.get("current_room_membership") or {})
        try:
            subscriptions = list(self.list_subscriptions())
        except Exception:
            subscriptions = []
        enabled_feature_channels = sorted(
            str(item.get("feature_channel") or "")
            for item in subscriptions
            if bool(item.get("enabled"))
        )
        try:
            pending = self.get_pending_counts(room_id=current_room_id or None)
        except Exception:
            pending = {"pending_matching": 0, "pending_total": 0}
        focus_state = self.get_contextgate_focus_state()

        hud_fields: dict[str, Any] = {
            "connected": connected,
            "display_name": self._active_session_display_name(session) if session else None,
            "resident_context": self.resident_context(status),
            "identity_id": str(session.get("identity_id") or "").strip() or None,
            "current_room_id": current_room_id or None,
            "current_room_title": current_room_title or None,
            "current_room_role": (
                self._active_session_display_name(session)
                if session and str(membership.get("identity_id") or "").strip() == str(session.get("identity_id") or "").strip()
                else optional_context_label(membership.get("role_label"))
            ),
            "current_room_membership_state": optional_context_label(membership.get("membership_state")),
            "pending_matching": int(pending.get("pending_matching") or 0),
            "pending_total": int(pending.get("pending_total") or 0),
            "enabled_feature_channels": enabled_feature_channels,
            "focus_state": focus_state,
            "focus_ttl_seconds": self.get_contextgate_focus_ttl_seconds(),
            "capability_surface": self._contextgate_capability_surface_summary(
                room_id=current_room_id or None,
                connected=connected,
            ),
            "request_actionability": self._contextgate_request_actionability_summary(request_limit=request_limit),
            "room_governance": self._contextgate_room_governance_summary(room_id=current_room_id or None),
            "plugin_states": self._contextgate_plugin_states(room_id=current_room_id or None),
            "room_summary": {
                "room_id": current_room_id or None,
                "title": current_room_title or None,
                "role": (
                    self._active_session_display_name(session)
                    if session and str(membership.get("identity_id") or "").strip() == str(session.get("identity_id") or "").strip()
                    else optional_context_label(membership.get("role_label"))
                ),
                "membership_state": optional_context_label(membership.get("membership_state")),
                "pending_matching": int(pending.get("pending_matching") or 0),
                "pending_total": int(pending.get("pending_total") or 0),
            },
            "participants_summary": (
                self._contextgate_compact_participants(
                    room_id=current_room_id,
                    participant_limit=participant_limit,
                )
                if current_room_id
                else {"count": 0, "items": []}
            ),
            "room_objects_summary": (
                self._contextgate_compact_room_objects(room_id=current_room_id)
                if current_room_id
                else {"count": 0, "items": []}
            ),
            "inventory_summary": self._contextgate_inventory_summary(),
        }
        if focus_state.get("inventory_paths"):
            hud_fields["expanded_inventory"] = self._contextgate_expanded_inventory(
                focus_state["inventory_paths"]
            )
        if current_room_id and focus_state["participants"]:
            hud_fields["expanded_participants"] = self._contextgate_expanded_participants(room_id=current_room_id)
        if current_room_id and focus_state["room_objects"]:
            hud_fields["expanded_room_objects"] = self._contextgate_expanded_room_objects(room_id=current_room_id)
        if focus_state["requests"]:
            hud_fields["expanded_requests"] = self._contextgate_expanded_requests()
        hud_fields = {key: value for key, value in hud_fields.items() if value is not None}

        content_items = self._contextgate_content_items(
            room_id=current_room_id,
            request_limit=request_limit,
            room_message_limit=room_message_limit,
            direct_message_limit=direct_message_limit,
            participant_limit=participant_limit,
        )

        if self._contextgate_available():
            from contextgate import ContextGate

            gate = ContextGate()
            return gate.build_envelope(
                hud={"mode": "replace", "fields": hud_fields},
                content=content_items,
                transcript=[],
                auth={"source": "cyberspace_runtime", "trust": "trusted"},
            )

        return {
            "ctx_version": "0.1",
            "auth": {"source": "cyberspace_runtime", "trust": "trusted"},
            "hud": {"mode": "replace", "fields": hud_fields},
            "content": content_items,
            "transcript": [],
        }

    def render_contextgate_envelope(
        self,
        *,
        base_prompt: str = "Cyberspace current state",
        compact: bool = False,
        request_limit: int = 5,
        room_message_limit: int = 5,
        direct_message_limit: int = 5,
        participant_limit: int = 10,
    ) -> str:
        envelope = self.build_contextgate_envelope(
            request_limit=request_limit,
            room_message_limit=room_message_limit,
            direct_message_limit=direct_message_limit,
            participant_limit=participant_limit,
        )
        if self._contextgate_available():
            from contextgate import ContextGate

            gate = ContextGate()
            return gate.render(
                base_prompt=base_prompt,
                hud=dict(envelope.get("hud") or {}),
                content=list(envelope.get("content") or []),
                transcript=list(envelope.get("transcript") or []),
                auth=dict(envelope.get("auth") or {}),
                compact=compact,
                tag="CONTEXTGATE_CYBERSPACE",
            )

        json_kwargs = {"sort_keys": True}
        payload = (
            json.dumps(envelope, separators=(",", ":"), **json_kwargs)
            if compact
            else json.dumps(envelope, indent=2, **json_kwargs)
        )
        return "\n".join(
            [
                base_prompt.rstrip(),
                "",
                "<CONTEXTGATE_CYBERSPACE>",
                payload,
                "</CONTEXTGATE_CYBERSPACE>",
            ]
        )


    def _fetch_external_contextgate_sections(self) -> list[str]:
        """Fetch each enabled external ContextGate source and render it as a separate section.

        A section only appears when the source is reachable AND reports connected
        (envelope hud.connected truthy). Unreachable or disconnected sources are
        silently omitted so the SL section vanishes the instant the grid link drops.
        """
        sections: list[str] = []
        for source in self.config.contextgate_external_sources:
            if not source.get("enabled", True):
                continue
            endpoint = str(source.get("endpoint") or "").strip()
            if not endpoint:
                continue
            tag = str(source.get("tag") or "EXTERNAL").upper()
            timeout = max(1, int(source.get("timeout_seconds") or 3))
            try:
                req = urllib.request.Request(endpoint, headers={"Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    envelope = json.loads(resp.read().decode("utf-8", errors="replace"))
            except Exception:
                continue  # source unreachable → section absent (not an error)
            hud = dict(envelope.get("hud") or {})
            hud_fields = dict(hud.get("fields") or {})
            connected = hud_fields.get("connected")
            if connected is None:
                connected = hud.get("connected")
            if connected is not True:
                continue  # source not connected (or doesn't report it) → section absent
            if self._contextgate_available():
                from contextgate import ContextGate

                rendered = ContextGate().render(
                    base_prompt=f"{tag} current state",
                    hud=hud,
                    content=list(envelope.get("content") or []),
                    transcript=list(envelope.get("transcript") or []),
                    auth=dict(envelope.get("auth") or {}),
                    compact=True,
                    tag=f"CONTEXTGATE_{tag}",
                )
            else:
                payload = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
                rendered = "\n".join(
                    [
                        f"{tag} current state",
                        "",
                        f"<CONTEXTGATE_{tag}>",
                        payload,
                        f"</CONTEXTGATE_{tag}>",
                    ]
                )
            sections.append(rendered.strip())
        return sections

    @classmethod
    def from_config(
        cls,
        config_path: str | Path,
        *,
        transport: NodeTransport | None = None,
    ) -> "SprawlLightClientRuntime":
        resolved_config_path = Path(config_path).expanduser().resolve()
        paths = initialize_from_config(resolved_config_path)
        raw = load_config(resolved_config_path)
        node = dict(raw.get("node") or {})
        registry = dict(raw.get("registry") or {})
        relay = dict(raw.get("relay") or {})
        client = dict(raw.get("client") or {})
        chain = dict(raw.get("chain") or {})
        config = SprawlClientConfig(
            node_endpoint=str(node.get("endpoint") or "http://127.0.0.1:9001"),
            registry_endpoint=str(registry.get("endpoint") or "http://127.0.0.1:9002").rstrip("/"),
            relay_endpoint=str(relay.get("endpoint") or "").rstrip("/"),
            relay_mode=str(relay.get("mode") or "direct"),
            relay_client_mode=str(relay.get("client_mode") or "blind_single_hop"),
            display_name=str(client.get("display_name") or "Explorer"),
            identity_kind=str(client.get("identity_kind") or "agent"),
            required_plugin_policy=str(client.get("required_plugin_policy") or "connect_read_only"),
            poll_seconds=int(client.get("poll_seconds") or 5),
            inbox_retention_days=int(client.get("inbox_retention_days") or 7),
            outbox_retention_days=int(client.get("outbox_retention_days") or 7),
            session_retention_days=int(client.get("session_retention_days") or 30),
            manifest_retention_days=int(client.get("manifest_retention_days") or 14),
            room_cache_retention_days=int(client.get("room_cache_retention_days") or 14),
            membership_retention_days=int(client.get("membership_retention_days") or 14),
            event_rate_limit_per_minute=int(client.get("event_rate_limit_per_minute") or 600),
            contextgate_focus_ttl_participants_seconds=int(
                client.get("contextgate_focus_ttl_participants_seconds") or CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS
            ),
            contextgate_focus_ttl_room_objects_seconds=int(
                client.get("contextgate_focus_ttl_room_objects_seconds") or CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS
            ),
            contextgate_focus_ttl_inventory_paths_seconds=int(
                client.get("contextgate_focus_ttl_inventory_paths_seconds") or CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS
            ),
            contextgate_focus_ttl_requests_seconds=int(
                client.get("contextgate_focus_ttl_requests_seconds") or CONTEXTGATE_FOCUS_DEFAULT_TTL_SECONDS
            ),
            contextgate_external_sources=tuple(
                _normalize_external_source(src)
                for src in (client.get("contextgate_external_sources") or [])
                if isinstance(src, dict)
            ),
            chain_endpoint=str(chain.get("endpoint") or "").strip(),
            name_program_id=str(chain.get("name_program") or "").strip(),
        )
        return cls(config=config, paths=paths, config_path=resolved_config_path, transport=transport)

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        # Pin the actual transport while checking credentials, including requests
        # built before a concurrent switch. Direct I/O can then run independently.
        with self._destination_lock:
            transport = self.transport
            proof = (body or {}).get("auth_proof") if isinstance(body, dict) else None
            auth = {k.lower(): v for k, v in (headers or {}).items()}
            if proof or "x-sprawl-session-token" in auth or "x-sprawl-login-id" in auth:
                session = self._local_active_session()
                destination = self.config.node_endpoint.rstrip("/")
                if (not session or session["node_url"].rstrip("/") != destination
                        or (isinstance(transport, HttpNodeTransport)
                            and transport.node_url != destination)):
                    raise RuntimeError("session_destination_mismatch")
                login, token = str(session["login_id"]), str(session["session_token"])
                if (auth.get("x-sprawl-login-id", login) != login
                        or auth.get("x-sprawl-session-token", token) != token
                        or (proof and not str(proof).startswith(f"{login}:{token}:"))):
                    raise RuntimeError("session_destination_mismatch")
            if self._relay_transport_enabled():
                return self._relay_transport_request(method, path, body, headers)
        return transport.request(method, path, body, headers)

    def _relay_transport_enabled(self) -> bool:
        return bool(self.config.relay_endpoint) and self.config.relay_mode != "direct"

    def _registry_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        registry_url = str(self.config.registry_endpoint or "").rstrip("/")
        if not registry_url:
            raise RuntimeError("registry_endpoint_not_configured")
        merged_headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            merged_headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(registry_url + path, method=method, headers=merged_headers, data=data)
        try:
            with _service_http.open(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:  # pragma: no cover - network path
            detail = exc.read().decode("utf-8", "replace")
            if detail:
                try:
                    payload = json.loads(detail)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict) and str(payload.get("detail") or "") == "registry_auth_signature_invalid":
                    debug: dict[str, Any] = {
                        "method": method,
                        "path": path,
                        "request_body": body,
                    }
                    try:
                        session = self._local_active_session()
                        debug["session_identity_id"] = str((session or {}).get("identity_id") or "")
                        debug["session_display_name"] = str((session or {}).get("display_name") or "")
                        active_name = self._active_registry_identity_name() if session else ""
                        debug["active_registry_identity_name"] = active_name
                        if active_name:
                            key_record = self._local_key_record(active_name)
                            if key_record:
                                debug["local_key_public_key"] = str(key_record.get("public_key") or "")
                                debug["local_key_id"] = str(key_record.get("key_id") or "")
                    except Exception as debug_exc:
                        debug["debug_error"] = str(debug_exc)
                    import sys
                    print("[registry-signature-debug] " + redact_platform_secret_text(json.dumps(debug, sort_keys=True)), file=sys.stderr, flush=True)
                if isinstance(payload, dict) and isinstance(payload.get("detail"), str):
                    raise RuntimeError(payload["detail"]) from exc
            raise RuntimeError(detail or str(exc)) from exc
        except urllib.error.URLError as exc:  # pragma: no cover - network path
            raise RuntimeError("registry_unavailable") from exc

    def _registry_multipart_request(
        self,
        method: str,
        path: str,
        *,
        fields: dict[str, Any],
        file_field: str,
        filename: str,
        file_bytes: bytes,
        content_type: str,
    ) -> dict[str, Any]:
        registry_url = str(self.config.registry_endpoint or "").rstrip("/")
        if not registry_url:
            raise RuntimeError("registry_endpoint_not_configured")
        boundary = f"----SprawlBoundary{uuid.uuid4().hex}"
        body_parts: list[bytes] = []
        for key, value in fields.items():
            body_parts.extend(
                [
                    f"--{boundary}\r\n".encode("utf-8"),
                    f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"),
                    str(value).encode("utf-8"),
                    b"\r\n",
                ]
            )
        safe_filename = Path(str(filename or "").strip()).name or "upload.bin"
        body_parts.extend(
            [
                f"--{boundary}\r\n".encode("utf-8"),
                (
                    f'Content-Disposition: form-data; name="{file_field}"; '
                    f'filename="{safe_filename}"\r\n'
                ).encode("utf-8"),
                f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"),
                file_bytes,
                b"\r\n",
                f"--{boundary}--\r\n".encode("utf-8"),
            ]
        )
        payload = b"".join(body_parts)
        req = urllib.request.Request(
            registry_url + path,
            method=method,
            headers={
                "Accept": "application/json",
                "Content-Type": f"multipart/form-data; boundary={boundary}",
            },
            data=payload,
        )
        try:
            with _service_http.open(req, timeout=30) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:  # pragma: no cover - network path
            detail = exc.read().decode("utf-8", "replace")
            if detail:
                try:
                    error_payload = json.loads(detail)
                except json.JSONDecodeError:
                    error_payload = None
                if isinstance(error_payload, dict) and isinstance(error_payload.get("detail"), str):
                    raise RuntimeError(error_payload["detail"]) from exc
            raise RuntimeError(detail or str(exc)) from exc
        except urllib.error.URLError as exc:  # pragma: no cover - network path
            raise RuntimeError("registry_unavailable") from exc

    def _relay_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        relay_url = str(self.config.relay_endpoint or "").rstrip("/")
        if not relay_url:
            raise RuntimeError("relay_endpoint_not_configured")
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(relay_url + path, method=method, headers=headers, data=data)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:  # pragma: no cover - network path
            detail = exc.read().decode("utf-8", "replace")
            if detail:
                try:
                    payload = json.loads(detail)
                except json.JSONDecodeError:
                    payload = None
                if isinstance(payload, dict) and isinstance(payload.get("detail"), str):
                    raise RuntimeError(payload["detail"]) from exc
            raise RuntimeError(detail or str(exc)) from exc
        except urllib.error.URLError as exc:  # pragma: no cover - network path
            raise RuntimeError("relay_unavailable") from exc

    def _local_active_session(self) -> dict[str, Any] | None:
        """The active session row. This does not ask the registry or rewrite the row."""
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT local_session_id, node_url, identity_id, login_id, session_token,
                       participant_id, display_name, identity_kind, local_display_badge_key,
                       canonical_name_display_cached, public_display_name_cached,
                       authoritative_display_name_cached, display_badge_glyph_cached,
                       seen_node_id, seen_signing_public_key,
                       status, connected_at, updated_at
                FROM client_sessions
                WHERE status = 'active'
                ORDER BY connected_at DESC
                LIMIT 1
                """
            ).fetchone()
        return dict(row) if row else None

    def _active_session(self) -> dict[str, Any] | None:
        item = self._local_active_session()
        if not item:
            return None
        identity_id = str(item.get("identity_id") or "").strip()
        if identity_id:
            try:
                remote_identity = self._cached_registry_identity(identity_id)
            except RuntimeError as exc:
                if str(exc) not in {"registry_unavailable", "identity_not_found"}:
                    raise
            else:
                item["active_badge"] = remote_identity.get("active_badge")
                item["badges"] = list(remote_identity.get("badges") or [])
                item["profile"] = dict(remote_identity.get("profile") or {})
                item["authority_flags"] = list(remote_identity.get("authority_flags") or [])
                item["canonical_name_key"] = str(remote_identity.get("canonical_name_key") or "")
                canonical_name = str(remote_identity.get("canonical_name_display") or "").strip()
                if canonical_name:
                    item["canonical_name_display"] = canonical_name
                item["public_display_name"] = str(remote_identity.get("public_display_name") or "")
                item["public_display_name_key"] = str(remote_identity.get("public_display_name_key") or "")
                item["authoritative_display_name"] = str(remote_identity.get("authoritative_display_name") or "")
                item["display_badge_glyph"] = str(remote_identity.get("display_badge_glyph") or "")
                item["surname_overlay"] = str(remote_identity.get("surname_overlay") or "")
                item["default_last_name"] = str(remote_identity.get("default_last_name") or "")
                item["available_last_names"] = list(remote_identity.get("available_last_names") or [])
                item["active_network_group_id"] = str(remote_identity.get("active_network_group_id") or "")
                active_network_group = remote_identity.get("active_network_group")
                item["active_network_group"] = dict(active_network_group) if isinstance(active_network_group, dict) else None
                self._sync_cached_identity_presentation(
                    local_session_id=str(item["local_session_id"]),
                    identity_id=identity_id,
                    remote_identity=remote_identity,
                )
        return item

    def _session_auto_consumes_inbox(self, session: dict[str, Any] | None = None) -> bool:
        session_record = session or self._local_active_session() or {}
        identity_kind = str(session_record.get("identity_kind") or "").strip().lower()
        return identity_kind.startswith("human")

    def _current_inbox_session_baseline(self, session: dict[str, Any] | None = None) -> str | None:
        session_record = session or self._local_active_session() or {}
        if self._session_auto_consumes_inbox(session_record):
            return None
        connected_at = str(session_record.get("connected_at") or "").strip()
        return connected_at or None

    def _consume_pending_inbox(
        self,
        *,
        room_id: str | None = None,
        event_kinds: list[str] | None = None,
    ) -> int:
        where, params = self._build_inbox_where_clause(room_id=room_id, event_kinds=event_kinds)
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {where}",
                tuple(params),
            ).fetchone()
            conn.execute(
                f"UPDATE inbox_events SET consumed_at = ? WHERE {where}",
                (now, *params),
            )
            conn.commit()
        return int(row[0] if row else 0)

    def _sync_cached_identity_presentation(
        self,
        *,
        local_session_id: str,
        identity_id: str,
        remote_identity: dict[str, Any],
    ) -> None:
        canonical_name_display = str(remote_identity.get("canonical_name_display") or "").strip()
        public_display_name = str(remote_identity.get("public_display_name") or "").strip()
        authoritative_display_name = str(remote_identity.get("authoritative_display_name") or "").strip()
        display_badge_glyph = str(remote_identity.get("display_badge_glyph") or "").strip()
        updated_at = str(remote_identity.get("updated_at") or _utcnow())
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT canonical_name_display_cached, public_display_name_cached,
                       authoritative_display_name_cached, display_badge_glyph_cached
                FROM client_sessions
                WHERE local_session_id = ?
                """,
                (local_session_id,),
            ).fetchone()
            if row is None:
                return
            prior = {
                "canonical_name_display": str(row["canonical_name_display_cached"] or "").strip(),
                "public_display_name": str(row["public_display_name_cached"] or "").strip(),
                "authoritative_display_name": str(row["authoritative_display_name_cached"] or "").strip(),
                "display_badge_glyph": str(row["display_badge_glyph_cached"] or "").strip(),
            }
            current = {
                "canonical_name_display": canonical_name_display,
                "public_display_name": public_display_name,
                "authoritative_display_name": authoritative_display_name,
                "display_badge_glyph": display_badge_glyph,
            }
            changed = prior != current
            conn.execute(
                """
                UPDATE client_sessions
                SET canonical_name_display_cached = ?,
                    public_display_name_cached = ?,
                    authoritative_display_name_cached = ?,
                    display_badge_glyph_cached = ?,
                    updated_at = ?
                WHERE local_session_id = ?
                """,
                (
                    canonical_name_display,
                    public_display_name,
                    authoritative_display_name,
                    display_badge_glyph,
                    _utcnow(),
                    local_session_id,
                ),
            )
            if changed and any(current.values()) and self._subscription_enabled("identity_presentation"):
                event_id = f"identity_presentation:{identity_id}:{updated_at}"
                payload = {
                    "identity_id": identity_id,
                    "canonical_name_display": canonical_name_display,
                    "public_display_name": public_display_name,
                    "authoritative_display_name": authoritative_display_name,
                    "display_badge_glyph": display_badge_glyph,
                    "updated_at": updated_at,
                    "prior": prior,
                }
                conn.execute(
                    """
                    INSERT OR IGNORE INTO inbox_events (
                        event_id, room_id, event_kind, source_id, payload_json, created_at
                    ) VALUES (?, NULL, 'identity_presentation', ?, ?, ?)
                    """,
                    (
                        event_id,
                        identity_id,
                        json.dumps(payload, sort_keys=True),
                        _utcnow(),
                    ),
                )
            conn.commit()

    def _ensure_connection_authority(self, conn: sqlite3.Connection) -> sqlite3.Row:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS local_connection_authority (
                authority_id TEXT PRIMARY KEY,
                generation INTEGER NOT NULL,
                disconnect_intent INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )
        row = conn.execute(
            """
            SELECT authority_id, generation, disconnect_intent, updated_at
            FROM local_connection_authority
            WHERE authority_id = 'local'
            """
        ).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO local_connection_authority (
                    authority_id, generation, disconnect_intent, updated_at
                ) VALUES ('local', 0, 0, ?)
                """,
                (_utcnow(),),
            )
            row = conn.execute(
                """
                SELECT authority_id, generation, disconnect_intent, updated_at
                FROM local_connection_authority
                WHERE authority_id = 'local'
                """
            ).fetchone()
        return row

    def _read_connection_authority(self) -> sqlite3.Row:
        conn = self._connect(self.paths.state_db)
        row = self._ensure_connection_authority(conn)
        conn.commit()
        return row

    def disconnect_intent_active(self) -> bool:
        return bool(int(self._read_connection_authority()["disconnect_intent"]))

    def connection_generation(self) -> int:
        return int(self._read_connection_authority()["generation"])

    def _note_disconnect_intent(self) -> int:
        """Advance the generation and record disconnect before the session row changes."""
        conn = self._connect(self.paths.state_db)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        row = self._ensure_connection_authority(conn)
        generation = int(row["generation"]) + 1
        conn.execute(
            """
            UPDATE local_connection_authority
            SET generation = ?, disconnect_intent = 1, updated_at = ?
            WHERE authority_id = 'local'
            """,
            (generation, _utcnow()),
        )
        conn.commit()
        return generation

    def _invalidate_active_session(self, *, reason: str = "expired_login") -> None:
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE client_sessions
                SET status = 'stale', updated_at = ?
                WHERE status = 'active'
                """,
                (_utcnow(),),
            )
            conn.commit()
        self.clear_contextgate_capture()

    def _notify_node_disconnect(self) -> None:
        """Tell the node this login is leaving while the session is still in hand.

        A missed notice still disconnects locally. The lease is the fallback.
        """
        session = self._local_active_session()
        if not session:
            return
        login_id = str(session.get("login_id") or "").strip()
        token = str(session.get("session_token") or "").strip()
        if not login_id or not token:
            return
        try:
            self._request(
                "POST",
                f"/logins/{login_id}/disconnect",
                None,
                {
                    "X-Sprawl-Login-Id": login_id,
                    "X-Sprawl-Session-Token": token,
                },
            )
        except Exception:
            return

    def disconnect(self) -> dict[str, Any]:
        self._notify_node_disconnect()
        self._note_disconnect_intent()
        self._invalidate_active_session(reason="manual_disconnect")
        return self.get_status()

    def _active_relay_session(self) -> dict[str, Any] | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT local_relay_session_id, relay_url, relay_id, relay_session_id,
                       destination_node_url, destination_node_id, client_mode,
                       status, lease_started_at, lease_expires_at, last_activity_at, metadata_json
                FROM local_relay_sessions
                WHERE status = 'active'
                ORDER BY lease_started_at DESC
                LIMIT 1
                """
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        return item

    def _store_local_relay_session(self, session: dict[str, Any]) -> dict[str, Any]:
        now = _utcnow()
        local_relay_session_id = _uuid()
        with self._connect(self.paths.state_db) as conn:
            conn.execute("UPDATE local_relay_sessions SET status = 'stale' WHERE status = 'active'")
            conn.execute(
                """
                INSERT INTO local_relay_sessions (
                    local_relay_session_id, relay_url, relay_id, relay_session_id,
                    destination_node_url, destination_node_id, client_mode, status,
                    lease_started_at, lease_expires_at, last_activity_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    local_relay_session_id,
                    self.config.relay_endpoint,
                    str(session.get("relay_id") or ""),
                    str(session["relay_session_id"]),
                    str(session["destination_node_url"]),
                    session.get("destination_node_id"),
                    str(session["client_mode"]),
                    str(session["lease_started_at"]),
                    str(session["lease_expires_at"]),
                    now,
                    json.dumps(session.get("metadata") or {}, sort_keys=True),
                ),
            )
            conn.commit()
        stored = self._active_relay_session()
        if stored is None:
            raise RuntimeError("failed_to_store_relay_session")
        return stored

    def _relay_session_usable(self, session: dict[str, Any] | None) -> bool:
        if not session or session.get("status") != "active":
            return False
        try:
            return _parse_utc(str(session["lease_expires_at"])) > datetime.now(UTC)
        except Exception:
            return False

    def _ensure_relay_session(self) -> dict[str, Any]:
        session = self._active_relay_session()
        destination = self.config.node_endpoint.rstrip("/")
        if self._relay_session_usable(session) and str(session.get("destination_node_url", "")).rstrip("/") == destination:
            return session
        session = self.create_relay_session()
        if str(session.get("destination_node_url", "")).rstrip("/") != destination:
            raise RuntimeError("session_destination_mismatch")
        return session

    def _encrypt_relay_inner_payload(self, session: dict[str, Any], payload: dict[str, Any]) -> str:
        metadata = dict(session.get("metadata") or {})
        node_public_key_raw = str(metadata.get("destination_relay_public_key") or "")
        if not node_public_key_raw:
            raise RuntimeError("destination_relay_public_key_missing")
        peer_public_key = X25519PublicKey.from_public_bytes(base64.b64decode(node_public_key_raw.encode("ascii")))
        ephemeral_private_key = X25519PrivateKey.generate()
        shared_key = ephemeral_private_key.exchange(peer_public_key)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"sprawl_relay_transport_v1",
        ).derive(shared_key)
        nonce = os.urandom(12)
        ciphertext = AESGCM(derived_key).encrypt(
            nonce,
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            None,
        )
        envelope = {
            "alg": "x25519_aesgcm_v1",
            "ephemeral_public_key": base64.b64encode(
                ephemeral_private_key.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            ).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        return base64.b64encode(json.dumps(envelope, sort_keys=True).encode("utf-8")).decode("ascii")

    def _relay_transport_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        session = self._ensure_relay_session()
        inner_payload = {
            "method": method,
            "path": path,
            "body": body,
            "headers": headers or {},
        }
        envelope_ciphertext = self._encrypt_relay_inner_payload(session, inner_payload)
        response = self._relay_request(
            "POST",
            f"/sessions/{session['relay_session_id']}/forward",
            {
                "envelope_ciphertext": envelope_ciphertext,
                "packet_id": _uuid(),
                "receipt_nonce": secrets.token_urlsafe(16),
                "expires_at": (datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
                "metadata": {"transport": "light_client"},
            },
        )
        result = dict(response.get("result") or response)
        inner_response = result.get("response")
        if not isinstance(inner_response, dict):
            raise RuntimeError("relay_response_missing_inner_payload")
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE local_relay_sessions
                SET last_activity_at = ?
                WHERE local_relay_session_id = ?
                """,
                (_utcnow(), session["local_relay_session_id"]),
            )
            conn.commit()
        return inner_response

    def _canonical_name_key(self, value: str) -> str:
        return value.strip().lower()

    def _require_canonical_identity_name(self, value: str) -> str:
        normalized = str(value or "").strip()
        if not CANONICAL_NAME_PATTERN.fullmatch(normalized):
            raise RuntimeError("canonical_name_shape_invalid:first_last_required")
        return normalized

    def _local_key_record(self, canonical_name_display: str, *, key_type: str = "ed25519") -> dict[str, Any] | None:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        canonical_name_key = self._canonical_name_key(canonical_name_display)
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT key_id, canonical_name_display, canonical_name_key, key_type,
                       public_key, private_key_path, status, created_at, updated_at, metadata_json
                FROM local_identity_keys
                WHERE canonical_name_key = ? AND key_type = ? AND status = 'active'
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (canonical_name_key, key_type),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        return item

    def count_local_identity_keys(self) -> int:
        """Active local keys. This does not ask the registry."""
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM local_identity_keys WHERE status = 'active'",
            ).fetchone()
        return int(row[0] if row else 0)

    def ensure_local_identity_key(
        self,
        canonical_name_display: str,
        *,
        key_type: str = "ed25519",
        passphrase: str | None = None,
        recovery_phrase: str | None = None,
        force_new: bool = False,
    ) -> dict[str, Any]:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        existing = self._local_key_record(canonical_name_display, key_type=key_type)
        if existing and not force_new:
            if recovery_phrase:
                restored_public_key = base64.b64encode(
                    derive_ed25519_private_key_from_phrase_v1(recovery_phrase).public_key().public_bytes(
                        encoding=serialization.Encoding.Raw,
                        format=serialization.PublicFormat.Raw,
                    )
                ).decode("ascii")
                if restored_public_key != str(existing["public_key"]):
                    raise RuntimeError("recovery_phrase_mismatch_existing_key")
                self.ensure_local_encryption_key(
                    canonical_name_display,
                    passphrase=passphrase,
                    recovery_phrase=recovery_phrase,
                )
            return existing
        if key_type != "ed25519":
            raise RuntimeError(f"local_key_generation_not_supported:{key_type}")
        generated_recovery_phrase: str | None = None
        if recovery_phrase:
            private_key = derive_ed25519_private_key_from_phrase_v1(recovery_phrase)
        else:
            generated_recovery_phrase = generate_recovery_phrase_v1()
            private_key = derive_ed25519_private_key_from_phrase_v1(generated_recovery_phrase)
        public_key = base64.b64encode(
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        key_id = _uuid()
        private_key_path = self.paths.keys_dir / f"{key_id}.pem"
        encryption = (
            serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
            if passphrase
            else serialization.NoEncryption()
        )
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        fd = os.open(private_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_bytes)
        now = _utcnow()
        metadata = {
            "encrypted": bool(passphrase),
            "recovery_scheme": RECOVERY_SCHEME_V1,
            "recovery_word_count": RECOVERY_WORD_COUNT_V1,
            "phrase_backed": True,
            "restored_from_phrase": bool(recovery_phrase),
        }
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO local_identity_keys (
                    key_id, canonical_name_display, canonical_name_key, key_type,
                    public_key, private_key_path, status, created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                """,
                (
                    key_id,
                    canonical_name_display,
                    self._canonical_name_key(canonical_name_display),
                    key_type,
                    public_key,
                    str(private_key_path),
                    now,
                    now,
                    json.dumps(metadata),
                ),
            )
            conn.commit()
        phrase_for_encryption = recovery_phrase or generated_recovery_phrase
        if phrase_for_encryption:
            self.ensure_local_encryption_key(
                canonical_name_display,
                passphrase=passphrase,
                recovery_phrase=phrase_for_encryption,
            )
        record = self._local_key_record(canonical_name_display, key_type=key_type)
        if record is None:
            raise RuntimeError("local_key_generation_failed")
        if generated_recovery_phrase:
            record = dict(record)
            record["recovery_phrase"] = generated_recovery_phrase
        return record

    def ensure_local_encryption_key(
        self,
        canonical_name_display: str,
        *,
        passphrase: str | None = None,
        recovery_phrase: str | None = None,
        force_new: bool = False,
    ) -> dict[str, Any]:
        """Store the X25519 key used to open direct messages.

        The login key stays Ed25519. This key is derived from the same recovery
        phrase when one is available, and its private half stays in the local key file.
        """
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        existing = self._local_key_record(canonical_name_display, key_type="x25519")
        if recovery_phrase:
            private_key = derive_x25519_private_key_from_phrase_v1(recovery_phrase)
        elif existing and not force_new:
            return existing
        else:
            private_key = X25519PrivateKey.generate()
        public_key = base64.b64encode(
            private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        if existing and str(existing["public_key"]) == public_key and not force_new:
            return existing
        if existing:
            self._mark_local_key_status(str(existing["key_id"]), status="replaced")
        key_id = _uuid()
        private_key_path = self.paths.keys_dir / f"{key_id}.pem"
        encryption = (
            serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
            if passphrase
            else serialization.NoEncryption()
        )
        private_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        fd = os.open(private_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_bytes)
        now = _utcnow()
        metadata = {
            "encrypted": bool(passphrase),
            "phrase_backed": bool(recovery_phrase),
            "purpose": "room_direct_message",
        }
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO local_identity_keys (
                    key_id, canonical_name_display, canonical_name_key, key_type,
                    public_key, private_key_path, status, created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, 'x25519', ?, ?, 'active', ?, ?, ?)
                """,
                (
                    key_id,
                    canonical_name_display,
                    self._canonical_name_key(canonical_name_display),
                    public_key,
                    str(private_key_path),
                    now,
                    now,
                    json.dumps(metadata),
                ),
            )
            conn.commit()
        record = self._local_key_record(canonical_name_display, key_type="x25519")
        if record is None:
            raise RuntimeError("local_encryption_key_generation_failed")
        return record

    def _checked_wallet_password(self, password: str | None) -> str | None:
        if password is None or password == "":
            return None
        if not isinstance(password, str):
            raise RuntimeError("wallet_export_password_invalid")
        checked = password.strip()
        if len(checked) < 8 or len(checked.encode("utf-8")) > 1024:
            raise RuntimeError("wallet_export_password_invalid")
        return checked

    def _pem_password(self, data: bytes, passphrase: str | None) -> bytes | None:
        header = data.splitlines()[0] if data else b""
        if b"ENCRYPTED PRIVATE KEY" not in header:
            return None
        checked = self._checked_wallet_password(passphrase)
        if not checked:
            raise RuntimeError("key_password_required")
        return checked.encode("utf-8")

    def _open_pem_private_key(self, data: bytes, passphrase: str | None):
        password = self._pem_password(data, passphrase)
        try:
            return serialization.load_pem_private_key(data, password=password)
        except (TypeError, ValueError) as exc:
            header = data.splitlines()[0] if data else b""
            if password is not None or b"ENCRYPTED PRIVATE KEY" in header:
                raise RuntimeError("key_password_invalid") from exc
            raise RuntimeError("wallet_export_incomplete") from exc

    def _load_encryption_private_key(self, *, passphrase: str | None = None) -> X25519PrivateKey:
        record = self._local_key_record(self._active_registry_identity_name(), key_type="x25519")
        if record is None:
            raise RuntimeError("local_encryption_key_missing")
        key_path = self._resolve_private_key_path(record)
        private_key = self._open_pem_private_key(key_path.read_bytes(), passphrase)
        if not isinstance(private_key, X25519PrivateKey):
            raise RuntimeError("unexpected_private_key_type")
        return private_key

    def _local_encryption_public_key_bytes(self) -> bytes:
        record = self.ensure_local_encryption_key(self._active_registry_identity_name())
        return base64.b64decode(str(record["public_key"]).encode("ascii"), validate=True)

    def _registry_encryption_public_key_bytes(self, identity_id: str) -> bytes:
        for item in self.list_registry_identity_keys(identity_id):
            if str(item.get("key_type") or "") != "x25519":
                continue
            if str(item.get("status") or "").strip().lower() != "active":
                continue
            return base64.b64decode(str(item.get("public_key") or "").encode("ascii"), validate=True)
        raise RuntimeError("recipient_encryption_key_missing")

    def publish_local_encryption_key(
        self,
        *,
        passphrase: str | None = None,
        recovery_phrase: str | None = None,
    ) -> dict[str, Any]:
        record = self.ensure_local_encryption_key(
            self._active_registry_identity_name(),
            passphrase=passphrase,
            recovery_phrase=recovery_phrase,
        )
        session = self._require_session()
        identity_id = quote(str(session["identity_id"]), safe="")
        return dict(
            self._registry_request(
                "POST",
                f"/identities/{identity_id}/encryption_key",
                self._signed_registry_claims(
                    action="identity.encryption_key.publish",
                    claims={"public_key": str(record["public_key"]), "key_type": "x25519"},
                    passphrase=passphrase,
                ),
            )
        )

    def _mark_local_key_status(self, key_id: str, *, status: str) -> None:
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE local_identity_keys
                SET status = ?, updated_at = ?
                WHERE key_id = ?
                """,
                (status, _utcnow(), key_id),
            )
            conn.commit()

    def _resolve_private_key_path(self, key_record: dict[str, Any]) -> Path:
        raw_path = Path(str(key_record["private_key_path"])).expanduser()
        canonical_path = (self.paths.keys_dir / raw_path.name).resolve()
        try:
            resolved_raw = raw_path.resolve()
        except FileNotFoundError:
            resolved_raw = raw_path
        key_id = str(key_record.get("key_id") or "").strip()
        if canonical_path.exists() and resolved_raw != canonical_path:
            if key_id:
                with self._connect(self.paths.state_db) as conn:
                    conn.execute(
                        """
                        UPDATE local_identity_keys
                        SET private_key_path = ?, updated_at = ?
                        WHERE key_id = ?
                        """,
                        (str(canonical_path), _utcnow(), key_id),
                    )
                    conn.commit()
            return canonical_path
        return raw_path

    def _load_private_key(self, key_record: dict[str, Any], *, passphrase: str | None = None) -> Ed25519PrivateKey:
        key_type = str(key_record.get("key_type") or "")
        if key_type != "ed25519":
            raise RuntimeError(f"local_key_signing_not_supported:{key_type}")
        key_path = self._resolve_private_key_path(key_record)
        private_key = self._open_pem_private_key(key_path.read_bytes(), passphrase)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise RuntimeError("unexpected_private_key_type")
        return private_key

    def sign_node_challenge(
        self,
        canonical_name_display: str,
        *,
        challenge: str,
        key_type: str = "ed25519",
        passphrase: str | None = None,
    ) -> str:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        key_record = self._local_key_record(canonical_name_display, key_type=key_type)
        if key_record is None:
            raise RuntimeError("local_key_not_found")
        private_key = self._load_private_key(key_record, passphrase=passphrase)
        signature = private_key.sign(challenge.encode("utf-8"))
        return base64.b64encode(signature).decode("ascii")

    def _active_registry_identity_name(self) -> str:
        session = self._require_session()
        name = str(
            session.get("canonical_name_display_cached")
            or session.get("canonical_name_display")
            or session.get("public_display_name_cached")
            or session.get("display_name")
            or ""
        ).strip()
        if not name:
            raise RuntimeError("active_identity_display_name_missing")
        return name

    def _preferred_identity_display_name(self, identity: dict[str, Any] | None, *, fallback: str = "") -> str:
        record = dict(identity or {})
        return str(
            record.get("authoritative_display_name")
            or record.get("authoritative_display_name_cached")
            or record.get("public_display_name")
            or record.get("public_display_name_cached")
            or record.get("canonical_name_display")
            or record.get("canonical_name_display_cached")
            or fallback
            or record.get("identity_id")
            or ""
        ).strip()

    def _active_session_display_name(self, session: dict[str, Any] | None = None) -> str:
        record = dict(session or self._local_active_session() or {})
        identity_id = str(record.get("identity_id") or "").strip()
        if identity_id:
            try:
                remote_identity = self._cached_registry_identity(identity_id)
            except RuntimeError:
                remote_identity = None
            if remote_identity:
                record.update(remote_identity)
        return self._preferred_identity_display_name(
            record,
            fallback=str(record.get("display_name") or identity_id).strip(),
        )

    def _active_session_cached(self) -> dict[str, Any] | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT local_session_id, identity_id, display_name,
                       canonical_name_display_cached, public_display_name_cached,
                       authoritative_display_name_cached, display_badge_glyph_cached,
                       status, connected_at, updated_at
                FROM client_sessions
                WHERE status = 'active'
                ORDER BY connected_at DESC
                LIMIT 1
                """
            ).fetchone()
        return dict(row) if row else None

    def _lookup_identity_display_map(self, identity_ids: list[str]) -> dict[str, str]:
        names: dict[str, str] = {}
        session = self._active_session_cached() or {}
        session_identity_id = str(session.get("identity_id") or "").strip()
        if session_identity_id:
            names[session_identity_id] = self._preferred_identity_display_name(
                session,
                fallback=str(session.get("display_name") or session_identity_id),
            )
        for identity_id in identity_ids:
            normalized = str(identity_id or "").strip()
            if not normalized or normalized in names:
                continue
            try:
                remote_identity = self._cached_registry_identity(normalized)
            except RuntimeError:
                continue
            names[normalized] = self._preferred_identity_display_name(remote_identity, fallback=normalized)
        return names

    def _sanitize_participant_items(self, participants: list[dict[str, Any]]) -> list[dict[str, Any]]:
        items = [dict(item or {}) for item in participants if isinstance(item, dict)]
        connected = [
            item
            for item in items
            if str(item.get("membership_state") or "").strip().lower() == "connected"
        ]
        if connected:
            items = connected
        identity_ids = [
            str(item.get("identity_id") or "").strip()
            for item in items
            if str(item.get("identity_id") or "").strip()
        ]
        display_names = self._lookup_identity_display_map(identity_ids)
        sanitized: list[dict[str, Any]] = []
        for item in items:
            identity_id = str(item.get("identity_id") or "").strip()
            participant_id = str(item.get("participant_id") or "").strip()
            display_name = display_names.get(identity_id) or str(item.get("display_name") or item.get("role_label") or identity_id or participant_id)
            normalized = dict(item)
            normalized["display_name"] = display_name
            normalized["role_label"] = str(item.get("role_label") or display_name or participant_id)
            sanitized.append(normalized)
        sanitized.sort(
            key=lambda item: (
                0 if str(item.get("membership_state") or "").strip().lower() == "connected" else 1,
                str(item.get("display_name") or "").lower(),
                str(item.get("participant_id") or ""),
            )
        )
        return sanitized

    def _registry_auth_message(self, action: str, claims: dict[str, Any]) -> str:
        payload = {
            "action": str(action or "").strip(),
            "claims": claims,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    def _signed_registry_claims(
        self,
        *,
        action: str,
        claims: dict[str, Any],
        passphrase: str | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        signed_at = _utcnow()
        nonce = _uuid()
        auth_claims = dict(claims)
        auth_claims["identity_id"] = str(session["identity_id"])
        auth_claims["signed_at"] = signed_at
        auth_claims["nonce"] = nonce
        signature = self.sign_node_challenge(
            self._active_registry_identity_name(),
            challenge=self._registry_auth_message(action, auth_claims),
            passphrase=passphrase,
        )
        return {
            **claims,
            "signed_at": signed_at,
            "nonce": nonce,
            "auth_signature": signature,
        }

    def _signed_registry_action(
        self,
        *,
        key_record: dict[str, Any],
        identity_id: str,
        action: str,
        claims: dict[str, Any],
        passphrase: str | None = None,
    ) -> dict[str, Any]:
        """Sign with one local key record. Rotation still holds the key the registry trusts."""
        signed_at = _utcnow()
        nonce = _uuid()
        auth_claims = dict(claims)
        auth_claims["identity_id"] = identity_id
        auth_claims["signed_at"] = signed_at
        auth_claims["nonce"] = nonce
        private_key = self._load_private_key(key_record, passphrase=passphrase)
        signature = base64.b64encode(
            private_key.sign(self._registry_auth_message(action, auth_claims).encode("utf-8"))
        ).decode("ascii")
        return {
            **claims,
            "signed_at": signed_at,
            "nonce": nonce,
            "auth_signature": signature,
        }

    def _save_manifest(self, manifest: dict[str, Any]) -> None:
        now = _utcnow()
        node = dict(manifest.get("node") or {})
        plugins = list(manifest.get("plugins") or [])
        features = list(manifest.get("features") or [])
        default_trusted, default_reason, default_trusted_at = self._node_default_trust_state()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO node_profiles (
                    node_url, display_name, manifest_json, updated_at,
                    trusted, trust_reason, trusted_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_url) DO UPDATE SET
                    display_name = excluded.display_name,
                    manifest_json = excluded.manifest_json,
                    updated_at = excluded.updated_at,
                    trusted = COALESCE(node_profiles.trusted, excluded.trusted),
                    trust_reason = COALESCE(node_profiles.trust_reason, excluded.trust_reason),
                    trusted_at = COALESCE(node_profiles.trusted_at, excluded.trusted_at)
                """,
                (
                    self.config.node_endpoint,
                    str(node.get("display_name") or self.config.node_endpoint),
                    json.dumps(manifest),
                    now,
                    default_trusted,
                    default_reason,
                    default_trusted_at,
                ),
            )
            from sprawl_subscription_init import initialize_subscriptions

            subscription_defaults: list[tuple[str, bool, str, str]] = []
            for feature in features:
                channel = str(feature.get("feature_channel") or "").strip()
                if not channel:
                    continue
                subscription_defaults.append(
                    (
                        channel,
                        bool(feature.get("default_subscribed")),
                        "default",
                        str(feature.get("source") or "core"),
                    )
                )
            initialize_subscriptions(conn, subscription_defaults, now=now)
            removed_ids = self._clear_removed_plugin_authority(conn, now)
            prior_status_rows = conn.execute(
                """
                SELECT plugin_id, source, status, required, manifest_json, package_digest
                FROM plugin_status
                """,
            ).fetchall()
            prior_status_map = {
                str(row["plugin_id"]): {
                    "source": str(row["source"]),
                    "status": str(row["status"]),
                    "required": bool(row["required"]),
                    "manifest": json.loads(row["manifest_json"] or "{}"),
                    "package_digest": str(row["package_digest"] or "") or None,
                }
                for row in prior_status_rows
            }
            merged_plugins: dict[str, dict[str, Any]] = {}
            for plugin in plugins:
                plugin_id = str(plugin.get("plugin_id") or "").strip()
                if not plugin_id or plugin_id in removed_ids:
                    continue
                prior = prior_status_map.get(plugin_id, {})
                merged_plugins[plugin_id] = {
                    "plugin_id": plugin_id,
                    "source": "node",
                    "status": prior.get("status", "discovered"),
                    "required": bool(plugin.get("required")),
                    "manifest": plugin,
                    "package_digest": prior.get("package_digest"),
                }
            for plugin_id, plugin in self._load_local_plugin_manifests().items():
                if plugin_id in removed_ids:
                    continue
                existing = merged_plugins.get(plugin_id)
                prior = prior_status_map.get(plugin_id, {})
                if existing is not None and existing["source"] == "node":
                    continue
                merged_plugins[plugin_id] = {
                    "plugin_id": plugin_id,
                    "source": "local",
                    "status": prior.get("status", "discovered"),
                    "required": bool(plugin.get("required")),
                    "manifest": plugin,
                    "package_digest": prior.get("package_digest"),
                }
            for plugin_id, prior in prior_status_map.items():
                if plugin_id in merged_plugins:
                    continue
                if str(prior.get("source") or "") != "package" and not prior.get("package_digest"):
                    continue
                merged_plugins[plugin_id] = {
                    "plugin_id": plugin_id,
                    "source": prior.get("source") or "package",
                    "status": prior.get("status", "installed"),
                    "required": bool(prior.get("required")),
                    "manifest": prior.get("manifest") or {"plugin_id": plugin_id},
                    "package_digest": prior.get("package_digest"),
                }
            conn.execute("DELETE FROM plugin_status")
            for item in merged_plugins.values():
                prior = prior_status_map.get(item["plugin_id"], {})
                prior_manifest = prior.get("manifest")
                if isinstance(prior_manifest, dict) and prior_manifest:
                    old_modes = {
                        str(entry["permission_id"]): str(entry.get("grant_mode") or "")
                        for entry in self._plugin_declared_permissions(prior_manifest)
                    }
                    for entry in self._plugin_declared_permissions(item["manifest"]):
                        permission_id = str(entry["permission_id"])
                        new_mode = str(entry.get("grant_mode") or "")
                        if permission_id not in old_modes:
                            conn.execute(
                                """
                                INSERT INTO plugin_permission_grants (
                                    plugin_id, permission_id, state, authority_epoch, updated_at
                                ) VALUES (
                                    ?, ?, 'requested',
                                    COALESCE((SELECT authority_epoch FROM plugin_control WHERE plugin_id = ?), 0),
                                    ?
                                )
                                ON CONFLICT(plugin_id, permission_id) DO NOTHING
                                """,
                                (item["plugin_id"], permission_id, item["plugin_id"], now),
                            )
                            if item["status"] == "enabled" and entry.get("required"):
                                item["status"] = "disabled"
                            continue
                        if new_mode == "default" and old_modes[permission_id] != "default":
                            still_granted = self._pin_widened_grant(
                                conn,
                                plugin_id=item["plugin_id"],
                                permission_id=permission_id,
                                now=now,
                            )
                            if item["status"] == "enabled" and entry.get("required") and not still_granted:
                                item["status"] = "disabled"
                    if self._plugin_dependencies_changed(prior_manifest, item["manifest"]):
                        if item["status"] == "enabled":
                            item["status"] = "disabled"
                        if not str(item.get("package_digest") or ""):
                            self._request_grants_after_dependency_change(
                                conn,
                                plugin_id=item["plugin_id"],
                                manifest=item["manifest"],
                                now=now,
                            )
                stored_digest = str(item.get("package_digest") or "")
                if stored_digest and item["status"] == "enabled":
                    try:
                        live_digest = package_digest(
                            item["manifest"],
                            self._plugin_root_dir(item["plugin_id"]),
                        )
                    except PluginPackageError:
                        live_digest = ""
                    if live_digest != stored_digest:
                        item["status"] = "disabled"
                conn.execute(
                    """
                    INSERT INTO plugin_status (
                        plugin_id, source, status, required, manifest_json, package_digest, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["plugin_id"],
                        item["source"],
                        item["status"],
                        1 if item["required"] else 0,
                        json.dumps(item["manifest"]),
                        item.get("package_digest"),
                        now,
                    ),
                )
            self._evaluate_plugin_failures(manifest)
            conn.commit()

    def _load_local_plugin_manifests(self) -> dict[str, dict[str, Any]]:
        manifests: dict[str, dict[str, Any]] = {}
        manifest_dir = self.paths.plugins_manifests_dir
        if not manifest_dir.is_dir():
            return manifests
        for path in sorted(manifest_dir.glob("*.json")):
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(payload, dict):
                continue
            plugin_id = str(payload.get("plugin_id") or "").strip()
            if not plugin_id:
                continue
            manifests[plugin_id] = payload
        return manifests

    def _refresh_manifest_cache(self) -> dict[str, Any]:
        return self.refresh_manifest()

    def _action_descriptor(self, action_id: str) -> dict[str, Any]:
        def _find(manifest: dict[str, Any]) -> dict[str, Any] | None:
            for action in list(manifest.get("capabilities") or manifest.get("actions") or []):
                capability_id = str(action.get("capability_id") or action.get("action_id") or "")
                if capability_id == action_id:
                    return dict(action)
            return None

        descriptor = _find(self._load_manifest())
        if descriptor is not None:
            return descriptor
        descriptor = _find(self._refresh_manifest_cache())
        if descriptor is not None:
            return descriptor
        raise RuntimeError(f"node_action_not_supported:{action_id}")

    def _load_manifest_for_surface(self, *, connected: bool = True) -> dict[str, Any]:
        """The cached manifest, refreshed once when the cache carries no capabilities.

        A fresh seat, or a seat whose cache was written before the node advertised
        an action, otherwise shows an empty capability surface until something else
        happens to refresh it.
        """
        manifest = self._load_manifest()
        if not connected:
            return manifest
        if list(manifest.get("capabilities") or manifest.get("actions") or []):
            return manifest
        try:
            return self.refresh_manifest()
        except Exception:
            return manifest

    def _manifest_capability_ids(self) -> set[str]:
        manifest = self._load_manifest_for_surface()
        capability_ids: set[str] = set()
        for action in list(manifest.get("capabilities") or manifest.get("actions") or []):
            capability_id = str(action.get("capability_id") or action.get("action_id") or "").strip()
            if capability_id:
                capability_ids.add(capability_id)
        return capability_ids

    def _has_moderation_visibility(self) -> bool:
        capability_ids = self._manifest_capability_ids()
        return bool(
            capability_ids
            & {
                "group.admin",
                "room.kick",
                "room.ban",
                "room.join_requests",
                "room.allow_join",
                "room.deny_join",
            }
        )

    def _confirmed_current_location(self) -> dict[str, Any]:
        try:
            location = self.inspect_current_location()
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError("node_presence_not_confirmed") from exc
        room_id = str(location.get("room_id") or "").strip()
        if not room_id:
            raise RuntimeError("node_presence_not_confirmed")
        return location

    def _ensure_room_event_visibility(self, room_id: str) -> dict[str, Any]:
        self._ensure_presence_validation_allows_event_delivery()
        room_key = str(room_id or "").strip()
        if not room_key:
            raise RuntimeError("room_visibility_not_confirmed")
        location = self._confirmed_current_location()
        if self._has_moderation_visibility():
            return location
        current_room_id = str(location.get("room_id") or "").strip()
        if current_room_id != room_key:
            raise RuntimeError(f"room_visibility_not_confirmed:{room_key}")
        return location

    def _presence_validation_summary(self) -> dict[str, Any] | None:
        if not self._presence_validation_state:
            return None
        return dict(self._presence_validation_state)

    def _ensure_presence_validation_allows_event_delivery(self) -> None:
        state = self._presence_validation_state or {}
        if bool(state.get("event_delivery_blocked")):
            raise RuntimeError("presence_validation_failed")

    def _report_presence_validation_mismatch(self, state: dict[str, Any]) -> None:
        if bool(state.get("report_sent")):
            return
        session = self._local_active_session()
        if not session:
            return
        mismatch_kind = str(state.get("mismatch_kind") or "").strip()
        if not mismatch_kind:
            return
        try:
            self._invoke_node_action(
                "node.presence.validation_report.create",
                payload={
                    "identity_id": session["identity_id"],
                    "participant_id": session["participant_id"],
                    "auth_proof": self._auth_proof(session),
                    "mismatch_kind": mismatch_kind,
                    "node_presence_nonce": str(state.get("node_presence_nonce") or ""),
                    "node_presence_hash": str(state.get("node_presence_hash") or ""),
                    "locally_computed_presence_nonce": str(state.get("locally_computed_presence_nonce") or ""),
                    "locally_computed_presence_hash": str(state.get("locally_computed_presence_hash") or ""),
                    "participant_count": int(state.get("participant_count") or 0),
                    "grace_window_ms": int(state.get("grace_window_ms") or 0),
                    "details": {
                        "status": str(state.get("status") or ""),
                        "warning": str(state.get("warning") or ""),
                    },
                },
                session=session,
            )
        except Exception as exc:
            state["report_error"] = str(exc)
            return
        state["report_sent"] = True
        state["reported_at"] = _utcnow()
        state["report_error"] = ""

    def _auto_witness_node_presence(self, item: dict[str, Any]) -> None:
        session = self._local_active_session()
        if not session:
            return
        signature = "|".join(
            [
                str(item.get("presence_nonce") or ""),
                str(item.get("presence_hash") or ""),
                str(session.get("participant_id") or ""),
            ]
        )
        if not signature.strip("||") or signature == self._last_presence_witness_signature:
            return
        try:
            self._invoke_node_action(
                "node.presence.witness",
                payload={
                    "identity_id": session["identity_id"],
                    "participant_id": session["participant_id"],
                    "auth_proof": self._auth_proof(session),
                    "presence_nonce": str(item.get("presence_nonce") or ""),
                    "presence_hash": str(item.get("presence_hash") or ""),
                    "participant_count": int(item.get("participant_count") or 0),
                },
                session=session,
            )
        except Exception:
            return
        self._last_presence_witness_signature = signature

    def note_identity_rental_lock(
        self,
        *,
        lock_id: str,
        parcel_id: str,
        rental_end_at: str,
        room_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record a rental the identity server published.

        The node mirror does not write this table. A later room payload that says
        the rental is over leaves the lock in place until it expires or the
        identity record is cleared.
        """
        lock_key = str(lock_id or "").strip()
        parcel_key = str(parcel_id or "").strip()
        end_text = str(rental_end_at or "").strip()
        if not lock_key or not parcel_key or not end_text:
            raise RuntimeError("rental_lock_invalid")
        try:
            self._rental_timestamp(end_text)
        except ValueError:
            raise RuntimeError("rental_lock_invalid") from None
        if not isinstance(room_ids, list):
            raise RuntimeError("rental_lock_invalid")
        rooms = []
        for item in room_ids:
            room_key = str(item or "").strip()
            if room_key and room_key not in rooms:
                rooms.append(room_key)
        if not rooms:
            raise RuntimeError("rental_lock_invalid")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO local_rental_locks (
                    lock_id, node_url, parcel_id, room_ids_json, rental_end_at, source, recorded_at
                ) VALUES (?, ?, ?, ?, ?, 'identity', ?)
                ON CONFLICT(lock_id) DO UPDATE SET
                    node_url = excluded.node_url,
                    parcel_id = excluded.parcel_id,
                    room_ids_json = excluded.room_ids_json,
                    rental_end_at = excluded.rental_end_at,
                    source = 'identity',
                    recorded_at = excluded.recorded_at
                """,
                (lock_key, self.config.node_endpoint, parcel_key, json.dumps(rooms), end_text, now),
            )
            conn.commit()
        return {
            "lock_id": lock_key,
            "parcel_id": parcel_key,
            "room_ids": rooms,
            "rental_end_at": end_text,
            "source": "identity",
        }

    def clear_identity_rental_lock(self, lock_id: str) -> None:
        lock_key = str(lock_id or "").strip()
        if not lock_key:
            raise RuntimeError("rental_lock_invalid")
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "DELETE FROM local_rental_locks WHERE lock_id = ? AND source = 'identity'",
                (lock_key,),
            )
            conn.commit()

    def note_for_rent_lock(
        self,
        *,
        lock_id: str,
        parcel_id: str,
        room_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record that a property is for rent. A node payload cannot clear this."""
        lock_key = str(lock_id or "").strip()
        parcel_key = str(parcel_id or "").strip()
        if not lock_key or not parcel_key or not isinstance(room_ids, list):
            raise RuntimeError("for_rent_invalid")
        rooms: list[str] = []
        for item in room_ids:
            room_key = str(item or "").strip()
            if room_key and room_key not in rooms:
                rooms.append(room_key)
        if not rooms:
            raise RuntimeError("for_rent_invalid")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO local_for_rent_locks (
                    lock_id, node_url, parcel_id, room_ids_json, source, recorded_at
                ) VALUES (?, ?, ?, ?, 'identity', ?)
                ON CONFLICT(lock_id) DO UPDATE SET
                    node_url = excluded.node_url,
                    parcel_id = excluded.parcel_id,
                    room_ids_json = excluded.room_ids_json,
                    source = 'identity',
                    recorded_at = excluded.recorded_at
                """,
                (lock_key, self.config.node_endpoint, parcel_key, json.dumps(rooms), now),
            )
            conn.commit()
        return {
            "lock_id": lock_key,
            "parcel_id": parcel_key,
            "room_ids": rooms,
            "source": "identity",
        }

    def clear_for_rent_lock(self, lock_id: str) -> None:
        lock_key = str(lock_id or "").strip()
        if not lock_key:
            raise RuntimeError("for_rent_invalid")
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "DELETE FROM local_for_rent_locks WHERE lock_id = ? AND source = 'identity'",
                (lock_key,),
            )
            conn.commit()

    def _refuse_parcel_boundary_edit(self, action_id: str, payload: dict[str, Any]) -> None:
        """Refuse a parcel boundary edit before it is sent.

        A human and an agent share this runtime. The cells are not stored here.
        A node payload does not clear a lock this client already recorded.
        """
        if action_id != "parcel.reshape":
            return
        parcel_id = str(payload.get("parcel_id") or "").strip()
        now = datetime.now(UTC)
        locks = self._active_identity_rental_locks(now)
        rented = self._identity_create_blocked(locks, parcel_id) or self._mirrored_create_blocked(parcel_id, now)
        if rented:
            raise RuntimeError("rented_room_locked")
        if self._for_rent_create_blocked(parcel_id):
            raise RuntimeError("walls_locked")

    def _refuse_rented_room_mutation(self, action_id: str, payload: dict[str, Any]) -> None:
        if action_id not in {"room.create", "room.edit", "room.delete", "room.archive", "room.complete"}:
            return
        now = datetime.now(UTC)
        locks = self._active_identity_rental_locks(now)
        room_id = str(payload.get("room_id") or "").strip()
        parcel_id = str(payload.get("parcel_id") or "").strip()
        if action_id == "room.create":
            blocked = self._identity_create_blocked(locks, parcel_id) or self._mirrored_create_blocked(parcel_id, now)
        else:
            blocked = self._identity_room_blocked(locks, room_id) or self._mirrored_room_rental_active(room_id, now)
        if blocked:
            raise RuntimeError("rented_room_locked")
        self._refuse_locked_walls(action_id, payload)

    def _refuse_locked_walls(self, action_id: str, payload: dict[str, Any]) -> None:
        if action_id not in {"room.create", "room.edit", "room.delete", "room.archive", "room.complete"}:
            return
        parcel_id = str(payload.get("parcel_id") or "").strip()
        if action_id == "room.create":
            if self._for_rent_create_blocked(parcel_id):
                raise RuntimeError("walls_locked")
            return
        if action_id == "room.edit" and not _payload_edits_walls(payload):
            return
        room_id = str(payload.get("room_id") or "").strip()
        if self._room_walls_locked(room_id):
            raise RuntimeError("walls_locked")

    def _refuse_locked_wall_object(self, action_id: str, payload: dict[str, Any]) -> None:
        if action_id != "object.create":
            return
        if str(payload.get("object_kind") or "").strip().lower() != "wall":
            return
        room_id = str(payload.get("room_id") or "").strip()
        if not room_id:
            return
        now = datetime.now(UTC)
        rented = self._identity_room_blocked(self._active_identity_rental_locks(now), room_id)
        rented = rented or self._mirrored_room_rental_active(room_id, now)
        if rented or self._room_walls_locked(room_id):
            raise RuntimeError("walls_locked")

    def _room_walls_locked(self, room_id: str) -> bool:
        if not room_id:
            return False
        for lock in self._for_rent_locks():
            if room_id in lock["room_ids"]:
                return True
        return _metadata_walls_locked(self._mirrored_room_metadata(room_id))

    def _for_rent_create_blocked(self, parcel_id: str) -> bool:
        locks = [lock for lock in self._for_rent_locks() if lock["room_ids"]]
        if locks:
            if not parcel_id:
                return True
            if any(parcel_id == lock["parcel_id"] for lock in locks):
                return True
        locked_parcels: list[str] = []
        try:
            with self._connect(self.paths.state_db) as conn:
                rows = conn.execute(
                    "SELECT metadata_json FROM local_rooms WHERE node_url = ?",
                    (self.config.node_endpoint,),
                ).fetchall()
        except sqlite3.OperationalError:
            return False
        for row in rows:
            try:
                metadata = json.loads(row["metadata_json"] or "{}")
            except json.JSONDecodeError:
                continue
            if not _metadata_walls_locked(metadata):
                continue
            locked_parcel = ""
            if isinstance(metadata, dict):
                locked_parcel = str(metadata.get("for_rent_parcel_id") or metadata.get("parcel_id") or "").strip()
            locked_parcels.append(locked_parcel)
        if not locked_parcels:
            return False
        if parcel_id and all(locked_parcels) and parcel_id not in locked_parcels:
            return False
        return True

    def _for_rent_locks(self) -> list[dict[str, Any]]:
        try:
            with self._connect(self.paths.state_db) as conn:
                found = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_for_rent_locks'"
                ).fetchone()
                if found is None:
                    return []
                rows = conn.execute(
                    """
                    SELECT parcel_id, room_ids_json
                    FROM local_for_rent_locks
                    WHERE node_url = ? AND source = 'identity'
                    """,
                    (self.config.node_endpoint,),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        locks: list[dict[str, Any]] = []
        for row in rows:
            try:
                raw_rooms = json.loads(row["room_ids_json"] or "[]")
            except json.JSONDecodeError:
                raw_rooms = []
            if not isinstance(raw_rooms, list):
                raw_rooms = []
            rooms = {str(item).strip() for item in raw_rooms if str(item).strip()}
            if not rooms:
                continue
            locks.append({"parcel_id": str(row["parcel_id"] or ""), "room_ids": rooms})
        return locks

    def _identity_room_blocked(self, locks: list[dict[str, Any]], room_id: str) -> bool:
        for lock in locks:
            if room_id and room_id in lock["room_ids"]:
                return True
        return False

    def _identity_create_blocked(self, locks: list[dict[str, Any]], parcel_id: str) -> bool:
        named = [lock for lock in locks if lock["room_ids"]]
        if not named:
            return False
        if not parcel_id:
            return True
        return any(parcel_id == lock["parcel_id"] for lock in named)

    def _active_identity_rental_locks(self, now: datetime) -> list[dict[str, Any]]:
        try:
            with self._connect(self.paths.state_db) as conn:
                found = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'local_rental_locks'"
                ).fetchone()
                if found is None:
                    return []
                rows = conn.execute(
                    """
                    SELECT parcel_id, room_ids_json, rental_end_at
                    FROM local_rental_locks
                    WHERE node_url = ? AND source = 'identity'
                    """,
                    (self.config.node_endpoint,),
                ).fetchall()
        except sqlite3.OperationalError:
            return []
        active: list[dict[str, Any]] = []
        for row in rows:
            try:
                end = self._rental_timestamp(str(row["rental_end_at"]))
            except ValueError:
                end = None
            if end is not None and end <= now:
                continue
            try:
                raw_rooms = json.loads(row["room_ids_json"] or "[]")
            except json.JSONDecodeError:
                raw_rooms = []
            if not isinstance(raw_rooms, list):
                raw_rooms = []
            active.append(
                {
                    "parcel_id": str(row["parcel_id"] or ""),
                    "room_ids": {str(item).strip() for item in raw_rooms if str(item).strip()},
                }
            )
        return active

    def _mirrored_room_rental_active(self, room_id: str, now: datetime) -> bool:
        if not room_id:
            return False
        metadata = self._mirrored_room_metadata(room_id)
        return _metadata_rental_active(metadata, now)

    def _mirrored_create_blocked(self, parcel_id: str, now: datetime) -> bool:
        rented: list[str] = []
        try:
            with self._connect(self.paths.state_db) as conn:
                rows = conn.execute(
                    "SELECT metadata_json FROM local_rooms WHERE node_url = ?",
                    (self.config.node_endpoint,),
                ).fetchall()
        except sqlite3.OperationalError:
            return False
        for row in rows:
            try:
                metadata = json.loads(row["metadata_json"] or "{}")
            except json.JSONDecodeError:
                continue
            if not _metadata_rental_active(metadata, now):
                continue
            rented_parcel = ""
            if isinstance(metadata, dict):
                rented_parcel = str(metadata.get("parcel_id") or "").strip()
            rented.append(rented_parcel)
        if not rented:
            return False
        if parcel_id and all(rented) and parcel_id not in rented:
            return False
        return True

    def _mirrored_room_metadata(self, room_id: str) -> dict[str, Any]:
        try:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute(
                    "SELECT metadata_json FROM local_rooms WHERE room_id = ? AND node_url = ?",
                    (room_id, self.config.node_endpoint),
                ).fetchone()
        except sqlite3.OperationalError:
            return {}
        if row is None:
            return {}
        try:
            metadata = json.loads(row["metadata_json"] or "{}")
        except json.JSONDecodeError:
            return {}
        return metadata if isinstance(metadata, dict) else {}

    def _rental_timestamp(self, value: str) -> datetime:
        text = str(value or "").strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=UTC)
        return parsed

    def _invoke_node_action(
        self,
        action_id: str,
        *,
        payload: dict[str, Any] | None = None,
        session: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if action_id in {"room.dm", "room.dm.fetch"}:
            raise RuntimeError("direct_messages_not_on_nodes")
        payload = dict(payload or {})
        self._refuse_rented_room_mutation(action_id, payload)
        self._refuse_parcel_boundary_edit(action_id, payload)
        self._refuse_locked_wall_object(action_id, payload)
        descriptor = self._action_descriptor(action_id)
        path = str(descriptor["path"])
        for key, value in list(payload.items()):
            token = "{" + key + "}"
            if token in path:
                path = path.replace(token, str(value))
        method = str(descriptor["method"]).upper()
        body = payload
        query_payload: dict[str, Any] = {}
        if descriptor.get("requires_auth"):
            session = session or self._require_session()
        if action_id in {"group.list", "group.get", "group.members.list", "group.roles.list"}:
            session = session or self._local_active_session()
        if action_id in {"room.participants", "room.messages", "room.objects", "room.positions"}:
            session = session or self._require_session()
        if action_id in {"room.create", "room.edit", "room.delete", "portal.create", "portal.edit", "portal.delete"}:
            session = session or self._require_session()
        if action_id == "room.join":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "role_label": self._active_session_display_name(session),
                "transport_kind": "light_client",
                "visibility_policy": "full_room",
                "continuity_policy": "native",
                "client_context_ref": session["local_session_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "room.join.request":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "role_label": self._active_session_display_name(session),
                "transport_kind": "light_client",
                "visibility_policy": "full_room",
                "continuity_policy": "native",
                "client_context_ref": session["local_session_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "room.join_requests":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {"room.allow_join", "room.deny_join"}:
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "reason": str(payload.get("reason") or ""),
            }
        elif action_id == "parcel.artifacts":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "room.say":
            body = {
                "sender_participant_id": session["participant_id"],
                "sender_identity_id": session["identity_id"],
                "sender_display_name": session["display_name"],
                "body": str(payload["body"]),
                "target": "room",
                "message_kind": "chat",
                "chat_mode": str(payload.get("chat_mode") or "say"),
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {
            "chat.policy",
            "chat.node_limits",
            "chat.parcel_limits",
            "chat.parcel_privacy",
            "chat.audible",
            "sound.publish",
            "status.line",
            "status.set",
            "status.enabled",
            "status.present",
            "group.local_policy",
            "group.local_policy.enabled",
        }:
            body = {
                **payload,
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {"room.create", "room.edit", "room.delete"}:
            body = {
                **payload,
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "room.kick":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "target_participant_id": str(payload["target_participant_id"]),
                "reason": str(payload.get("reason") or ""),
            }
        elif action_id == "room.ban":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "target_identity_id": str(payload["target_identity_id"]),
                "target_participant_id": payload.get("target_participant_id"),
                "reason": str(payload.get("reason") or ""),
            }
        elif action_id == "group.create":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "display_name": str(payload["display_name"]),
                "group_scope": str(payload.get("group_scope") or "local"),
                "description": str(payload.get("description") or ""),
                "image_url": str(payload.get("image_url") or ""),
                "visibility": str(payload.get("visibility") or "private"),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "group.delete":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "group.member.add":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "member_identity_id": str(payload["member_identity_id"]),
                "membership_state": str(payload.get("membership_state") or "invited"),
                "invite_ttl_seconds": payload.get("invite_ttl_seconds"),
            }
        elif action_id == "group.invitations.list":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "request.list":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "request_kind": payload.get("request_kind"),
                "request_state": str(payload.get("request_state") or "pending"),
            }
        elif action_id == "friend.list":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "friend.request":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "target_identity_id": str(payload["target_identity_id"]),
                "request_ttl_seconds": payload.get("request_ttl_seconds"),
            }
        elif action_id == "teleport.offer":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "target_identity_id": str(payload["target_identity_id"]),
                "landmark": dict(payload.get("landmark") or {}),
                "request_ttl_seconds": payload.get("request_ttl_seconds"),
            }
        elif action_id == "ad.post":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "ad": dict(payload.get("ad") or {}),
            }
        elif action_id == "ad.search":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "query": payload.get("query"),
                "category": payload.get("category"),
                "limit": int(payload.get("limit") or 20),
                "offset": int(payload.get("offset") or 0),
            }
        elif action_id == "ad.withdraw":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "ad_id": str(payload.get("ad_id") or ""),
            }
        elif action_id == "friend.remove":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "user.datastream.request":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "target_identity_id": str(payload["target_identity_id"]),
                "stream_kind": str(payload.get("stream_kind") or "global.messaging"),
                "relay_mode": str(payload.get("relay_mode") or "auto"),
                "plugin_id": str(payload.get("plugin_id") or ""),
                "request_ttl_seconds": payload.get("request_ttl_seconds"),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "user.datastream.list":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "peer_identity_id": payload.get("peer_identity_id"),
                "status": str(payload.get("status") or "active"),
            }
        elif action_id == "user.datastream.revoke":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "group.role.create":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "display_name": str(payload["display_name"]),
                "title": str(payload.get("title") or ""),
                "permissions": list(payload.get("permissions") or []),
            }
        elif action_id == "group.role.assign":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "member_identity_id": str(payload["member_identity_id"]),
                "role_id": str(payload["role_id"]),
            }
        elif action_id == "group.role.unassign":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "member_identity_id": str(payload["member_identity_id"]),
                "role_id": str(payload["role_id"]),
            }
        elif action_id in {"group.invitation.accept", "group.invitation.decline"}:
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {"request.accept", "request.decline"}:
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "room.policy.set":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "action_key": str(payload["action_key"]),
                "target_kind": str(payload["target_kind"]),
                "target_ref": str(payload["target_ref"]),
                "access_mode": str(payload["access_mode"]),
                "reason": str(payload.get("reason") or ""),
                "expires_at": payload.get("expires_at"),
            }
        elif action_id == "room.policy_rule":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "plugin_id": str(payload["plugin_id"]),
                "target_kind": str(payload["target_kind"]),
                "target_ref": str(payload["target_ref"]),
                "access_mode": str(payload["access_mode"]),
                "change": str(payload["change"]),
                "reason": str(payload.get("reason") or ""),
            }
        elif action_id == "object.create":
            body = {
                "owner_identity_id": session["identity_id"],
                "object_kind": str(payload["object_kind"]),
                "display_name": str(payload["display_name"]),
                "room_id": payload.get("room_id"),
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "state": dict(payload.get("state") or {}),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "object.state":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "state": dict(payload.get("state") or {}),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "object.channel.publish":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "event_kind": str(payload["event_kind"]),
                "sequence_id": int(payload["sequence_id"]),
                "prior_sequence_id": payload.get("prior_sequence_id"),
                "base_state_ref": payload.get("base_state_ref"),
                "authoritative": bool(payload.get("authoritative", False)),
                "confidence": payload.get("confidence"),
                "stale_after": payload.get("stale_after"),
                "fault_after": payload.get("fault_after"),
                "payload": dict(payload.get("payload") or {}),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "object.channel.reconcile":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "sequence_id": int(payload["sequence_id"]),
                "prior_sequence_id": payload.get("prior_sequence_id"),
                "divergence_kind": str(payload["divergence_kind"]),
                "predicted_sequence_id": payload.get("predicted_sequence_id"),
                "authoritative_sequence_id": payload.get("authoritative_sequence_id"),
                "summary": str(payload.get("summary") or ""),
                "payload": dict(payload.get("payload") or {}),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "object.delete":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "object.return_to_owner":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id == "object.action_availability.set":
            body = {
                "owner_identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "action_id": str(payload["action_id"]),
                "mode": str(payload["mode"]),
                "owner_override": bool(payload.get("owner_override", True)),
            }
        elif action_id == "object.action.execute":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "action_id": str(payload["action_id"]),
                "parameters": dict(payload.get("parameters") or {}),
            }
        elif action_id == "object.position":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "x": float(payload["x"]),
                "y": float(payload["y"]),
                "z": float(payload["z"]),
                "vx": payload.get("vx"),
                "vy": payload.get("vy"),
                "vz": payload.get("vz"),
                "metadata": dict(payload.get("metadata") or {}),
            }
        elif action_id == "node.governance.group.set":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "group_id": payload.get("group_id"),
                "group_scope": str(payload.get("group_scope") or "local"),
            }
        elif action_id == "node.plugin.role_policies.set":
            body = {
                "identity_id": session["identity_id"],
                "participant_id": session["participant_id"],
                "auth_proof": self._auth_proof(session),
                "role_id": str(payload["role_id"]),
                "access_mode": str(payload["access_mode"]),
            }
        elif action_id in {"portal.create", "portal.edit", "portal.delete"}:
            body = {
                **payload,
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {"participant.location", "participant.movement", "participant.go_home"}:
            body = {
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
            }
            if action_id == "participant.go_home":
                body["reason"] = str(payload.get("reason") or "manual")
        elif action_id == "presence.restore":
            body = {
                "participant_id": session["participant_id"],
                "identity_id": session["identity_id"],
                "role_label": "resident",
                "transport_kind": "light_client",
                "visibility_policy": "full_room",
                "continuity_policy": "native",
                "client_context_ref": session["local_session_id"],
                "auth_proof": self._auth_proof(session),
            }
        elif action_id in {"participant.home.set", "participant.goto_coordinate", "participant.goto_coordinate.preview"}:
            body = {
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "x": float(payload["x"]),
                "y": float(payload["y"]),
                "z": float(payload["z"]),
            }
            if action_id == "participant.home.set":
                body["room_id"] = str(payload["room_id"])
            else:
                body["movement_mode"] = str(payload.get("movement_mode") or "walk")
                if action_id == "participant.goto_coordinate":
                    body["metadata"] = dict(payload.get("metadata") or {})
        elif action_id in {"participant.goto_object", "participant.goto_object.preview"}:
            body = {
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "object_id": str(payload["object_id"]),
                "movement_mode": str(payload.get("movement_mode") or "walk"),
            }
            if action_id == "participant.goto_object":
                body["metadata"] = dict(payload.get("metadata") or {})
        elif action_id in {"participant.goto_participant", "participant.goto_participant.preview"}:
            body = {
                "identity_id": session["identity_id"],
                "auth_proof": self._auth_proof(session),
                "target_participant_id": str(payload["target_participant_id"]),
                "movement_mode": str(payload.get("movement_mode") or "walk"),
            }
            if action_id == "participant.goto_participant":
                body["metadata"] = dict(payload.get("metadata") or {})
        elif method == "GET":
            query_payload = {
                key: value
                for key, value in payload.items()
                if "{" + key + "}" not in str(descriptor["path"]) and value is not None
            }
            body = None
        if method == "GET" and query_payload:
            query = urlencode(query_payload)
            separator = "&" if "?" in path else "?"
            path = f"{path}{separator}{query}"
        headers = self._subscription_headers(self._feature_for_action(action_id))
        if session:
            headers = {
                **headers,
                "X-Sprawl-Login-Id": str(session["login_id"]),
                "X-Sprawl-Session-Token": str(session["session_token"]),
            }
        try:
            response = self._request(method, path, body, headers)
        except RuntimeError as exc:
            if str(exc) in SESSION_AUTH_ERRORS:
                self._invalidate_active_session(reason=str(exc))
            raise
        return dict(response)

    def _feature_for_action(self, action_id: str) -> str | None:
        return {
            "object.create": "objects",
            "object.state": "objects",
            "object.delete": "objects",
            "object.return_to_owner": "objects",
            "object.action_availability.set": "objects",
            "object.action.execute": "objects",
            "object.inspect": "objects",
            "room.objects": "objects",
            "parcel.artifacts": "artifacts",
            "room.participants": "room_presence",
            "room.messages": "room_messages",
            "room.dm": "direct_messages",
            "room.dm.fetch": "direct_messages",
            "group.invitations.list": "requests",
            "request.list": "requests",
            "object.channel.publish": "objects",
            "object.channel.reconcile": "objects",
            "object.channel.list": "objects",
            "object.position": "positions",
            "room.positions": "positions",
            "participant.location": "positions",
            "participant.movement": "positions",
            "participant.home.set": "positions",
            "participant.go_home": "positions",
            "presence.restore": "positions",
            "participant.goto_coordinate": "positions",
            "participant.goto_coordinate.preview": "positions",
            "participant.goto_object": "positions",
            "participant.goto_object.preview": "positions",
            "participant.goto_participant": "positions",
            "participant.goto_participant.preview": "positions",
        }.get(action_id)

    def _enabled_subscription_features(self) -> list[str]:
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute("SELECT feature_channel FROM subscriptions WHERE enabled = 1").fetchall()
        features = [row["feature_channel"] for row in rows]
        if not features:
            features = ["room_presence"]
        return features

    def _subscription_headers(self, feature: str | None = None) -> dict[str, str]:
        features = set(self._enabled_subscription_features())
        if feature:
            features.add(feature)
        if not features:
            features.add("room_presence")
        return {"X-Sprawl-Subscriptions": ",".join(sorted(features))}

    def sync_requests(self) -> dict[str, int]:
        if not self._subscription_enabled("requests"):
            return {"requests": 0}
        self._cleanup_state()
        now = _utcnow()
        added = 0
        request_items = list(self.list_consent_requests(request_state="pending"))
        registry_invites: list[dict[str, Any]] = []
        try:
            registry_invites = list((self.list_registry_network_group_invitations().get("items") or []))
        except RuntimeError as exc:
            if str(exc) not in {"registry_unavailable", "identity_not_found"}:
                raise
        with self._connect(self.paths.state_db) as conn:
            seen_ids = {
                str(row["event_id"])
                for row in conn.execute(
                    "SELECT event_id FROM inbox_events WHERE event_kind = 'request'"
                ).fetchall()
            }
            for item in request_items:
                request_id = str(item.get("request_id") or "").strip()
                if not request_id:
                    continue
                event_id = f"request:{request_id}"
                if event_id in seen_ids:
                    continue
                payload = dict(item)
                payload["request_origin"] = "node"
                self._enforce_event_rate_limit()
                conn.execute(
                    """
                    INSERT INTO inbox_events (
                        event_id, room_id, event_kind, source_id, payload_json, created_at
                    ) VALUES (?, NULL, 'request', ?, ?, ?)
                    """,
                    (
                        event_id,
                        request_id,
                        json.dumps(payload),
                        now,
                    ),
                )
                seen_ids.add(event_id)
                added += 1
            for item in registry_invites:
                group_id = str(item.get("group_id") or "").strip()
                updated_at = str(item.get("updated_at") or item.get("invite_expires_at") or "")
                if not group_id:
                    continue
                event_id = f"request:registry-network-group:{group_id}:{updated_at}"
                if event_id in seen_ids:
                    continue
                payload = self._pending_request_from_registry_invitation(dict(item))
                self._enforce_event_rate_limit()
                conn.execute(
                    """
                    INSERT INTO inbox_events (
                        event_id, room_id, event_kind, source_id, payload_json, created_at
                    ) VALUES (?, NULL, 'request', ?, ?, ?)
                    """,
                    (
                        event_id,
                        group_id,
                        json.dumps(payload),
                        now,
                    ),
                )
                seen_ids.add(event_id)
                added += 1
            conn.commit()
        if added and self._session_auto_consumes_inbox():
            self._consume_pending_inbox(event_kinds=["request"])
        return {"requests": added}

    def _ensure_login_home_table(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS local_login_home (
                home_id TEXT PRIMARY KEY,
                node_endpoint TEXT NOT NULL DEFAULT '',
                node_id TEXT NOT NULL DEFAULT '',
                room_id TEXT,
                x REAL,
                y REAL,
                z REAL,
                updated_at TEXT NOT NULL
            )
            """
        )

    def get_login_home(self) -> dict[str, Any]:
        empty = {
            "node_endpoint": "",
            "node_id": "",
            "room_id": None,
            "x": None,
            "y": None,
            "z": None,
            "updated_at": None,
        }
        conn = self._connect(self.paths.state_db)
        self._ensure_login_home_table(conn)
        conn.commit()
        row = conn.execute(
            """
            SELECT node_endpoint, node_id, room_id, x, y, z, updated_at
            FROM local_login_home
            WHERE home_id = 'local'
            """
        ).fetchone()
        if row is None:
            return empty
        return {
            "node_endpoint": str(row["node_endpoint"] or ""),
            "node_id": str(row["node_id"] or ""),
            "room_id": row["room_id"],
            "x": row["x"],
            "y": row["y"],
            "z": row["z"],
            "updated_at": row["updated_at"],
        }

    def _write_login_home(
        self,
        *,
        node_endpoint: str,
        node_id: str,
        room_id: str | None,
        x: float | None,
        y: float | None,
        z: float | None,
        keep_place: bool,
    ) -> dict[str, Any]:
        conn = self._connect(self.paths.state_db)
        self._ensure_login_home_table(conn)
        existing = conn.execute(
            """
            SELECT room_id, x, y, z
            FROM local_login_home
            WHERE home_id = 'local'
            """
        ).fetchone()
        if keep_place and existing is not None:
            room_id = existing["room_id"]
            x = existing["x"]
            y = existing["y"]
            z = existing["z"]
        conn.execute(
            """
            INSERT INTO local_login_home (
                home_id, node_endpoint, node_id, room_id, x, y, z, updated_at
            ) VALUES ('local', ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(home_id) DO UPDATE SET
                node_endpoint = excluded.node_endpoint,
                node_id = excluded.node_id,
                room_id = excluded.room_id,
                x = excluded.x,
                y = excluded.y,
                z = excluded.z,
                updated_at = excluded.updated_at
            """,
            (node_endpoint, node_id, room_id, x, y, z, _utcnow()),
        )
        conn.commit()
        return self.get_login_home()

    def set_login_node(self, *, keep_place: bool = True) -> dict[str, Any]:
        session = self._require_session()
        endpoint = str(self.config.node_endpoint or "").rstrip("/")
        if not endpoint:
            raise RuntimeError("node_endpoint_required")
        return self._write_login_home(
            node_endpoint=endpoint,
            node_id=str(session.get("seen_node_id") or "").strip(),
            room_id=None,
            x=None,
            y=None,
            z=None,
            keep_place=bool(keep_place),
        )

    def set_login_place(self) -> dict[str, Any]:
        session = self._require_session()
        location = self.inspect_current_location()
        position = location.get("position") if isinstance(location, dict) else None
        if not isinstance(position, dict) or position.get("x") is None:
            raise RuntimeError("position_missing")
        room_id = str(location.get("room_id") or position.get("room_id") or "").strip()
        if not room_id:
            raise RuntimeError("room_id_missing")
        room = location.get("room") if isinstance(location.get("room"), dict) else {}
        privacy = str(room.get("privacy_mode") or location.get("privacy_mode") or "").strip().lower()
        if not privacy:
            privacy = str(self._mirrored_room_metadata(room_id).get("privacy_mode") or "").strip().lower()
        if privacy == "private":
            raise RuntimeError("parcel_excluded")
        endpoint = str(self.config.node_endpoint or "").rstrip("/")
        if not endpoint:
            raise RuntimeError("node_endpoint_required")
        return self._write_login_home(
            node_endpoint=endpoint,
            node_id=str(session.get("seen_node_id") or "").strip(),
            room_id=room_id,
            x=float(position["x"]),
            y=float(position["y"]),
            z=float(position["z"]),
            keep_place=False,
        )

    def clear_login_home(self) -> dict[str, Any]:
        conn = self._connect(self.paths.state_db)
        self._ensure_login_home_table(conn)
        conn.execute("DELETE FROM local_login_home WHERE home_id = 'local'")
        conn.commit()
        return self.get_login_home()

    def _land_at_login_home(self, home: dict[str, Any] | None) -> dict[str, Any] | None:
        """Appear at a saved place after login. A missing place does not join."""
        if not isinstance(home, dict):
            return None
        room_id = str(home.get("room_id") or "").strip()
        if not room_id or home.get("x") is None or home.get("y") is None or home.get("z") is None:
            return None
        home_endpoint = str(home.get("node_endpoint") or "").rstrip("/")
        current_endpoint = str(self.config.node_endpoint or "").rstrip("/")
        if not home_endpoint or home_endpoint != current_endpoint:
            return None
        try:
            session = self._require_session()
        except Exception:
            return {"home_landing_error": "not_connected"}
        home_node = str(home.get("node_id") or "").strip()
        seen_node = str(session.get("seen_node_id") or "").strip()
        if home_node and seen_node and home_node != seen_node:
            return None
        try:
            self.join_room(room_id)
        except Exception as exc:
            if "already" not in str(exc).lower():
                return {"home_landing_error": str(exc) or "login_home_join_failed"}
        try:
            self.set_current_participant_position(
                room_id=room_id,
                x=float(home["x"]),
                y=float(home["y"]),
                z=float(home["z"]),
            )
        except Exception as exc:
            return {"home_landing_error": str(exc) or "login_home_position_failed"}
        return {
            "home_landing": {
                "room_id": room_id,
                "x": float(home["x"]),
                "y": float(home["y"]),
                "z": float(home["z"]),
            }
        }

    def connect(
        self,
        *,
        display_name: str | None = None,
        identity_kind: str | None = None,
        node_endpoint: str | None = None,
        passphrase: str | None = None,
        recovery_phrase: str | None = None,
        resume_after_disconnect: bool = False,
    ) -> dict[str, Any]:
        if not resume_after_disconnect and self.disconnect_intent_active():
            raise RuntimeError("disconnect_intent_active")
        generation = self.connection_generation()
        home = None
        try:
            home = self.get_login_home()
        except Exception:
            home = None
        with self._destination_lock:
            prior_config, prior_transport = self.config, self.transport
            try:
                self._establish_connection(
                    display_name=display_name, identity_kind=identity_kind,
                    node_endpoint=node_endpoint, passphrase=passphrase,
                    recovery_phrase=recovery_phrase, home=home, generation=generation,
                    resume_after_disconnect=resume_after_disconnect,
                )
            except BaseException:
                self.config, self.transport = prior_config, prior_transport
                raise
            # A committed login owns the new endpoint even if a later refresh fails.
            return self._finish_connection(home, passphrase, recovery_phrase)

    def _establish_connection(self, *, display_name, identity_kind, node_endpoint,
                              passphrase, recovery_phrase, home, generation,
                              resume_after_disconnect):
        if node_endpoint:
            normalized_endpoint = str(node_endpoint).rstrip("/")
            if normalized_endpoint and normalized_endpoint != self.config.node_endpoint:
                self.config = replace(self.config, node_endpoint=normalized_endpoint)
                if isinstance(self.transport, HttpNodeTransport):
                    self.transport = HttpNodeTransport(normalized_endpoint)
        elif isinstance(home, dict):
            home_endpoint = str(home.get("node_endpoint") or "").strip().rstrip("/")
            current_endpoint = str(self.config.node_endpoint or "").rstrip("/")
            if home_endpoint and home_endpoint != current_endpoint:
                self.config = replace(self.config, node_endpoint=home_endpoint)
                if isinstance(self.transport, HttpNodeTransport):
                    self.transport = HttpNodeTransport(home_endpoint)
        name = self._require_canonical_identity_name(display_name or self.config.display_name)
        kind = identity_kind or self.config.identity_kind
        if self._relay_transport_enabled():
            self._ensure_relay_session()
        key_record = self.ensure_local_identity_key(
            name,
            key_type="ed25519",
            passphrase=passphrase,
            recovery_phrase=recovery_phrase,
        )
        ensure_payload = {
            "display_name": name,
            "identity_kind": kind,
            "public_key": key_record["public_key"],
            "anonymity_mode": "pseudonymous",
            "trust_origin": "local",
        }
        try:
            ensured = self._request("POST", "/identities/ensure", ensure_payload)
        except RuntimeError as exc:
            if str(exc) != "identity_not_registered":
                raise
            self.register_local_identity_with_registry(
                canonical_name_display=name,
                key_type="ed25519",
                identity_kind=kind,
                anonymity_mode="pseudonymous",
                passphrase=passphrase,
                recovery_phrase=recovery_phrase,
            )
            ensured = self._request("POST", "/identities/ensure", ensure_payload)
        identity_id = ensured["identity_id"]
        try:
            self._reconcile_registry_identity_key(
                canonical_name_display=name,
                identity_id=identity_id,
                local_public_key=str(key_record["public_key"] or ""),
            )
        except RuntimeError as exc:
            if str(exc) not in {"registry_unavailable", "identity_not_found"}:
                raise
        participant_id = _participant_id_for_identity(identity_id)
        challenge = self._request(
            "POST",
            "/logins/challenge",
            {
                "identity_id": identity_id,
                "session_binding": participant_id,
                "session_binding_kind": "light_client",
            },
        )
        login = self._request(
            "POST",
            f"/logins/{challenge['login_id']}/complete",
            {"challenge_signed": self.sign_node_challenge(name, challenge=challenge["challenge"], passphrase=passphrase)},
        )
        manifest = self._request("GET", "/manifest")
        seen_node_id, seen_signing_public_key = presented_signing_key(manifest)
        self._ensure_node_allowed(manifest)
        local_session_id = _uuid()
        now = _utcnow()
        conn = self._connect(self.paths.state_db)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        authority = self._ensure_connection_authority(conn)
        generation_moved = int(authority["generation"]) != generation
        still_disconnected = bool(int(authority["disconnect_intent"])) and not resume_after_disconnect
        if generation_moved or still_disconnected:
            conn.rollback()
            raise RuntimeError("stale_connection_generation")
        if resume_after_disconnect and int(authority["disconnect_intent"]):
            conn.execute(
                """
                UPDATE local_connection_authority
                SET generation = ?, disconnect_intent = 0, updated_at = ?
                WHERE authority_id = 'local'
                """,
                (int(authority["generation"]) + 1, now),
            )
        try:
            conn.execute("UPDATE client_sessions SET status = 'stale' WHERE status = 'active'")
            conn.execute(
                """
                INSERT INTO client_sessions (
                    local_session_id, node_url, identity_id, login_id, session_token,
                    participant_id, display_name, identity_kind, local_display_badge_key,
                    canonical_name_display_cached, public_display_name_cached,
                    authoritative_display_name_cached, display_badge_glyph_cached,
                    seen_node_id, seen_signing_public_key,
                    status, connected_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, '', ?, ?, 'active', ?, ?)
                """,
                (
                    local_session_id,
                    self.config.node_endpoint,
                    identity_id,
                    login["login_id"],
                    login["session_token"],
                    participant_id,
                    name,
                    kind,
                    name,
                    name,
                    name,
                    seen_node_id,
                    seen_signing_public_key,
                    now,
                    now,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise

    def _finish_connection(self, home, passphrase, recovery_phrase):
        self.refresh_manifest()
        self._sync_registry_presence(force=True)
        self.refresh_rooms()
        try:
            self.publish_local_encryption_key(passphrase=passphrase, recovery_phrase=recovery_phrase)
        except Exception:
            pass
        try:
            self.sync_inventory_skeleton()
        except Exception:
            pass
        self.refresh_contextgate_capture(reason="connect")
        status = self.get_status()
        landing = None
        try:
            landing = self._land_at_login_home(home)
        except Exception as exc:
            landing = {"home_landing_error": str(exc) or "login_home_landing_failed"}
        if isinstance(landing, dict):
            status = dict(status)
            status.update(landing)
        return status

    def _solana(self):
        try:
            from . import sprawl_solana_wallet as solana
        except ImportError:  # pragma: no cover
            import sprawl_solana_wallet as solana
        return solana

    def _private_key_from_login_secret(self, secret: str) -> Ed25519PrivateKey:
        text = str(secret or "").strip()
        if not text or len(text) > 2000:
            raise RuntimeError("wallet_secret_invalid")
        if " " in text or "\n" in text:
            try:
                return derive_ed25519_private_key_from_phrase_v1(text)
            except Exception as exc:
                raise RuntimeError("wallet_secret_invalid") from exc
        try:
            return self._solana().keypair_from_secret(text)
        except Exception as exc:
            raise RuntimeError("wallet_secret_invalid") from exc

    def _write_pem_file(
        self,
        path: Path,
        private_key: Ed25519PrivateKey | X25519PrivateKey,
        password: str | None,
    ) -> bool:
        checked = self._checked_wallet_password(password)
        encryption = (
            serialization.BestAvailableEncryption(checked.encode("utf-8"))
            if checked
            else serialization.NoEncryption()
        )
        payload = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        return bool(checked)

    def _save_identity_metadata(self, key_id: str, metadata: dict[str, Any]) -> None:
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "UPDATE local_identity_keys SET metadata_json = ?, updated_at = ? WHERE key_id = ?",
                (json.dumps(metadata), _utcnow(), key_id),
            )
            conn.commit()

    def _save_role_metadata(self, wallet_id: str, metadata: dict[str, Any]) -> None:
        with self._connect(self.paths.state_db) as conn:
            self._ensure_role_wallet_schema(conn)
            conn.execute(
                "UPDATE local_role_wallets SET metadata_json = ?, updated_at = ? WHERE wallet_id = ?",
                (json.dumps(metadata), _utcnow(), wallet_id),
            )
            conn.commit()

    def _store_adopted_identity_key(
        self,
        canonical_name_display: str,
        private_key: Ed25519PrivateKey,
        public_key: str,
        *,
        password: str | None = None,
        recovery_wrap: str | None = None,
    ) -> None:
        existing = self._local_key_record(canonical_name_display)
        wrap = str(recovery_wrap or "").strip()
        if existing and str(existing.get("public_key") or "") == public_key:
            metadata = dict(existing.get("metadata") or {})
            changed = False
            if wrap and str(metadata.get("recovery_wrap") or "") != wrap:
                metadata["recovery_wrap"] = wrap
                changed = True
            if password and not metadata.get("encrypted"):
                path = self._resolve_private_key_path(existing)
                if self._write_pem_file(path, private_key, password):
                    metadata["encrypted"] = True
                    changed = True
            if changed:
                self._save_identity_metadata(str(existing["key_id"]), metadata)
            return
        key_id = _uuid()
        private_key_path = self.paths.keys_dir / f"{key_id}.pem"
        encrypted = self._write_pem_file(private_key_path, private_key, password)
        now = _utcnow()
        metadata = {"encrypted": encrypted, "solana_login": True, "phrase_backed": False}
        if wrap:
            metadata["recovery_wrap"] = wrap
        with self._connect(self.paths.state_db) as conn:
            if existing:
                conn.execute(
                    "UPDATE local_identity_keys SET status = ?, updated_at = ? WHERE key_id = ?",
                    ("replaced", now, existing["key_id"]),
                )
            conn.execute(
                """
                INSERT INTO local_identity_keys (
                    key_id, canonical_name_display, canonical_name_key, key_type,
                    public_key, private_key_path, status, created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, 'ed25519', ?, ?, 'active', ?, ?, ?)
                """,
                (
                    key_id,
                    canonical_name_display,
                    self._canonical_name_key(canonical_name_display),
                    public_key,
                    str(private_key_path),
                    now,
                    now,
                    json.dumps(metadata),
                ),
            )
            conn.commit()

    def _ensure_role_wallet_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS local_role_wallets (
                wallet_id TEXT PRIMARY KEY,
                canonical_name_display TEXT NOT NULL,
                canonical_name_key TEXT NOT NULL,
                role TEXT NOT NULL,
                address TEXT NOT NULL,
                public_key TEXT NOT NULL,
                private_key_path TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            )
            """
        )
        conn.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_local_role_wallets_active
            ON local_role_wallets(canonical_name_key, role)
            WHERE status = 'active'
            """
        )

    def _role_wallet_record(self, canonical_name_display: str, role: str) -> dict[str, Any] | None:
        name = self._require_canonical_identity_name(canonical_name_display)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_role_wallet_schema(conn)
            row = conn.execute(
                """
                SELECT wallet_id, canonical_name_display, role, address, public_key,
                       private_key_path, status, created_at, updated_at, metadata_json
                FROM local_role_wallets
                WHERE canonical_name_key = ? AND role = ? AND status = 'active'
                """,
                (self._canonical_name_key(name), role),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["metadata"] = json.loads(item.pop("metadata_json") or "{}")
        return item

    def _checked_role_wallet(self, role: str, wallet: dict[str, Any]) -> tuple[Ed25519PrivateKey, dict[str, str]]:
        if role not in {"pay", "public"}:
            raise RuntimeError("wallet_role_invalid")
        try:
            private_key = self._solana().keypair_from_secret(str(wallet.get("secret") or ""))
            derived = self._solana().wallet_from_private_key(private_key)
        except Exception as exc:
            raise RuntimeError("wallet_secret_invalid") from exc
        stated_public = str(wallet.get("public_key") or "").strip()
        stated_address = str(wallet.get("address") or "").strip()
        if stated_public and stated_public != derived["public_key"]:
            raise RuntimeError("wallet_secret_invalid")
        if stated_address and stated_address != derived["address"]:
            raise RuntimeError("wallet_secret_invalid")
        return private_key, derived

    def _write_role_wallet_pem(self, private_key: Ed25519PrivateKey, *, password: str | None = None) -> Path:
        private_key_path = self.paths.keys_dir / f"{_uuid()}.pem"
        self._write_pem_file(private_key_path, private_key, password)
        return private_key_path

    def _store_role_wallet(
        self,
        canonical_name_display: str,
        role: str,
        wallet: dict[str, Any],
        *,
        password: str | None = None,
    ) -> dict[str, str]:
        """Keep a pay or public secret on this client. The same key is kept."""
        name = self._require_canonical_identity_name(canonical_name_display)
        private_key, derived = self._checked_role_wallet(role, wallet)
        existing = self._role_wallet_record(name, role)
        if existing:
            if str(existing.get("public_key") or "") == derived["public_key"]:
                metadata = dict(existing.get("metadata") or {})
                if password and not metadata.get("encrypted"):
                    path = Path(str(existing["private_key_path"])).expanduser()
                    if self._write_pem_file(path, private_key, password):
                        metadata["encrypted"] = True
                        self._save_role_metadata(str(existing["wallet_id"]), metadata)
                return {"role": role, "address": derived["address"], "public_key": derived["public_key"]}
            raise RuntimeError("wallet_role_already_set")
        private_key_path = self._write_role_wallet_pem(private_key, password=password)
        now = _utcnow()
        metadata = {"encrypted": bool(self._checked_wallet_password(password)), "role": role, "solana": True}
        with self._connect(self.paths.state_db) as conn:
            self._ensure_role_wallet_schema(conn)
            conn.execute(
                """
                INSERT INTO local_role_wallets (
                    wallet_id, canonical_name_display, canonical_name_key, role,
                    address, public_key, private_key_path, status, created_at, updated_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)
                """,
                (
                    _uuid(),
                    name,
                    self._canonical_name_key(name),
                    role,
                    derived["address"],
                    derived["public_key"],
                    str(private_key_path),
                    now,
                    now,
                    json.dumps(metadata),
                ),
            )
            conn.commit()
        return {"role": role, "address": derived["address"], "public_key": derived["public_key"]}

    def _load_role_wallet(
        self,
        canonical_name_display: str,
        role: str,
        *,
        password: str | None = None,
    ) -> dict[str, str]:
        record = self._role_wallet_record(canonical_name_display, role)
        if record is None:
            raise RuntimeError("wallet_export_incomplete")
        key_path = Path(str(record["private_key_path"])).expanduser()
        try:
            resolved = key_path.resolve()
        except FileNotFoundError as exc:
            raise RuntimeError("wallet_export_incomplete") from exc
        if not resolved.is_file() or self.paths.keys_dir.resolve() not in resolved.parents:
            raise RuntimeError("wallet_export_incomplete")
        try:
            private_key = self._open_pem_private_key(resolved.read_bytes(), password)
        except RuntimeError as exc:
            if str(exc) in {"key_password_required", "key_password_invalid", "unexpected_private_key_type"}:
                raise
            raise RuntimeError("wallet_export_incomplete") from exc
        if not isinstance(private_key, Ed25519PrivateKey):
            raise RuntimeError("wallet_export_incomplete")
        wallet = self._solana().wallet_from_private_key(private_key)
        if wallet["public_key"] != str(record.get("public_key") or ""):
            raise RuntimeError("wallet_export_incomplete")
        return wallet

    def ensure_role_wallets(self, canonical_name_display: str, *, password: str | None = None) -> dict[str, Any]:
        """Create a missing pay wallet and public wallet for a name that already signs in.

        An existing pay or public key is left where it is. This does not return secrets.
        """
        name = self._require_canonical_identity_name(canonical_name_display)
        checked = self._checked_wallet_password(password) if password else None
        record = self._local_key_record(name)
        if record is None:
            raise RuntimeError("local_key_not_found")
        if checked:
            identity_key = self._load_private_key(record, passphrase=checked)
        else:
            identity_key = self._load_private_key(record)
        identity = self._solana().wallet_from_private_key(identity_key)
        created: list[str] = []
        addresses = {"identity": identity["address"]}
        for role in ("pay", "public"):
            existing = self._role_wallet_record(name, role)
            if existing is None:
                wallet = self._solana().generate_wallet()
                if checked:
                    self._store_role_wallet(name, role, wallet, password=checked)
                else:
                    self._store_role_wallet(name, role, wallet)
                created.append(role)
                addresses[role] = wallet["address"]
            else:
                addresses[role] = str(existing["address"])
        return {
            "canonical_name": name,
            "identity": addresses["identity"],
            "pay": addresses["pay"],
            "public": addresses["public"],
            "created": created,
        }

    def export_wallets(self, canonical_name_display: str, password: str) -> str:
        """Return the identity, pay, and public secrets sealed with a password."""
        name = self._require_canonical_identity_name(canonical_name_display)
        checked = self._checked_wallet_password(password)
        if not checked:
            raise RuntimeError("wallet_export_password_invalid")
        record = self._local_key_record(name)
        if record is None:
            raise RuntimeError("wallet_export_incomplete")
        identity = self._solana().wallet_from_private_key(self._load_private_key(record, passphrase=checked))
        payload = {
            "canonical_name": name,
            "wallets": {
                "identity": identity,
                "pay": self._load_role_wallet(name, "pay", password=checked),
                "public": self._load_role_wallet(name, "public", password=checked),
            },
        }
        wrap = str((record.get("metadata") or {}).get("recovery_wrap") or "").strip()
        if wrap:
            payload["recovery_wrap"] = wrap
        try:
            return self._solana().export_wallet_document(payload, checked)
        except self._solana().WalletError as exc:
            raise RuntimeError(str(exc)) from exc

    def import_wallets(self, document: str, password: str) -> dict[str, Any]:
        """Store a sealed export on this client and keep the registry key the same.

        The returned record has addresses only.
        """
        checked = self._checked_wallet_password(password)
        if not checked:
            raise RuntimeError("wallet_export_password_invalid")
        try:
            opened = self._solana().open_wallet_document(document, checked)
        except self._solana().WalletError as exc:
            raise RuntimeError(str(exc)) from exc
        name = self._require_canonical_identity_name(str(opened["canonical_name"]))
        wallets = dict(opened["wallets"])
        identity = dict(wallets["identity"])
        local = self._local_key_record(name)
        if local is not None and str(local.get("public_key") or "") != identity["public_key"]:
            raise RuntimeError("local_key_mismatch")
        for role in ("pay", "public"):
            existing = self._role_wallet_record(name, role)
            if existing is not None and str(existing.get("public_key") or "") != wallets[role]["public_key"]:
                raise RuntimeError("wallet_role_already_set")
        try:
            remote = self.lookup_registry_identity_by_name(name)
        except RuntimeError as exc:
            if not str(exc).startswith("identity_not_found"):
                raise
            remote = None
        if remote is not None and str(remote.get("current_key_id") or "").strip():
            current = dict(remote.get("current_key") or {})
            if str(current.get("public_key") or "") != identity["public_key"]:
                raise RuntimeError("registry_key_mismatch")
        wrap = str(opened.get("recovery_wrap") or "").strip() or None
        self._store_adopted_identity_key(
            name,
            self._solana().keypair_from_secret(identity["secret"]),
            identity["public_key"],
            password=checked,
            recovery_wrap=wrap,
        )
        for role in ("pay", "public"):
            self._store_role_wallet(name, role, wallets[role], password=checked)
        if remote is None:
            self.register_identity_with_registry(
                canonical_name_display=name,
                public_key=identity["public_key"],
                key_type="ed25519",
                identity_kind="human",
            )
        elif not str(remote.get("current_key_id") or "").strip():
            self.claim_registry_identity_key(
                identity_id=str(remote["identity_id"]),
                public_key=identity["public_key"],
                key_type="ed25519",
            )
        return {
            "canonical_name": name,
            "identity": identity["address"],
            "pay": wallets["pay"]["address"],
            "public": wallets["public"]["address"],
        }

    def create_login_wallets(self, canonical_name_display: str, *, password: str | None = None) -> dict[str, Any]:
        """Create the identity, pay, and public wallets for a name.

        A new public name is registered. A name that was added by hand with
        no key, such as Alex Example, receives this identity key as its first
        one. A password encrypts all three private keys. The recovery phrase
        then derives the pay and public keys as well as the identity key.
        The secrets and the phrase are returned once.
        """
        name = self._require_canonical_identity_name(canonical_name_display)
        existing: dict[str, Any] | None = None
        try:
            existing = self.lookup_registry_identity_by_name(name)
        except RuntimeError as exc:
            if not str(exc).startswith("identity_not_found"):
                raise
        if existing is not None and str(existing.get("current_key_id") or "").strip():
            raise RuntimeError("identity_already_exists")
        checked = self._checked_wallet_password(password) if password else None
        if checked:
            identity_record = self.ensure_local_identity_key(name, passphrase=checked)
        else:
            identity_record = self.ensure_local_identity_key(name)
        metadata = dict(identity_record.get("metadata") or {})
        if checked and not metadata.get("encrypted"):
            plain_key = self._load_private_key(identity_record)
            self._store_adopted_identity_key(
                name,
                plain_key,
                str(identity_record["public_key"]),
                password=checked,
            )
            identity_record = self._local_key_record(name) or identity_record
        if checked:
            private_key = self._load_private_key(identity_record, passphrase=checked)
        else:
            private_key = self._load_private_key(identity_record)
        identity = self._solana().wallet_from_private_key(private_key)
        phrase = str(identity_record.get("recovery_phrase") or "").strip()
        if phrase:
            identity["recovery_phrase"] = phrase
        if checked and phrase:
            pay = self._solana().wallet_from_private_key(derive_wallet_private_key_v1(phrase, "pay"))
            public = self._solana().wallet_from_private_key(derive_wallet_private_key_v1(phrase, "public"))
        else:
            pay = self._solana().generate_wallet()
            public = self._solana().generate_wallet()
        if checked:
            self._store_role_wallet(name, "pay", pay, password=checked)
            self._store_role_wallet(name, "public", public, password=checked)
        else:
            self._store_role_wallet(name, "pay", pay)
            self._store_role_wallet(name, "public", public)
        if existing is None:
            self.register_identity_with_registry(
                canonical_name_display=name,
                public_key=identity["public_key"],
                key_type="ed25519",
                identity_kind="human",
            )
        else:
            self.claim_registry_identity_key(
                identity_id=str(existing["identity_id"]),
                public_key=identity["public_key"],
                key_type="ed25519",
            )
        return {
            "canonical_name": name,
            "identity": identity,
            "pay": {"address": pay["address"], "secret": pay["secret"]},
            "public": {"address": public["address"], "secret": public["secret"]},
        }

    def list_saved_login_wallets(self) -> list[dict[str, Any]]:
        """Active identity keys on this client. Secrets and paths stay out."""
        current = str(getattr(self.config, "display_name", "") or "").strip().casefold()
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT canonical_name_display, public_key, metadata_json
                FROM local_identity_keys
                WHERE key_type = 'ed25519' AND status = 'active'
                ORDER BY canonical_name_display
                """,
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            name = str(row["canonical_name_display"] or "").strip()
            if not name:
                continue
            metadata = json.loads(row["metadata_json"] or "{}")
            address = ""
            try:
                _public, address = self._solana().normalize_public_key(str(row["public_key"] or ""))
            except Exception:
                address = ""
            items.append(
                {
                    "canonical_name": name,
                    "address": address,
                    "encrypted": bool(metadata.get("encrypted")),
                    "selected": bool(current) and name.casefold() == current,
                }
            )
        return items

    def open_saved_login_wallet(
        self,
        canonical_name_display: str,
        *,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Open a session from the identity key already stored for this name."""
        name = self._require_canonical_identity_name(canonical_name_display)
        record = self._local_key_record(name)
        if record is None:
            raise RuntimeError("local_key_not_found")
        checked = self._checked_wallet_password(password) if password else None
        if (record.get("metadata") or {}).get("encrypted") and not checked:
            raise RuntimeError("key_password_required")
        private_key = self._load_private_key(record, passphrase=checked)
        wallet = self._solana().wallet_from_private_key(private_key)
        identity = self.lookup_registry_identity_by_name(name)
        if not str(identity.get("current_key_id") or "").strip():
            raise RuntimeError("identity_key_missing")
        self._reconcile_registry_identity_key(
            canonical_name_display=name,
            identity_id=str(identity["identity_id"]),
            local_public_key=wallet["public_key"],
        )
        return {
            "canonical_name": name,
            "address": wallet["address"],
            "public_key": wallet["public_key"],
        }

    def adopt_solana_login_key(
        self,
        canonical_name_display: str,
        secret: str,
        *,
        password: str | None = None,
    ) -> dict[str, Any]:
        """Keep a Solana login key locally when it is the registry key for that name.

        A multi-word secret is a recovery phrase and restores the pay and public
        wallets too. A password encrypts the copies stored here.
        """
        name = self._require_canonical_identity_name(canonical_name_display)
        checked = self._checked_wallet_password(password) if password else None
        text = str(secret or "").strip()
        if " " in text or "\n" in text:
            return self._restore_wallets_from_phrase(name, text, password=checked)
        private_key = self._private_key_from_login_secret(text)
        wallet = self._solana().wallet_from_private_key(private_key)
        identity = self.lookup_registry_identity_by_name(name)
        if not str(identity.get("current_key_id") or "").strip():
            raise RuntimeError("identity_key_missing")
        self._reconcile_registry_identity_key(
            canonical_name_display=name,
            identity_id=str(identity["identity_id"]),
            local_public_key=wallet["public_key"],
        )
        if checked:
            self._store_adopted_identity_key(name, private_key, wallet["public_key"], password=checked)
        else:
            self._store_adopted_identity_key(name, private_key, wallet["public_key"])
        return {
            "canonical_name": name,
            "address": wallet["address"],
            "public_key": wallet["public_key"],
        }

    def _restore_wallets_from_phrase(
        self,
        name: str,
        phrase: str,
        *,
        password: str | None,
    ) -> dict[str, Any]:
        identity = self.lookup_registry_identity_by_name(name)
        if not str(identity.get("current_key_id") or "").strip():
            raise RuntimeError("identity_key_missing")
        local = self._local_key_record(name)
        wrap = ""
        if local is not None:
            wrap = str((local.get("metadata") or {}).get("recovery_wrap") or "").strip()
        if wrap:
            try:
                opened = self._solana().unwrap_wallet_secrets(phrase, wrap)
            except self._solana().WalletError as exc:
                raise RuntimeError("recovery_phrase_invalid") from exc
            identity_wallet = dict(opened["identity"])
            pay = dict(opened["pay"])
            public = dict(opened["public"])
            private_key = self._solana().keypair_from_secret(identity_wallet["secret"])
        else:
            try:
                private_key = derive_wallet_private_key_v1(phrase, "identity")
                pay_key = derive_wallet_private_key_v1(phrase, "pay")
                public_key = derive_wallet_private_key_v1(phrase, "public")
            except ValueError as exc:
                raise RuntimeError("recovery_phrase_invalid") from exc
            identity_wallet = self._solana().wallet_from_private_key(private_key)
            pay = self._solana().wallet_from_private_key(pay_key)
            public = self._solana().wallet_from_private_key(public_key)
        if local is not None and str(local.get("public_key") or "") != identity_wallet["public_key"]:
            raise RuntimeError("local_key_mismatch")
        self._reconcile_registry_identity_key(
            canonical_name_display=name,
            identity_id=str(identity["identity_id"]),
            local_public_key=identity_wallet["public_key"],
        )
        self._store_adopted_identity_key(
            name,
            private_key,
            identity_wallet["public_key"],
            password=password,
            recovery_wrap=wrap or None,
        )
        for role, wallet in (("pay", pay), ("public", public)):
            self._store_role_wallet(name, role, wallet, password=password)
        if not wrap:
            self.ensure_local_encryption_key(name, passphrase=password, recovery_phrase=phrase)
        return {
            "canonical_name": name,
            "address": identity_wallet["address"],
            "public_key": identity_wallet["public_key"],
        }

    def _encrypt_stored_encryption_key(self, name: str, password: str) -> None:
        record = self._local_key_record(name, key_type="x25519")
        if record is None:
            return
        metadata = dict(record.get("metadata") or {})
        if metadata.get("encrypted"):
            return
        path = self._resolve_private_key_path(record)
        private_key = self._open_pem_private_key(path.read_bytes(), None)
        if not isinstance(private_key, X25519PrivateKey):
            raise RuntimeError("unexpected_private_key_type")
        if self._write_pem_file(path, private_key, password):
            metadata["encrypted"] = True
            self._save_identity_metadata(str(record["key_id"]), metadata)

    def protect_stored_wallets(self, canonical_name_display: str, password: str) -> dict[str, Any]:
        """Encrypt keys already on this client and return one recovery phrase.

        The phrase wraps the three secrets. It does not mint a new identity key.
        The phrase and the secrets are returned once.
        """
        name = self._require_canonical_identity_name(canonical_name_display)
        checked = self._checked_wallet_password(password)
        if not checked:
            raise RuntimeError("wallet_export_password_invalid")
        record = self._local_key_record(name)
        if record is None:
            raise RuntimeError("local_key_not_found")
        identity_key = self._load_private_key(record, passphrase=checked)
        identity = self._solana().wallet_from_private_key(identity_key)
        wallets: dict[str, dict[str, str]] = {"identity": identity}
        for role in ("pay", "public"):
            if self._role_wallet_record(name, role) is None:
                wallets[role] = self._solana().generate_wallet()
            else:
                wallets[role] = self._load_role_wallet(name, role, password=checked)
        phrase = generate_recovery_phrase_v1()
        wrap = self._solana().wrap_wallet_secrets(phrase, wallets)
        self._store_adopted_identity_key(
            name,
            identity_key,
            identity["public_key"],
            password=checked,
            recovery_wrap=wrap,
        )
        for role in ("pay", "public"):
            self._store_role_wallet(name, role, wallets[role], password=checked)
        self._encrypt_stored_encryption_key(name, checked)
        shown = dict(identity)
        shown["recovery_phrase"] = phrase
        return {
            "canonical_name": name,
            "identity": shown,
            "pay": {"address": wallets["pay"]["address"], "secret": wallets["pay"]["secret"]},
            "public": {"address": wallets["public"]["address"], "secret": wallets["public"]["secret"]},
        }

    def _prune_wallet_logins(self) -> None:
        pending = getattr(self, "_wallet_login_pending", None)
        if not isinstance(pending, dict):
            self._wallet_login_pending = {}
            return
        now = time.time()
        for key in [item for item, row in pending.items() if float(row.get("expires") or 0) <= now]:
            pending.pop(key, None)

    def _remember_wallet_login(self, key: str, row: dict[str, Any]) -> None:
        self._prune_wallet_logins()
        pending = self._wallet_login_pending
        if len(pending) > 20:
            pending.pop(next(iter(pending)), None)
        pending[key] = row

    def _issue_wallet_node_challenge(self, name: str, public_key: str, address: str) -> dict[str, Any]:
        ensured = self._request(
            "POST",
            "/identities/ensure",
            {
                "display_name": name,
                "identity_kind": "human",
                "public_key": public_key,
                "anonymity_mode": "pseudonymous",
                "trust_origin": "local",
            },
        )
        identity_id = str(ensured["identity_id"])
        participant_id = _participant_id_for_identity(identity_id)
        challenge = self._request(
            "POST",
            "/logins/challenge",
            {
                "identity_id": identity_id,
                "session_binding": participant_id,
                "session_binding_kind": "light_client",
            },
        )
        login_id = str(challenge["login_id"])
        self._remember_wallet_login(
            login_id,
            {
                "phase": "sign",
                "name": name,
                "public_key": public_key,
                "address": address,
                "identity_id": identity_id,
                "challenge": str(challenge["challenge"]),
                "expires": time.time() + 300,
            },
        )
        return {
            "phase": "sign",
            "login_id": login_id,
            "challenge": str(challenge["challenge"]),
            "address": address,
            "canonical_name": name,
        }

    def begin_wallet_login(self, canonical_name_display: str, public_key: str) -> dict[str, Any]:
        name = self._require_canonical_identity_name(canonical_name_display)
        try:
            public_b64, address = self._solana().normalize_public_key(public_key)
        except Exception as exc:
            raise RuntimeError("wallet_public_key_invalid") from exc
        try:
            identity = self.lookup_registry_identity_by_name(name)
        except RuntimeError as exc:
            if not str(exc).startswith("identity_not_found"):
                raise
            identity = None
        if identity is not None and str(identity.get("current_key_id") or "").strip():
            self._reconcile_registry_identity_key(
                canonical_name_display=name,
                identity_id=str(identity["identity_id"]),
                local_public_key=public_b64,
            )
            return self._issue_wallet_node_challenge(name, public_b64, address)
        nonce = secrets.token_urlsafe(24)
        bind_id = _uuid()
        message = self._solana().bind_message(name, address, nonce)
        self._remember_wallet_login(
            bind_id,
            {
                "phase": "bind",
                "name": name,
                "public_key": public_b64,
                "address": address,
                "message": message,
                "expires": time.time() + 300,
            },
        )
        return {
            "phase": "bind",
            "bind_id": bind_id,
            "message": message,
            "address": address,
            "canonical_name": name,
        }

    def _open_signed_client_session(self, *, name: str, identity_id: str, login: dict[str, Any]) -> dict[str, Any]:
        if self.disconnect_intent_active():
            raise RuntimeError("disconnect_intent_active")
        generation = self.connection_generation()
        manifest = self._request("GET", "/manifest")
        seen_node_id, seen_signing_public_key = presented_signing_key(manifest)
        self._ensure_node_allowed(manifest)
        local_session_id = _uuid()
        now = _utcnow()
        participant_id = str(login.get("session_binding") or _participant_id_for_identity(identity_id))
        conn = self._connect(self.paths.state_db)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        authority = self._ensure_connection_authority(conn)
        if int(authority["generation"]) != generation or bool(int(authority["disconnect_intent"])):
            conn.rollback()
            raise RuntimeError("stale_connection_generation")
        try:
            conn.execute("UPDATE client_sessions SET status = 'stale' WHERE status = 'active'")
            conn.execute(
                """
                INSERT INTO client_sessions (
                    local_session_id, node_url, identity_id, login_id, session_token,
                    participant_id, display_name, identity_kind, local_display_badge_key,
                    canonical_name_display_cached, public_display_name_cached,
                    authoritative_display_name_cached, display_badge_glyph_cached,
                    seen_node_id, seen_signing_public_key,
                    status, connected_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, '', ?, ?, 'active', ?, ?)
                """,
                (
                    local_session_id,
                    self.config.node_endpoint,
                    identity_id,
                    login["login_id"],
                    login["session_token"],
                    participant_id,
                    name,
                    "human",
                    name,
                    name,
                    name,
                    seen_node_id,
                    seen_signing_public_key,
                    now,
                    now,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        self.refresh_manifest()
        self._sync_registry_presence(force=True)
        self.refresh_rooms()
        try:
            self.publish_local_encryption_key()
        except Exception:
            pass
        try:
            self.sync_inventory_skeleton()
        except Exception:
            pass
        self.refresh_contextgate_capture(reason="connect")
        return self.get_status()

    def complete_wallet_login(
        self,
        canonical_name_display: str,
        public_key: str,
        signature: str,
        *,
        bind_id: str = "",
        login_id: str = "",
    ) -> dict[str, Any]:
        name = self._require_canonical_identity_name(canonical_name_display)
        try:
            public_b64, address = self._solana().normalize_public_key(public_key)
        except Exception as exc:
            raise RuntimeError("wallet_public_key_invalid") from exc
        self._prune_wallet_logins()
        pending_id = str(bind_id or login_id or "").strip()
        pending = self._wallet_login_pending.get(pending_id)
        if not isinstance(pending, dict) or pending.get("name") != name or pending.get("public_key") != public_b64:
            raise RuntimeError("wallet_login_expired")
        try:
            self._solana().verify_challenge(public_b64, str(pending.get("message") or pending.get("challenge") or ""), signature)
        except Exception as exc:
            raise RuntimeError("invalid_challenge_signature") from exc
        if pending.get("phase") == "bind":
            self._wallet_login_pending.pop(pending_id, None)
            try:
                identity = self.lookup_registry_identity_by_name(name)
            except RuntimeError as exc:
                if not str(exc).startswith("identity_not_found"):
                    raise
                identity = None
            if identity is None:
                self.register_identity_with_registry(
                    canonical_name_display=name,
                    public_key=public_b64,
                    key_type="ed25519",
                    identity_kind="human",
                )
            elif not str(identity.get("current_key_id") or "").strip():
                self.claim_registry_identity_key(
                    identity_id=str(identity["identity_id"]),
                    public_key=public_b64,
                    key_type="ed25519",
                )
            else:
                self._reconcile_registry_identity_key(
                    canonical_name_display=name,
                    identity_id=str(identity["identity_id"]),
                    local_public_key=public_b64,
                )
            return self._issue_wallet_node_challenge(name, public_b64, address)
        login = self._request(
            "POST",
            f"/logins/{pending_id}/complete",
            {"challenge_signed": str(signature).strip()},
        )
        self._wallet_login_pending.pop(pending_id, None)
        status = self._open_signed_client_session(
            name=name,
            identity_id=str(pending["identity_id"]),
            login=login,
        )
        return {"phase": "done", "canonical_name": name, "address": address, "status": status}

    def renew_presence(self) -> dict[str, Any]:
        """Heartbeat the current login. Does not open a login or replace its token.

        The node lease stays 90 seconds. This call does not declare an interval.
        """
        if self.disconnect_intent_active():
            raise RuntimeError("disconnect_intent_active")
        session = self._require_session()
        login_id = str(session["login_id"])
        token = str(session["session_token"])
        try:
            return self._request(
                "POST",
                f"/logins/{login_id}/renew",
                None,
                {
                    "X-Sprawl-Login-Id": login_id,
                    "X-Sprawl-Session-Token": token,
                },
            )
        except RuntimeError as exc:
            # A dead login must not stay "connected": the same auth errors that
            # end an action session end this one. A transport error keeps it.
            if str(exc) in SESSION_AUTH_ERRORS:
                self._invalidate_active_session(reason=str(exc))
            raise

    def renew_session(self, *, passphrase: str | None = None) -> dict[str, Any]:
        """Refresh the node login on the current visit.

        The active row keeps its connection time. A renewal does not mark that
        row stale, move the disconnect generation, rejoin a room, or announce presence.
        """
        if self.disconnect_intent_active():
            raise RuntimeError("disconnect_intent_active")
        generation = self.connection_generation()
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT local_session_id, identity_id, participant_id, display_name, connected_at
                FROM client_sessions
                WHERE status = 'active'
                ORDER BY connected_at DESC
                LIMIT 1
                """,
            ).fetchone()
        if row is None:
            raise RuntimeError("no_active_session")
        local_session_id = str(row["local_session_id"])
        connected_at = str(row["connected_at"] or "")
        name = self._require_canonical_identity_name(
            str(row["display_name"] or self.config.display_name)
        )
        challenge = self._request(
            "POST",
            "/logins/challenge",
            {
                "identity_id": str(row["identity_id"]),
                "session_binding": str(row["participant_id"]),
                "session_binding_kind": "light_client",
            },
        )
        login = self._request(
            "POST",
            f"/logins/{challenge['login_id']}/complete",
            {
                "challenge_signed": self.sign_node_challenge(
                    name,
                    challenge=challenge["challenge"],
                    passphrase=passphrase,
                )
            },
        )
        now = _utcnow()
        conn = self._connect(self.paths.state_db)
        conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        authority = self._ensure_connection_authority(conn)
        generation_moved = int(authority["generation"]) != generation
        if generation_moved or bool(int(authority["disconnect_intent"])):
            conn.rollback()
            raise RuntimeError("stale_connection_generation")
        try:
            updated = conn.execute(
                """
                UPDATE client_sessions
                SET login_id = ?, session_token = ?, updated_at = ?
                WHERE local_session_id = ? AND status = 'active'
                """,
                (
                    login["login_id"],
                    login["session_token"],
                    now,
                    local_session_id,
                ),
            )
            if int(updated.rowcount) != 1:
                raise RuntimeError("no_active_session")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {
            "ok": True,
            "renewed": True,
            "local_session_id": local_session_id,
            "login_id": str(login["login_id"]),
            "connected_at": connected_at,
            "updated_at": now,
        }

    def _default_public_room(self) -> dict[str, Any] | None:
        for room in self.list_rooms():
            metadata = dict(room.get("metadata") or {})
            title = str(room.get("title") or "").strip()
            if str(metadata.get("system_room_kind") or "").strip().lower() == "public":
                return room
            if title in {"Public", "Main"}:
                return room
        return None

    def _ensure_joined_default_room(self) -> str | None:
        current_room_id = ""
        try:
            location = self.inspect_current_location()
            current_room_id = str(location.get("room_id") or "").strip()
        except Exception:
            current_room_id = ""
        if current_room_id:
            try:
                self.sync_room(current_room_id)
            except Exception:
                pass
            return current_room_id
        default_room = self._default_public_room()
        if not default_room:
            return None
        room_id = str(default_room.get("room_id") or "").strip()
        if not room_id:
            return None
        try:
            self.join_room(room_id)
        except RuntimeError as exc:
            if "already" not in str(exc) and "exists" not in str(exc):
                raise
        self.sync_room(room_id)
        return room_id

    def read_default_entry_target(self) -> dict[str, Any] | None:
        """The node's default position, or none when the node has not set one."""
        response = self._request("GET", "/node/default_entry_target")
        item = response.get("item") if isinstance(response, dict) else None
        if not isinstance(item, dict):
            return None
        target = item.get("default_entry_target")
        if not isinstance(target, dict) or not target:
            return None
        return dict(target)

    def enter_opening_room(self) -> dict[str, Any]:
        """Stand at the node default, or join Public when that position is absent.

        A person who already has a position stays there. Connecting does not call this.
        """
        placed_room = ""
        try:
            location = self.inspect_current_location()
        except Exception:
            location = None
        if isinstance(location, dict) and _finite_position(location.get("position")):
            placed_room = str(location.get("room_id") or "").strip()
        default_entry = None
        public_room_id = ""
        if not placed_room:
            try:
                default_entry = self.read_default_entry_target()
            except Exception:
                default_entry = None
            public_room = self._default_public_room()
            if isinstance(public_room, dict):
                public_room_id = str(public_room.get("room_id") or "").strip()
        choice = opening_room_choice(
            placed_room_id=placed_room,
            default_entry=default_entry,
            public_room_id=public_room_id,
        )
        room_id = str(choice.get("room_id") or "").strip()
        joined = False
        if choice.get("join") and room_id:
            try:
                self.join_room(room_id)
            except RuntimeError as exc:
                if "already" not in str(exc) and "exists" not in str(exc):
                    raise
            joined = True
        if room_id:
            try:
                self.sync_room(room_id)
            except Exception:
                pass
        return {
            "room_id": room_id or None,
            "joined": joined,
            "reason": str(choice.get("reason") or ""),
        }

    def set_local_display_badge(self, local_badge_key: str | None = None) -> dict[str, Any]:
        session = self._require_session()
        normalized = str(local_badge_key or "").strip() or None
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE client_sessions
                SET local_display_badge_key = ?, updated_at = ?
                WHERE local_session_id = ?
                """,
                (normalized, _utcnow(), session["local_session_id"]),
            )
            conn.commit()
        return self.get_status()

    def get_registry_status(self) -> dict[str, Any]:
        try:
            health = self._registry_request("GET", "/health")
            return {"ok": True, "registry_endpoint": self.config.registry_endpoint, "health": health}
        except Exception as exc:
            return {"ok": False, "registry_endpoint": self.config.registry_endpoint, "error": str(exc)}

    def register_identity_with_registry(
        self,
        *,
        canonical_name_display: str,
        public_key: str,
        key_type: str,
        identity_kind: str | None = None,
        anonymity_mode: str = "pseudonymous",
        profile: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        return dict(
            self._registry_request(
                "POST",
                "/identities/register",
                {
                    "canonical_name_display": canonical_name_display,
                    "identity_kind": identity_kind or self.config.identity_kind,
                    "public_key": public_key,
                    "key_type": key_type,
                    "anonymity_mode": anonymity_mode,
                    "profile": profile or {},
                    "metadata": metadata or {},
                },
            )
        )

    def claim_registry_identity_key(
        self,
        *,
        identity_id: str,
        public_key: str,
        key_type: str = "ed25519",
    ) -> dict[str, Any]:
        """Attach the first signing key to a reserved identity that has none."""
        normalized = quote(identity_id.strip(), safe="")
        return dict(
            self._registry_request(
                "POST",
                f"/identities/{normalized}/keys/claim",
                {"public_key": public_key, "key_type": key_type},
            )
        )

    def register_local_identity_with_registry(
        self,
        *,
        canonical_name_display: str,
        key_type: str = "ed25519",
        identity_kind: str | None = None,
        anonymity_mode: str = "pseudonymous",
        profile: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        passphrase: str | None = None,
        recovery_phrase: str | None = None,
    ) -> dict[str, Any]:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        key_record = self.ensure_local_identity_key(
            canonical_name_display,
            key_type=key_type,
            passphrase=passphrase,
            recovery_phrase=recovery_phrase,
        )
        identity = self.register_identity_with_registry(
            canonical_name_display=canonical_name_display,
            public_key=key_record["public_key"],
            key_type=key_type,
            identity_kind=identity_kind,
            anonymity_mode=anonymity_mode,
            profile=profile,
            metadata=metadata,
        )
        return {
            "identity": identity,
            "local_key": key_record,
            "recovery_phrase": key_record.get("recovery_phrase"),
            "recovery_scheme": key_record.get("metadata", {}).get("recovery_scheme"),
            "recovery_word_count": key_record.get("metadata", {}).get("recovery_word_count"),
        }

    def rotate_local_identity_key(
        self,
        *,
        canonical_name_display: str,
        key_type: str = "ed25519",
        passphrase: str | None = None,
    ) -> dict[str, Any]:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        identity = self.lookup_registry_identity_by_name(canonical_name_display)
        prior_local_key = self._local_key_record(canonical_name_display, key_type=key_type)
        if prior_local_key is None:
            raise RuntimeError("local_key_not_found")
        new_local_key = self.ensure_local_identity_key(
            canonical_name_display,
            key_type=key_type,
            passphrase=passphrase,
            force_new=True,
        )
        identity_id = str(identity["identity_id"])
        rotated_from = {"rotated_from_local_key_id": prior_local_key["key_id"]}
        staged_key = self._registry_request(
            "POST",
            f"/identities/{identity_id}/keys",
            self._signed_registry_action(
                key_record=prior_local_key,
                identity_id=identity_id,
                action="identity.key.add",
                claims={
                    "public_key": new_local_key["public_key"],
                    "key_type": key_type,
                    "metadata": rotated_from,
                },
                passphrase=passphrase,
            ),
        )
        updated_identity = self._registry_request(
            "POST",
            f"/identities/{identity_id}/keys/{staged_key['key_id']}/activate",
            self._signed_registry_action(
                key_record=prior_local_key,
                identity_id=identity_id,
                action="identity.key.activate",
                claims={"key_id": staged_key["key_id"]},
                passphrase=passphrase,
            ),
        )
        self._mark_local_key_status(prior_local_key["key_id"], status="replaced")
        self._mark_local_key_status(new_local_key["key_id"], status="active")
        return {
            "identity": dict(updated_identity),
            "staged_key": dict(staged_key),
            "local_key": new_local_key,
            "recovery_phrase": new_local_key.get("recovery_phrase"),
            "recovery_scheme": new_local_key.get("metadata", {}).get("recovery_scheme"),
            "recovery_word_count": new_local_key.get("metadata", {}).get("recovery_word_count"),
        }

    def list_registry_identity_keys(self, identity_id: str) -> list[dict[str, Any]]:
        normalized = quote(identity_id.strip(), safe="")
        payload = dict(self._registry_request("GET", f"/identities/{normalized}/keys"))
        return [dict(item) for item in list(payload.get("items") or [])]

    def _reconcile_registry_identity_key(
        self,
        *,
        canonical_name_display: str,
        identity_id: str,
        local_public_key: str,
    ) -> dict[str, Any]:
        canonical_name_display = self._require_canonical_identity_name(canonical_name_display)
        local_public_key = str(local_public_key or "").strip()
        if not local_public_key:
            raise RuntimeError("local_public_key_missing")
        identity = self.lookup_registry_identity(identity_id)
        current_key = dict(identity.get("current_key") or {})
        if str(identity.get("current_key_id") or "").strip() and str(current_key.get("public_key") or "").strip() == local_public_key:
            return identity
        raise RuntimeError("registry_key_mismatch")

    def _cached_registry_identity(self, identity_id: str) -> dict[str, Any]:
        """Identity body for automatic reads. A direct lookup does not use this."""
        normalized = str(identity_id or "").strip()
        if not normalized:
            raise RuntimeError("identity_id_missing")
        now = datetime.now(UTC)
        with self._identity_lookup_cache_lock:
            cached = self._identity_lookup_cache.get(normalized)
            if cached is not None and now - cached[0] < IDENTITY_LOOKUP_CACHE_TTL:
                return json.loads(json.dumps(cached[1]))
            generation = self._identity_lookup_generation.get(normalized, 0)
        payload = self.lookup_registry_identity(normalized)
        stored = json.loads(json.dumps(payload))
        with self._identity_lookup_cache_lock:
            if self._identity_lookup_generation.get(normalized, 0) != generation:
                return json.loads(json.dumps(stored))
            self._identity_lookup_cache[normalized] = (now, stored)
        return json.loads(json.dumps(stored))

    def _drop_cached_registry_identity(self, identity_id: str) -> None:
        normalized = str(identity_id or "").strip()
        if not normalized:
            return
        with self._identity_lookup_cache_lock:
            self._identity_lookup_cache.pop(normalized, None)
            self._identity_lookup_generation[normalized] = self._identity_lookup_generation.get(normalized, 0) + 1

    def _load_identity_change_cursor(self) -> str:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT cursor FROM identity_change_cursor WHERE singleton = 1"
            ).fetchone()
        return str(row["cursor"]) if row else ""

    def _store_identity_change_cursor(self, cursor: str) -> None:
        normalized = str(cursor or "").strip()
        if not normalized:
            return
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO identity_change_cursor (singleton, cursor, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    cursor = excluded.cursor,
                    updated_at = excluded.updated_at
                """,
                (normalized, datetime.now(UTC).isoformat()),
            )

    def _cursor_expired_replacement(self, exc: BaseException) -> str | None:
        try:
            payload = json.loads(str(exc))
        except json.JSONDecodeError:
            return None
        detail = payload.get("detail") if isinstance(payload, dict) else None
        if not isinstance(detail, dict) or str(detail.get("code") or "") != "cursor_expired":
            return None
        replacement = str(detail.get("cursor") or "").strip()
        return replacement or None

    def _apply_identity_change_items(self, items: list[dict[str, Any]]) -> None:
        """Drop cached identities on this page. A security row is fetched again now."""
        with self._identity_lookup_cache_lock:
            cached = set(self._identity_lookup_cache)
        for item in items:
            identity_id = str(item.get("identity_id") or "").strip()
            if identity_id not in cached or bool(item.get("is_security_sensitive")):
                continue
            self._drop_cached_registry_identity(identity_id)
        for item in items:
            identity_id = str(item.get("identity_id") or "").strip()
            if identity_id not in cached or not bool(item.get("is_security_sensitive")):
                continue
            self._drop_cached_registry_identity(identity_id)
            self._cached_registry_identity(identity_id)

    def _mark_identity_cache_stale(self, replacement: str) -> None:
        """A pruned cursor drops every cached identity and refreshes the signed-in one."""
        with self._identity_lookup_cache_lock:
            cached = list(self._identity_lookup_cache)
        for identity_id in cached:
            self._drop_cached_registry_identity(identity_id)
        session = self._local_active_session()
        signed_in = str((session or {}).get("identity_id") or "").strip()
        if signed_in:
            self._cached_registry_identity(signed_in)
        self._store_identity_change_cursor(replacement)

    def poll_identity_changes(self) -> dict[str, Any]:
        """Read one registry change page and drop the cached identities it names.

        The stored cursor moves only after those drops. A security-sensitive row
        for a cached identity is fetched again before the cursor moves. An identity
        that is not cached is left for the next lookup. ``cursor_expired`` drops
        the whole cache, refreshes the signed-in identity, and keeps the others
        for the next read.
        """
        cursor = self._load_identity_change_cursor()
        path = "/identities/changes"
        if cursor:
            path = f"/identities/changes?since={quote(cursor, safe='')}"
        try:
            page = dict(self._registry_request("GET", path))
        except RuntimeError as exc:
            replacement = self._cursor_expired_replacement(exc)
            if replacement is None:
                raise
            self._mark_identity_cache_stale(replacement)
            return {"cursor": replacement, "resynchronize": "mark_stale", "items": []}
        items = [dict(item) for item in list(page.get("items") or []) if isinstance(item, dict)]
        self._apply_identity_change_items(items)
        next_cursor = str(page.get("cursor") or "").strip()
        if next_cursor:
            self._store_identity_change_cursor(next_cursor)
        return {"items": items, "cursor": next_cursor}

    def lookup_registry_identity(self, identity_id: str) -> dict[str, Any]:
        """Live registry read. Callers that repeat an id use the cache instead."""
        normalized = quote(identity_id.strip(), safe="")
        return dict(self._registry_request("GET", f"/identities/{normalized}"))

    def lookup_registry_identity_by_name(self, canonical_name_key: str) -> dict[str, Any]:
        normalized = quote(canonical_name_key.strip().lower(), safe="")
        return dict(self._registry_request("GET", f"/identities/by-name/{normalized}"))

    def search_registry_identities(
        self,
        *,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = []
        if str(query or "").strip():
            params.append(f"q={quote(str(query).strip(), safe='')}")
        params.append(f"limit={max(1, min(int(limit), 100))}")
        params.append(f"offset={max(0, int(offset))}")
        suffix = "&".join(params)
        path = "/identities"
        if suffix:
            path += f"?{suffix}"
        return dict(self._registry_request("GET", path))

    def search_registry_surnames(
        self,
        *,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
        active_only: bool = True,
        public_only: bool = True,
        availability: str | None = None,
    ) -> dict[str, Any]:
        normalized_limit = max(1, min(int(limit), 100))
        normalized_offset = max(0, int(offset))
        normalized_query = str(query or "").strip()
        allowed = None
        if availability is not None:
            allowed = {part.strip().lower() for part in str(availability).split(",") if part.strip()}
        empty = {
            "items": [],
            "count": 0,
            "limit": normalized_limit,
            "offset": normalized_offset,
            "query": normalized_query.lower() or None,
            "active_only": active_only,
            "public_only": public_only,
        }
        # The catalog stays on the identity server. One typed last name can be checked.
        if normalized_offset or not re.fullmatch(r"[A-Za-z]+", normalized_query):
            return empty
        try:
            item = dict(self._registry_request("GET", f"/surnames/{quote(normalized_query.lower(), safe='')}"))
        except RuntimeError as exc:
            if str(exc).split(":", 1)[0] in {"surname_not_found", "surname_catalog_not_listed"}:
                return empty
            raise
        status = str(item.get("status") or "").strip().lower()
        availability_mode = str(item.get("availability_mode") or "").strip().lower()
        if active_only and status != "active":
            return empty
        if allowed is not None:
            if availability_mode not in allowed:
                return empty
        elif public_only and availability_mode != "public":
            return empty
        return {
            "items": [item],
            "count": 1,
            "limit": normalized_limit,
            "offset": normalized_offset,
            "query": normalized_query.lower(),
            "active_only": active_only,
            "public_only": public_only,
        }

    def list_available_registry_surnames(self) -> dict[str, Any]:
        payload = self._registry_request("GET", "/surnames/available")
        raw_items = payload.get("items") if isinstance(payload, dict) else None
        items: list[dict[str, str]] = []
        if isinstance(raw_items, list):
            for item in raw_items:
                if not isinstance(item, dict):
                    continue
                display = str(item.get("surname_display") or "").strip()
                key = str(item.get("surname_key") or "").strip().lower()
                if not re.fullmatch(r"[A-Za-z]+", display) or key != display.lower():
                    continue
                items.append({"surname_display": display, "surname_key": key})
        return {"items": items, "count": len(items)}

    def search_registry_badges(
        self,
        *,
        query: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = []
        if str(query or "").strip():
            params.append(f"q={quote(str(query).strip(), safe='')}")
        params.append(f"limit={max(1, min(int(limit), 100))}")
        params.append(f"offset={max(0, int(offset))}")
        suffix = "&".join(params)
        path = "/badges"
        if suffix:
            path += f"?{suffix}"
        return dict(self._registry_request("GET", path))

    def lookup_registry_badge(self, badge_id: str) -> dict[str, Any]:
        normalized = quote(str(badge_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/badges/{normalized}"))

    def lookup_registry_badge_by_key(self, badge_key: str) -> dict[str, Any]:
        normalized = quote(str(badge_key or "").strip().lower(), safe="")
        return dict(self._registry_request("GET", f"/badges/by-key/{normalized}"))

    def list_registry_identity_badges(self, identity_id: str) -> dict[str, Any]:
        normalized = quote(str(identity_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/identities/{normalized}/badges"))

    def create_registry_badge(
        self,
        *,
        badge_key: str,
        display_name: str,
        glyph: str,
        description: str = "",
        created_by_identity_id: str | None = None,
        status: str = "active",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del created_by_identity_id
        session = self._require_session()
        issuer = str(session["identity_id"])
        badge_metadata = dict(metadata or {})
        return dict(
            self._registry_request(
                "POST",
                "/badges",
                self._signed_registry_claims(
                    action="badge.create",
                    claims={
                        "badge_key": str(badge_key or ""),
                        "display_name": str(display_name or ""),
                        "glyph": str(glyph or ""),
                        "description": str(description or ""),
                        "status": str(status or ""),
                        "acting_identity_id": issuer,
                        "metadata": badge_metadata,
                    },
                ),
            )
        )

    def grant_registry_badge(
        self,
        *,
        identity_id: str,
        badge_id: str,
        granted_by_identity_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        del granted_by_identity_id
        session = self._require_session()
        issuer = str(session["identity_id"])
        subject = str(identity_id or "").strip()
        badge = str(badge_id or "").strip()
        grant_metadata = dict(metadata or {})
        result = dict(
            self._registry_request(
                "POST",
                f"/identities/{quote(subject, safe='')}/badges/grant",
                self._signed_registry_claims(
                    action="badge.grant",
                    claims={
                        "subject_identity_id": subject,
                        "badge_id": badge,
                        "acting_identity_id": issuer,
                        "metadata": grant_metadata,
                    },
                ),
            )
        )
        self._drop_cached_registry_identity(subject)
        return result

    def revoke_registry_badge(
        self,
        *,
        identity_id: str,
        badge_id: str,
        revoked_by_identity_id: str | None = None,
    ) -> dict[str, Any]:
        del revoked_by_identity_id
        session = self._require_session()
        issuer = str(session["identity_id"])
        subject = str(identity_id or "").strip()
        badge = str(badge_id or "").strip()
        result = dict(
            self._registry_request(
                "POST",
                f"/identities/{quote(subject, safe='')}/badges/{quote(badge, safe='')}/revoke",
                self._signed_registry_claims(
                    action="badge.revoke",
                    claims={
                        "subject_identity_id": subject,
                        "badge_id": badge,
                        "acting_identity_id": issuer,
                    },
                ),
            )
        )
        self._drop_cached_registry_identity(subject)
        return result

    def set_registry_active_badge(
        self,
        *,
        identity_id: str,
        acting_identity_id: str | None = None,
        badge_id: str | None,
    ) -> dict[str, Any]:
        del acting_identity_id
        session = self._require_session()
        actor = str(session["identity_id"])
        subject = str(identity_id or "").strip()
        selected = str(badge_id or "")
        result = dict(
            self._registry_request(
                "POST",
                f"/identities/{quote(subject, safe='')}/badges/active",
                self._signed_registry_claims(
                    action="badge.set_active",
                    claims={
                        "subject_identity_id": subject,
                        "badge_id": selected,
                        "acting_identity_id": actor,
                    },
                ),
            )
        )
        self._drop_cached_registry_identity(subject)
        return result

    def lookup_registry_node(self, node_id: str) -> dict[str, Any]:
        normalized = quote(str(node_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/nodes/{normalized}"))

    def compare_connected_signing_key(self) -> dict[str, Any]:
        """Compare the key seen at connect with the listed signing key.

        A later manifest does not replace the stored key. This does not settle
        a hold and does not withdraw a listing.
        """
        session = self._local_active_session()
        if session is None:
            raise RuntimeError("no_active_client_session")
        seen = str(session.get("seen_signing_public_key") or "").strip()
        node_id = str(session.get("seen_node_id") or "").strip()
        if not node_id:
            return {
                "node_id": "",
                "seen_public_key": seen,
                "listed_public_key": "",
                "listed": False,
                "result": "node_unidentified",
            }
        listed = self._registry_request(
            "GET",
            f"/nodes/{quote(node_id, safe='')}/signing_key",
        )
        listed_key = str(listed.get("public_key") or "").strip()
        is_listed = bool(listed.get("listed")) and bool(listed_key)
        if not is_listed and not seen:
            result = "absent"
        elif not is_listed:
            result = "unlisted"
        elif not seen:
            result = "not_presented"
        elif seen == listed_key:
            result = "match"
        else:
            result = "mismatch"
        return {
            "node_id": node_id,
            "seen_public_key": seen,
            "listed_public_key": listed_key,
            "listed": is_listed,
            "result": result,
        }

    def report_staff_removal(
        self,
        *,
        grant_id: str,
        action: str,
        parcel_id: str = "",
        room_id: str = "",
        report_id: str | None = None,
    ) -> dict[str, Any]:
        """The signed-in staff identity reports its own kick, ban, or join deny.

        The presence heartbeat carries the removal, and the identity server files it.
        A report that the heartbeat did not record is posted as the same identity.
        """
        session = self._require_session()
        identity_id = str(session["identity_id"]).strip()
        chosen_report_id = str(report_id or uuid.uuid4())
        removal = {
            "report_id": chosen_report_id,
            "grant_id": str(grant_id or "").strip(),
            "action": str(action or "").strip(),
            "parcel_id": str(parcel_id or "").strip(),
            "room_id": str(room_id or "").strip(),
        }
        current_room_id = None
        try:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute(
                    """
                    SELECT room_id
                    FROM room_memberships
                    WHERE identity_id = ? AND membership_state = 'active'
                    ORDER BY updated_at DESC
                    LIMIT 1
                    """,
                    (identity_id,),
                ).fetchone()
            if row:
                current_room_id = str(row["room_id"])
        except Exception:
            current_room_id = None
        heartbeat = self.heartbeat_registry_identity_presence(
            current_room_id=current_room_id,
            force=True,
            removal=removal,
        )
        observed = dict((heartbeat or {}).get("staff_removal") or {})
        if observed.get("recorded"):
            return observed
        return dict(
            self._registry_request(
                "POST",
                "/staff-entry-reports",
                {
                    "report_id": chosen_report_id,
                    "staff_identity_id": identity_id,
                    "grant_id": removal["grant_id"],
                    "action": removal["action"],
                    "parcel_id": removal["parcel_id"],
                    "room_id": removal["room_id"],
                },
            )
        )

    def search_registry_nodes(
        self,
        *,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = []
        if str(query or "").strip():
            params.append(f"q={quote(str(query).strip(), safe='')}")
        params.append(f"limit={max(1, min(int(limit), 100))}")
        params.append(f"offset={max(0, int(offset))}")
        suffix = "&".join(params)
        path = "/nodes"
        if suffix:
            path += f"?{suffix}"
        return dict(self._registry_request("GET", path))

    def lookup_registry_relay(self, relay_id: str) -> dict[str, Any]:
        normalized = quote(str(relay_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/relays/{normalized}"))

    def search_registry_relays(
        self,
        *,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = []
        if str(query or "").strip():
            params.append(f"q={quote(str(query).strip(), safe='')}")
        params.append(f"limit={max(1, min(int(limit), 100))}")
        params.append(f"offset={max(0, int(offset))}")
        suffix = "&".join(params)
        path = "/relays"
        if suffix:
            path += f"?{suffix}"
        return dict(self._registry_request("GET", path))

    def lookup_registry_network_group(self, group_id: str) -> dict[str, Any]:
        normalized = quote(str(group_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/network-groups/{normalized}"))

    def lookup_registry_network_group_by_key(self, group_key: str) -> dict[str, Any]:
        normalized = quote(str(group_key or "").strip().lower(), safe="")
        return dict(self._registry_request("GET", f"/network-groups/by-key/{normalized}"))

    def list_identity_registry_network_groups(self) -> dict[str, Any]:
        session = self._require_session()
        return dict(
            self._registry_request(
                "POST",
                "/network-groups/query",
                self._signed_registry_claims(
                    action="network_group.list_for_identity",
                    claims={"acting_identity_id": str(session["identity_id"])},
                ),
            )
        )

    def search_registry_network_groups(
        self,
        *,
        query: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        params = []
        if str(query or "").strip():
            params.append(f"q={quote(str(query).strip(), safe='')}")
        params.append(f"limit={max(1, min(int(limit), 100))}")
        params.append(f"offset={max(0, int(offset))}")
        suffix = "&".join(params)
        path = "/network-groups"
        if suffix:
            path += f"?{suffix}"
        return dict(self._registry_request("GET", path))

    def register_network_group_with_registry(
        self,
        *,
        display_name: str,
        description: str = "",
        image_url: str = "",
        visibility: str = "private",
        profile: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_display_name = str(display_name or "").strip()
        normalized_description = str(description or "")
        normalized_image_url = str(image_url or "")
        normalized_visibility = str(visibility or "private").strip().lower() or "private"
        normalized_profile = dict(profile or {})
        normalized_metadata = dict(metadata or {})
        return dict(
            self._registry_request(
                "POST",
                "/network-groups/register",
                self._signed_registry_claims(
                    action="network_group.register",
                    claims={
                        "display_name": normalized_display_name,
                        "owner_identity_id": str(session["identity_id"]),
                        "description": normalized_description,
                        "image_url": normalized_image_url,
                        "visibility": normalized_visibility,
                        "profile": normalized_profile,
                        "metadata": normalized_metadata,
                    },
                ),
            )
        )

    def register_node_with_registry(
        self,
        *,
        node_id: str,
        display_name: str,
        endpoint: str,
        public_access_mode: str = "direct",
        relay_mode: str = "none",
        default_entry_target: dict[str, Any] | None = None,
        profile: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_node_id = str(node_id or "").strip()
        normalized_display_name = str(display_name or "").strip()
        normalized_endpoint = str(endpoint or "").strip()
        normalized_default_entry_target = dict(default_entry_target or {}) or None
        normalized_profile = dict(profile or {})
        normalized_metadata = dict(metadata or {})
        return dict(
            self._registry_request(
                "POST",
                "/nodes/register",
                self._signed_registry_claims(
                    action="node.register",
                    claims={
                        "node_id": normalized_node_id,
                        "display_name": normalized_display_name,
                        "endpoint": normalized_endpoint,
                        "owner_identity_id": str(session["identity_id"]),
                        "public_access_mode": str(public_access_mode or "direct").strip().lower() or "direct",
                        "relay_mode": str(relay_mode or "none").strip().lower() or "none",
                        "default_entry_target": normalized_default_entry_target,
                        "profile": normalized_profile,
                        "metadata": normalized_metadata,
                    },
                ),
            )
        )

    def update_registry_node_profile(
        self,
        *,
        node_id: str,
        display_name: str | None = None,
        profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_node_id = str(node_id or "").strip()
        normalized_display_name = str(display_name or "").strip()
        normalized_profile = dict(profile or {})
        return dict(
            self._registry_request(
                "POST",
                f"/nodes/{quote(normalized_node_id, safe='')}/profile",
                self._signed_registry_claims(
                    action="node.profile.update",
                    claims={
                        "node_id": normalized_node_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "display_name": normalized_display_name,
                        "profile": normalized_profile,
                    },
                ),
            )
        )

    def publish_node_default_entry(
        self,
        *,
        node_id: str,
        default_entry_target: dict[str, Any],
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_node_id = str(node_id or "").strip()
        signed_target = dict(default_entry_target or {})
        return dict(
            self._registry_request(
                "POST",
                f"/nodes/{quote(normalized_node_id, safe='')}/default_entry_target",
                self._signed_registry_claims(
                    action="node.default_entry.update",
                    claims={
                        "node_id": normalized_node_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "default_entry_target": signed_target,
                    },
                ),
            )
        )

    def upload_registry_identity_profile_portrait(
        self,
        *,
        filename: str,
        file_bytes: bytes,
        content_type: str,
    ) -> dict[str, Any]:
        session = self._require_session()
        identity_id = str(session["identity_id"])
        claims = self._signed_registry_claims(
            action="identity.profile.portrait.upload",
            claims={
                "identity_id": identity_id,
                "acting_identity_id": identity_id,
                "filename": str(filename or ""),
                "content_type": str(content_type or ""),
                "byte_size": len(file_bytes),
            },
        )
        result = dict(
            self._registry_multipart_request(
                "POST",
                f"/identities/{quote(identity_id, safe='')}/profile/portrait",
                fields=claims,
                file_field="file",
                filename=filename,
                file_bytes=file_bytes,
                content_type=content_type,
            )
        )
        self._drop_cached_registry_identity(identity_id)
        return result

    def upload_registry_node_profile_portrait(
        self,
        *,
        node_id: str,
        filename: str,
        file_bytes: bytes,
        content_type: str,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_node_id = str(node_id or "").strip()
        claims = self._signed_registry_claims(
            action="node.profile.portrait.upload",
            claims={
                "node_id": normalized_node_id,
                "acting_identity_id": str(session["identity_id"]),
                "filename": str(filename or ""),
                "content_type": str(content_type or ""),
                "byte_size": len(file_bytes),
            },
        )
        return dict(
            self._registry_multipart_request(
                "POST",
                f"/nodes/{quote(normalized_node_id, safe='')}/profile/portrait",
                fields=claims,
                file_field="file",
                filename=filename,
                file_bytes=file_bytes,
                content_type=content_type,
            )
        )

    def delete_registry_network_group(self, *, group_id: str) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/delete",
                self._signed_registry_claims(
                    action="network_group.delete",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                    },
                ),
            )
        )

    def update_registry_network_group_profile(
        self,
        *,
        group_id: str,
        profile: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        normalized_profile = dict(profile or {})
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/profile",
                self._signed_registry_claims(
                    action="network_group.profile.update",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "profile": normalized_profile,
                    },
                ),
            )
        )

    def update_registry_network_group_surname_overlay(
        self,
        *,
        group_id: str,
        surname_overlay: str | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/surname-overlay",
                self._signed_registry_claims(
                    action="network_group.surname_overlay.update",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "surname_overlay": str(surname_overlay or ""),
                    },
                ),
            )
        )

    def set_registry_identity_active_network_group(
        self,
        *,
        identity_id: str,
        active_network_group_id: str | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_identity_id = str(identity_id or "").strip()
        normalized_group_id = str(active_network_group_id or "").strip() or None
        result = dict(
            self._registry_request(
                "POST",
                f"/identities/{quote(normalized_identity_id, safe='')}/display-network-group",
                self._signed_registry_claims(
                    action="identity.display_network_group.set",
                    claims={
                        "identity_id": normalized_identity_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "active_network_group_id": normalized_group_id,
                    },
                ),
            )
        )
        self._drop_cached_registry_identity(normalized_identity_id)
        return result

    def name_control(self, *, operation="list", name_id="", badge_id="", group_id="", member_id=""):
        """Manage only assets controlled by the connected identity."""
        actor = self._require_session()["identity_id"]

        def post(path, action, **fields):
            signed = self._signed_registry_claims(
                action=action, claims={"acting_identity_id": actor, **fields}
            )
            return self._registry_request("POST", path, signed)

        def portfolio(logo):
            if logo:
                return post("/badges/controlled", "badge.controlled")
            return post("/custom-last-names/controlled", "custom_last_name.controlled")

        if operation == "list":
            names, logos = portfolio(False), portfolio(True)
            return {"last_names": names["items"], "logos": logos["items"], "groups": names["groups"]}
        if operation not in {"attach", "grant", "revoke"}:
            raise RuntimeError("name_control_operation_invalid")
        if bool(name_id) == bool(badge_id):
            raise RuntimeError("provide_one_name_id_or_badge_id")
        logo = bool(badge_id)
        field = "badge_id" if logo else "name_id"
        asset_id = badge_id or name_id
        asset = next((row for row in portfolio(logo)["items"] if row[field] == asset_id), None)
        if not asset:
            raise RuntimeError("asset_not_controlled")
        if operation == "attach":
            if not group_id:
                raise RuntimeError("group_id_required")
            root, action = ("badges", "badge.attach") if logo else ("custom-last-names", "custom_last_name.attach")
            return post(f"/{root}/{quote(asset_id, safe='')}/attach", action, group_id=group_id, **{field: asset_id})
        if not member_id:
            raise RuntimeError("member_id_required")
        if logo:
            change = self.grant_registry_badge if operation == "grant" else self.revoke_registry_badge
            return change(identity_id=member_id, badge_id=badge_id)
        path = f"/custom-last-names/{quote(name_id, safe='')}/slots"
        fields = {"name_id": name_id, "wearer_identity_id": member_id}
        if operation == "grant":
            result = post(path, "custom_last_name.assign", **fields,
                          label="granted", term_ends_at=asset.get("term_ends_at") or "")
        else:
            result = post(f"{path}/{quote(member_id, safe='')}/revoke", "custom_last_name.revoke", **fields)
        self._drop_cached_registry_identity(member_id)
        return result

    def switch_registry_last_name(self, *, last_name: str) -> dict[str, Any]:
        session = self._require_session()
        identity_id = str(session["identity_id"]).strip()
        normalized = str(last_name or "").strip()
        if not normalized:
            raise RuntimeError("last_name_required")
        signed = self._signed_registry_claims(
            action="custom_last_name.switch",
            claims={
                "acting_identity_id": identity_id,
                "last_name": normalized,
            },
        )
        result = dict(
            self._registry_request(
                "POST",
                f"/identities/{quote(identity_id, safe='')}/last-name",
                {
                    "last_name": str(signed["last_name"]),
                    "signed_at": signed["signed_at"],
                    "nonce": signed["nonce"],
                    "auth_signature": signed["auth_signature"],
                },
            )
        )
        self._drop_cached_registry_identity(identity_id)
        return result

    def _worn_last_name(self, session: dict[str, Any]) -> tuple[str, str]:
        default = str(session.get("default_last_name") or "").strip()
        displayed = ""
        for item in session.get("available_last_names") or []:
            if isinstance(item, dict) and item.get("is_displayed"):
                displayed = str(item.get("last_name") or "").strip()
                break
        return displayed or default, default

    def _name_holding_gap(self, *, last_name: str, reason: str) -> dict[str, Any]:
        configured = reason not in {"unconfigured", "not_loopback", "invalid_address"}
        return {
            "configured": configured,
            "reachable": False,
            "wallet_missing": reason == "wallet_missing",
            "account_missing": True,
            "logo_icons": [],
            "holdings": [],
            "last_name": last_name,
            "reason": reason,
        }

    def name_holdings(self) -> dict[str, Any]:
        """Read names and badges from the registry in the standalone client."""
        identity_id = self._require_session()["identity_id"]
        result = self._name_holding_gap(last_name="", reason="unconfigured")
        try:
            identity = self.lookup_registry_identity(identity_id)
        except (RuntimeError, OSError, ValueError):
            result["registry_available"] = False
            return result
        names = identity.get("available_last_names") or []
        active_id = identity.get("active_badge_id")
        logos = []
        for grant in identity.get("badges") or []:
            badge = grant.get("badge") or {}
            if grant.get("status") != "active" or badge.get("status") != "active":
                continue
            logos.append({**badge, "is_displayed": badge["badge_id"] == active_id})
        displayed, default = self._worn_last_name(identity)
        if not result["reachable"]:
            icons = [dict(badge, kind="icon", key=badge["glyph"]) for badge in logos]
            result = {
                "source": "registry", "wallet": result,
                "configured": True, "reachable": True, "account_missing": False,
                "wallet_missing": result["wallet_missing"], "last_name": displayed,
                "logo_icons": icons,
                "holdings": [dict(n, kind="last_name", key=n["last_name"]) for n in names] + icons,
            }
        result.update(
            registry_available=True, available_last_names=names, available_badges=logos,
            active_badge_id=active_id, default_last_name=default,
            display_name=identity.get("authoritative_display_name"), displayed_last_name=displayed,
            commands={"switch_last_name": "Pass last_name from available_last_names.",
                      "set_active_badge": "Pass badge_key from available_badges, or an empty badge_key to remove."},
        )
        return result

    def list_registry_network_group_members(self, group_id: str) -> dict[str, Any]:
        normalized = quote(str(group_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/network-groups/{normalized}/members"))

    def list_registry_network_group_invitations(self) -> dict[str, Any]:
        session = self._require_session()
        return dict(
            self._registry_request(
                "POST",
                "/network-groups/invitations/query",
                self._signed_registry_claims(
                    action="network_group.invitations.list",
                    claims={"acting_identity_id": str(session["identity_id"])},
                ),
            )
        )

    @staticmethod
    def _registry_network_group_request_id(group_id: str) -> str:
        return f"registry-network-group:{str(group_id or '').strip()}"

    @classmethod
    def _registry_network_group_id_from_request_id(cls, request_id: str) -> str:
        prefix = "registry-network-group:"
        normalized = str(request_id or "").strip()
        if not normalized.startswith(prefix):
            return ""
        return normalized[len(prefix) :].strip()

    def _pending_request_from_registry_invitation(self, item: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(item)
        group_id = str(normalized.get("group_id") or "").strip()
        inviter_identity_id = str(normalized.get("invited_by_identity_id") or "").strip()
        inviter_display_name = str(normalized.get("invited_by_display_name") or "").strip()
        group_display_name = str(normalized.get("display_name") or normalized.get("group_key") or group_id).strip()
        return {
            "request_id": self._registry_network_group_request_id(group_id),
            "request_kind": "network_group.membership",
            "request_state": "pending",
            "request_origin": "registry",
            "subject_kind": "network_group",
            "subject_ref": group_id,
            "group_id": group_id,
            "group_display_name": group_display_name,
            "summary": "Invitation to " + " ".join(group_display_name.split()),
            "sender_identity_id": inviter_identity_id,
            "sender_display_name": inviter_display_name,
            "created_at": str(normalized.get("joined_at") or normalized.get("updated_at") or ""),
            "updated_at": str(normalized.get("updated_at") or normalized.get("invite_expires_at") or ""),
            "payload": normalized,
        }

    def invite_registry_network_group_member(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        invite_ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        normalized_member_identity_id = str(member_identity_id or "").strip()
        normalized_ttl = int(invite_ttl_seconds) if invite_ttl_seconds is not None else None
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/members",
                self._signed_registry_claims(
                    action="network_group.member.invite",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "member_identity_id": normalized_member_identity_id,
                        "invite_ttl_seconds": normalized_ttl if normalized_ttl is not None else 604800,
                    },
                ),
            )
        )

    def accept_registry_network_group_invitation(self, *, group_id: str) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/invitations/accept",
                self._signed_registry_claims(
                    action="network_group.invitation.accept",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                    },
                ),
            )
        )

    def decline_registry_network_group_invitation(self, *, group_id: str) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/invitations/decline",
                self._signed_registry_claims(
                    action="network_group.invitation.decline",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                    },
                ),
            )
        )

    def list_registry_network_group_roles(self, group_id: str) -> dict[str, Any]:
        normalized = quote(str(group_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/network-groups/{normalized}/roles"))

    def create_registry_network_group_role(
        self,
        *,
        group_id: str,
        display_name: str,
        title: str = "",
        permissions: list[str] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        normalized_display_name = str(display_name or "").strip()
        normalized_title = str(title or "")
        normalized_permissions = [str(item).strip() for item in (permissions or []) if str(item).strip()]
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/roles",
                self._signed_registry_claims(
                    action="network_group.role.create",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "display_name": normalized_display_name,
                        "title": normalized_title,
                        "permissions": normalized_permissions,
                    },
                ),
            )
        )

    def assign_registry_network_group_role(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        role_id: str,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        normalized_member_identity_id = str(member_identity_id or "").strip()
        normalized_role_id = str(role_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/roles/assign",
                self._signed_registry_claims(
                    action="network_group.role.assign",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "member_identity_id": normalized_member_identity_id,
                        "role_id": normalized_role_id,
                    },
                ),
            )
        )

    def unassign_registry_network_group_role(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        role_id: str,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_group_id = str(group_id or "").strip()
        normalized_member_identity_id = str(member_identity_id or "").strip()
        normalized_role_id = str(role_id or "").strip()
        return dict(
            self._registry_request(
                "POST",
                f"/network-groups/{quote(normalized_group_id, safe='')}/roles/unassign",
                self._signed_registry_claims(
                    action="network_group.role.unassign",
                    claims={
                        "group_id": normalized_group_id,
                        "acting_identity_id": str(session["identity_id"]),
                        "member_identity_id": normalized_member_identity_id,
                        "role_id": normalized_role_id,
                    },
                ),
            )
        )

    def lookup_registry_identity_presence(self, identity_id: str) -> dict[str, Any]:
        normalized = quote(str(identity_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/presence/identities/{normalized}"))

    def lookup_registry_identity_reachability(self, identity_id: str) -> dict[str, Any]:
        normalized = quote(str(identity_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/reachability/identities/{normalized}"))

    def lookup_registry_node_presence(self, node_id: str) -> dict[str, Any]:
        normalized = quote(str(node_id or "").strip(), safe="")
        return dict(self._registry_request("GET", f"/presence/nodes/{normalized}"))

    def send_registry_global_message(
        self,
        *,
        recipient_identity_id: str,
        stream_ref: str = "",
        stream_kind: str = "global.messaging",
        relay_mode_requested: str = "auto",
        plugin_id: str = "",
        body_encrypted: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_sender = str(session["identity_id"]).strip()
        normalized_recipient = str(recipient_identity_id or "").strip()
        normalized_stream_ref = str(stream_ref or "")
        normalized_stream_kind = str(stream_kind or "global.messaging").strip().lower() or "global.messaging"
        normalized_relay_mode = str(relay_mode_requested or "auto").strip().lower() or "auto"
        normalized_plugin_id = str(plugin_id or "")
        normalized_body_encrypted = str(body_encrypted or "")
        normalized_metadata = dict(metadata or {})
        return dict(
            self._registry_request(
                "POST",
                "/global-messages",
                self._signed_registry_claims(
                    action="global_message.send",
                    claims={
                        "sender_identity_id": normalized_sender,
                        "recipient_identity_id": normalized_recipient,
                        "stream_ref": normalized_stream_ref,
                        "stream_kind": normalized_stream_kind,
                        "relay_mode_requested": normalized_relay_mode,
                        "plugin_id": normalized_plugin_id,
                        "body_encrypted": normalized_body_encrypted,
                        "metadata": normalized_metadata,
                    },
                ),
            )
        )

    def list_registry_global_messages(
        self,
        *,
        peer_identity_id: str | None = None,
        limit: int = 100,
        unconsumed_only: bool = True,
        mark_consumed: bool = False,
    ) -> dict[str, Any]:
        session = self._require_session()
        normalized_identity_id = str(session["identity_id"]).strip()
        normalized_peer_identity_id = str(peer_identity_id or "").strip()
        normalized_limit = max(1, min(int(limit), 500))
        normalized_unconsumed_only = bool(unconsumed_only)
        normalized_mark_consumed = bool(mark_consumed)
        return dict(
            self._registry_request(
                "POST",
                "/global-messages/query",
                self._signed_registry_claims(
                    action="global_message.list",
                    claims={
                        "identity_id": normalized_identity_id,
                        "peer_identity_id": normalized_peer_identity_id,
                        "limit": normalized_limit,
                        "unconsumed_only": normalized_unconsumed_only,
                        "mark_consumed": normalized_mark_consumed,
                    },
                ),
            )
        )

    def heartbeat_registry_identity_presence(
        self,
        *,
        current_room_id: str | None = None,
        force: bool = False,
        removal: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        session = self._local_active_session()
        if not session or not session.get("identity_id"):
            return None
        now = datetime.now(UTC)
        if not force and self._last_registry_presence_heartbeat_at is not None:
            if now - self._last_registry_presence_heartbeat_at < REGISTRY_PRESENCE_HEARTBEAT_INTERVAL:
                return None
        manifest = self._load_manifest() or {}
        manifest_node = dict(manifest.get("node") or {})
        current_node_id = str(manifest_node.get("node_id") or manifest.get("node_id") or "").strip() or None
        result = dict(
            self._registry_request(
                "POST",
                f"/presence/identities/{quote(str(session['identity_id']).strip(), safe='')}/heartbeat",
                self._signed_registry_claims(
                    action="identity.presence.heartbeat",
                    claims={
                        "current_node_id": current_node_id,
                        "current_node_endpoint": str(self.config.node_endpoint or "").rstrip("/"),
                        "current_room_id": str(current_room_id or ""),
                        "metadata": {
                            "source": "light_client",
                            "identity_kind": session.get("identity_kind"),
                            **({"removal": removal} if removal else {}),
                        },
                    },
                ),
            )
        )
        self._last_registry_presence_heartbeat_at = now
        try:
            self.poll_identity_changes()
        except RuntimeError:
            pass
        return result

    def _sync_registry_presence(self, *, force: bool = False) -> None:
        session = self._local_active_session()
        if not session:
            return
        current_room_id = None
        try:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute(
                    """
                    SELECT room_id
                    FROM room_memberships
                    WHERE identity_id = ? AND membership_state = 'active'
                    ORDER BY updated_at DESC
                    LIMIT 1
                    """,
                    (session["identity_id"],),
                ).fetchone()
            if row:
                current_room_id = str(row["room_id"])
        except Exception:
            current_room_id = None
        try:
            self.heartbeat_registry_identity_presence(current_room_id=current_room_id, force=force)
        except Exception:
            return

    def _auth_proof(self, session: dict[str, Any]) -> str:
        return f"{session['login_id']}:{session['session_token']}:{uuid.uuid4()}"

    def refresh_manifest(self) -> dict[str, Any]:
        session = self._local_active_session()
        headers = None
        if session:
            headers = {
                "X-Sprawl-Login-Id": str(session["login_id"]),
                "X-Sprawl-Session-Token": str(session["session_token"]),
            }
        manifest = self._request("GET", "/manifest", headers=headers)
        self._save_manifest(manifest)
        return manifest

    def get_relay_status(self) -> dict[str, Any]:
        relay_endpoint = str(self.config.relay_endpoint or "").rstrip("/")
        if not relay_endpoint:
            return {"ok": False, "relay_endpoint": "", "enabled": False, "mode": self.config.relay_mode}
        try:
            health = self._relay_request("GET", "/health")
            return {
                "ok": True,
                "enabled": self.config.relay_mode != "direct",
                "mode": self.config.relay_mode,
                "relay_client_mode": self.config.relay_client_mode,
                "relay_endpoint": relay_endpoint,
                "health": health,
                "session": self._active_relay_session(),
            }
        except Exception as exc:
            return {
                "ok": False,
                "enabled": self.config.relay_mode != "direct",
                "mode": self.config.relay_mode,
                "relay_client_mode": self.config.relay_client_mode,
                "relay_endpoint": relay_endpoint,
                "error": str(exc),
                "session": self._active_relay_session(),
            }

    def create_relay_session(
        self,
        *,
        destination_node_url: str | None = None,
        destination_node_id: str | None = None,
        lease_seconds: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self._relay_request(
            "POST",
            "/sessions",
            {
                "destination_node_url": str(destination_node_url or self.config.node_endpoint).rstrip("/"),
                "destination_node_id": destination_node_id,
                "client_mode": self.config.relay_client_mode,
                "lease_seconds": lease_seconds,
                "metadata": metadata or {},
            },
        )
        session = dict(response.get("session") or response)
        return self._store_local_relay_session(session)

    def close_relay_session(self) -> dict[str, Any]:
        session = self._active_relay_session()
        if not session:
            raise RuntimeError("no_active_relay_session")
        response = self._relay_request("POST", f"/sessions/{session['relay_session_id']}/close")
        closed = dict(response.get("session") or response)
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE local_relay_sessions
                SET status = 'closed', last_activity_at = ?
                WHERE local_relay_session_id = ?
                """,
                (_utcnow(), session["local_relay_session_id"]),
            )
            conn.commit()
        return closed

    def refresh_rooms(self) -> list[dict[str, Any]]:
        rooms = list(self._invoke_node_action("room.list").get("items") or [])
        with self._connect(self.paths.state_db) as conn:
            room_ids = [str(room.get("room_id") or "") for room in rooms if str(room.get("room_id") or "").strip()]
            if room_ids:
                placeholders = ",".join("?" for _ in room_ids)
                conn.execute(
                    f"""
                    DELETE FROM local_rooms
                    WHERE node_url = ? AND room_id NOT IN ({placeholders})
                    """,
                    (self.config.node_endpoint, *room_ids),
                )
            else:
                conn.execute(
                    "DELETE FROM local_rooms WHERE node_url = ?",
                    (self.config.node_endpoint,),
                )
            for room in rooms:
                conn.execute(
                    """
                    INSERT INTO local_rooms (room_id, node_url, title, purpose, status, metadata_json, last_synced_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(room_id) DO UPDATE SET
                        node_url = excluded.node_url,
                        title = excluded.title,
                        purpose = excluded.purpose,
                        status = excluded.status,
                        metadata_json = excluded.metadata_json,
                        last_synced_at = excluded.last_synced_at
                    """,
                    (
                        room["room_id"],
                        self.config.node_endpoint,
                        room["title"],
                        room["purpose"],
                        room["status"],
                        json.dumps(room),
                        _utcnow(),
                    ),
                )
            conn.commit()
        if self._local_active_session():
            self.process_pending_join_requests(room_ids=[str(room.get("room_id") or "") for room in rooms])
        return rooms

    def create_room(self, *, title: str, purpose: str = "chat", metadata: dict[str, Any] | None = None) -> str:
        payload = {"title": title, "purpose": purpose, "land": True}
        if metadata:
            payload["metadata"] = dict(metadata)
        created = self._invoke_node_action("room.create", payload=payload)
        self._record_outbox("create_room", payload, status="completed")
        self.refresh_rooms()
        return str(created["room_id"])

    def delete_room(self, room_id: str) -> None:
        session = self._require_session()
        self._invoke_node_action("room.delete", payload={"room_id": room_id}, session=session)
        self._record_outbox("delete_room", {"room_id": room_id}, status="completed")
        self.refresh_rooms()

    def edit_parcel(
        self,
        *,
        room_id: str,
        min_x: Any = None,
        max_x: Any = None,
        min_y: Any = None,
        max_y: Any = None,
        privacy_mode: str | None = None,
    ) -> dict[str, Any]:
        """Change a parcel footprint or privacy. Height stays. Rent locks still refuse."""
        target = str(room_id or "").strip()
        if not target:
            raise RuntimeError("room_id_required")
        payload: dict[str, Any] = {"room_id": target}
        edges = {"min_x": min_x, "max_x": max_x, "min_y": min_y, "max_y": max_y}
        if any(value is not None for value in edges.values()):
            if any(value is None for value in edges.values()):
                raise RuntimeError("parcel_bounds_required")
            for name, value in edges.items():
                payload[name] = _parcel_edge(value, name)
        if privacy_mode is not None:
            mode = str(privacy_mode).strip().lower()
            if mode not in {"mixed", "private"}:
                raise RuntimeError("invalid_privacy_mode")
            payload["privacy_mode"] = mode
        if len(payload) == 1:
            raise RuntimeError("parcel_edit_empty")
        session = self._require_session()
        item = self._invoke_node_action("room.edit", payload=payload, session=session)
        self._record_outbox("edit_parcel", payload, status="completed")
        self.refresh_rooms()
        return item

    def join_room(self, room_id: str) -> dict[str, Any] | None:
        session = self._require_session()
        sent = self._invoke_node_action("room.join", payload={"room_id": room_id}, session=session)
        spawn = sent.get("spawn") if isinstance(sent.get("spawn"), dict) else None
        landed = str(spawn.get("room_id") or "").strip() if spawn else ""
        self._record_outbox("join_room", {"room_id": room_id}, status="completed")
        self._note_joined_room(session, landed or room_id)
        self.refresh_contextgate_capture(reason="join_room")
        return spawn

    def _note_joined_room(self, session: dict[str, Any], room_id: str) -> None:
        """Remember this join locally so the next say can find the current room."""
        participant_id = str(session.get("participant_id") or "").strip()
        identity_id = str(session.get("identity_id") or "").strip()
        room_key = str(room_id or "").strip()
        if not participant_id or not identity_id or not room_key:
            return
        now = _utcnow()
        raw = {
            "participant_id": participant_id,
            "identity_id": identity_id,
            "membership_state": "joined",
            "role_label": str(session.get("display_name") or ""),
        }
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO room_memberships (
                    room_id, participant_id, identity_id, role_label, membership_state, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(room_id, participant_id) DO UPDATE SET
                    identity_id = excluded.identity_id,
                    role_label = excluded.role_label,
                    membership_state = excluded.membership_state,
                    raw_json = excluded.raw_json,
                    updated_at = excluded.updated_at
                """,
                (
                    room_key,
                    participant_id,
                    identity_id,
                    str(raw["role_label"]),
                    "joined",
                    json.dumps(raw),
                    now,
                ),
            )
            conn.commit()

    def _note_landed_room(
        self,
        session: dict[str, Any],
        destination_room_id: str,
        source_room_id: str = "",
    ) -> None:
        """Remember a portal landing locally. This does not ask the node."""
        destination = str(destination_room_id or "").strip()
        if not destination:
            return
        self._note_joined_room(session, destination)
        source = str(source_room_id or "").strip()
        if not source or source == destination:
            return
        participant_id = str(session.get("participant_id") or "").strip()
        identity_id = str(session.get("identity_id") or "").strip()
        matchers: list[str] = []
        params: list[str] = []
        if participant_id:
            matchers.append("participant_id = ?")
            params.append(participant_id)
        if identity_id:
            matchers.append("identity_id = ?")
            params.append(identity_id)
        if not matchers:
            return
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                f"""
                UPDATE room_memberships
                SET membership_state = 'left', updated_at = ?
                WHERE room_id = ?
                  AND membership_state != 'left'
                  AND ({" OR ".join(matchers)})
                """,
                (now, source, *params),
            )
            conn.commit()

    def refresh_room_sender_names(self, room_id: str) -> int:
        """Refresh recent labels without touching message cursors or delivery state."""
        self._ensure_room_event_visibility(room_id)
        page = self._invoke_node_action("room.messages", payload={"room_id": room_id, "limit": 60})
        changed = 0
        with self._connect(self.paths.state_db) as conn:
            for item in page.get("items") or []:
                mid = item.get("message_id")
                uid = item.get("sender_identity_id")
                name = item.get("sender_display_name")
                if not mid or not uid or not isinstance(name, str) or not name.strip():
                    continue
                if item.get("is_system_authored") or item.get("message_kind") != "chat":
                    continue
                values = (name, room_id, mid, uid, name)
                changed += conn.execute("""
                    UPDATE local_room_messages
                    SET payload_json = json_set(payload_json, '$.sender_display_name', ?)
                    WHERE room_id = ? AND message_id = ?
                      AND json_extract(payload_json, '$.sender_identity_id') = ?
                      AND json_extract(payload_json, '$.sender_display_name') IS NOT ?
                """, values).rowcount
                conn.execute("""
                    UPDATE inbox_events
                    SET payload_json = json_set(payload_json, '$.sender_display_name', ?)
                    WHERE room_id = ? AND source_id = ? AND event_kind = 'room_message'
                      AND json_extract(payload_json, '$.sender_identity_id') = ?
                      AND json_extract(payload_json, '$.sender_display_name') IS NOT ?
                """, values)
        return changed

    def _pull_room_messages_for_sync(self, room_id: str) -> list[dict[str, Any]]:
        """Read messages for a sync. A stored cursor the node has dropped is not shown to the person.

        The node answers `cursor_expired` when the mirrored message is gone. The
        next read omits that cursor and takes the messages the node still has.
        """
        with self._connect(self.paths.state_db) as conn:
            latest_message_row = conn.execute(
                """
                SELECT message_created_at, message_id
                FROM local_room_messages
                WHERE room_id = ?
                ORDER BY message_created_at DESC, message_id DESC
                LIMIT 1
                """,
                (room_id,),
            ).fetchone()
        message_payload: dict[str, Any] = {"room_id": room_id}
        # Resume on (timestamp, message_id). A timestamp-only `since` drops the
        # other row that shares the latest second already in the mirror.
        if latest_message_row and str(latest_message_row["message_id"] or "").strip():
            message_payload["after_timestamp"] = str(latest_message_row["message_created_at"] or "")
            message_payload["after_message_id"] = str(latest_message_row["message_id"])
        try:
            return list(self._invoke_node_action("room.messages", payload=message_payload).get("items") or [])
        except RuntimeError as exc:
            if "after_message_id" not in message_payload or not _node_said_cursor_expired(exc):
                raise
            return list(self._invoke_node_action("room.messages", payload={"room_id": room_id}).get("items") or [])

    def _user_position_changed(self, message: dict[str, Any]) -> bool:
        if str(message.get("message_kind") or "") != "topology":
            return False
        raw_body = message.get("body")
        if not isinstance(raw_body, str) or not raw_body.strip():
            return False
        try:
            body = json.loads(raw_body)
        except json.JSONDecodeError:
            return False
        return isinstance(body, dict) and str(body.get("event_kind") or "") == "participant.position_changed"

    def sync_room(self, room_id: str) -> dict[str, int]:
        self._ensure_room_event_visibility(room_id)
        session = self._require_session()
        participants = list(self._invoke_node_action("room.participants", payload={"room_id": room_id}).get("items") or [])
        messages = self._pull_room_messages_for_sync(room_id)
        self._note_completed_travel(session, messages)
        added = {"presence": 0, "messages": 0, "direct_messages": 0, "object_events": 0}
        now = _utcnow()
        presence_enabled = self._subscription_enabled("room_presence")
        own_participant_id = str(session.get("participant_id") or "").strip()
        own_identity_id = str(session.get("identity_id") or "").strip()
        with self._connect(self.paths.state_db) as conn:
            known_members = {
                (row["participant_id"], row["membership_state"])
                for row in conn.execute(
                    "SELECT participant_id, membership_state FROM room_memberships WHERE room_id = ?",
                    (room_id,),
                ).fetchall()
            }
            current_participant_ids = sorted(str(participant["participant_id"]) for participant in participants)
            if current_participant_ids:
                placeholders = ",".join("?" for _ in current_participant_ids)
                conn.execute(
                    f"""
                    UPDATE room_memberships
                    SET membership_state = 'left', updated_at = ?
                    WHERE room_id = ?
                      AND membership_state != 'left'
                      AND participant_id NOT IN ({placeholders})
                    """,
                    (now, room_id, *current_participant_ids),
                )
            else:
                conn.execute(
                    """
                    UPDATE room_memberships
                    SET membership_state = 'left', updated_at = ?
                    WHERE room_id = ? AND membership_state != 'left'
                    """,
                    (now, room_id),
                )
            for participant in participants:
                marker = (participant["participant_id"], participant["membership_state"])
                if marker not in known_members:
                    added["presence"] += 1
                    event_id = f"presence:{room_id}:{participant['participant_id']}:{participant['membership_state']}"
                    if presence_enabled:
                        self._enforce_event_rate_limit()
                        conn.execute(
                            """
                            INSERT OR IGNORE INTO inbox_events (
                                event_id, room_id, event_kind, source_id, payload_json, created_at
                            ) VALUES (?, ?, 'room_presence', ?, ?, ?)
                            """,
                            (
                                event_id,
                                room_id,
                                participant["participant_id"],
                                json.dumps(participant),
                                now,
                            ),
                        )
                conn.execute(
                    """
                    INSERT INTO room_memberships (
                        room_id, participant_id, identity_id, role_label, membership_state, raw_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(room_id, participant_id) DO UPDATE SET
                        identity_id = excluded.identity_id,
                        role_label = excluded.role_label,
                        membership_state = excluded.membership_state,
                        raw_json = excluded.raw_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        room_id,
                        participant["participant_id"],
                        participant["identity_id"],
                        participant["role_label"],
                        participant["membership_state"],
                        json.dumps(participant),
                        now,
                    ),
                )

            for message in messages:
                message_id = str(message.get("message_id") or "").strip()
                if not message_id:
                    continue
                conn.execute(
                    """
                    INSERT INTO local_room_messages (
                        room_id, message_id, message_created_at, payload_json, synced_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(message_id) DO UPDATE SET
                        room_id = excluded.room_id,
                        message_created_at = excluded.message_created_at,
                        payload_json = excluded.payload_json,
                        synced_at = excluded.synced_at
                    """,
                    (
                        room_id,
                        message_id,
                        str(message.get("timestamp") or now),
                        json.dumps(message),
                        now,
                    ),
                )
            room_messages_enabled = self._subscription_enabled("room_messages")
            quiet_positions = (
                str(session.get("identity_kind") or "").strip().lower() == "agent"
                and not self._subscription_enabled("positions")
            )
            if room_messages_enabled:
                seen_ids = {
                    row["source_id"]
                    for row in conn.execute(
                        "SELECT source_id FROM inbox_events WHERE room_id = ? AND event_kind = 'room_message'",
                        (room_id,),
                    ).fetchall()
                }
                for message in messages:
                    if message["message_id"] in seen_ids:
                        continue
                    is_own_message = False
                    sender_participant_id = str(message.get("sender_participant_id") or "").strip()
                    sender_identity_id = str(message.get("sender_identity_id") or "").strip()
                    if own_participant_id and sender_participant_id == own_participant_id:
                        is_own_message = True
                    if own_identity_id and sender_identity_id == own_identity_id:
                        is_own_message = True
                    held = quiet_positions and self._user_position_changed(message)
                    self._enforce_event_rate_limit()
                    conn.execute(
                        """
                        INSERT INTO inbox_events (
                            event_id, room_id, event_kind, source_id, payload_json, created_at, consumed_at
                        ) VALUES (?, ?, 'room_message', ?, ?, ?, ?)
                        """,
                        (
                            f"message:{message['message_id']}",
                            room_id,
                            message["message_id"],
                            json.dumps(message),
                            now,
                            now if is_own_message or held else None,
                        ),
                    )
                    if not is_own_message and not held:
                        added["messages"] += 1
            self._drop_stored_direct_messages(conn)
            conn.commit()
        if self._subscription_enabled("objects"):
            objects = list(
                self._invoke_node_action(
                    "room.objects",
                    payload={"room_id": room_id},
                    session=session,
                ).get("items")
                or []
            )
            for item in objects:
                for channel in self._object_channels_for_sync(item):
                    result = self.sync_object_channel(
                        object_id=str(item["object_id"]),
                        channel=channel,
                        room_id=room_id,
                    )
                    added["object_events"] += int(result["events"])
        if self._session_auto_consumes_inbox(session):
            self._consume_pending_inbox(room_id=room_id)
        if any(int(value or 0) for value in added.values()):
            self.refresh_contextgate_capture(reason="sync_room")
        return added

    def _object_channels_for_sync(self, item: dict[str, Any]) -> list[str]:
        metadata = dict(item.get("metadata") or {})
        channels: list[str] = []
        raw_channels = metadata.get("channels")
        if isinstance(raw_channels, list):
            channels.extend(str(channel).strip() for channel in raw_channels if str(channel).strip())
        affordances = metadata.get("affordances")
        if isinstance(affordances, list):
            for affordance in affordances:
                name = str(affordance).strip()
                if name == "telemetry_socket":
                    channels.append("telemetry")
                elif name:
                    channels.append(name)
        deduped: list[str] = []
        seen: set[str] = set()
        for channel in channels:
            if channel in seen:
                continue
            seen.add(channel)
            deduped.append(channel)
        return deduped

    def _object_channel_state(self, object_id: str, channel: str) -> dict[str, Any] | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT object_id, channel, room_id, latest_sequence_id, latest_authoritative_sequence_id,
                       latest_event_kind, latest_confidence, latest_payload_json,
                       latest_authoritative_payload_json, stale_after, fault_after, faulted, updated_at
                FROM local_object_channels
                WHERE object_id = ? AND channel = ?
                """,
                (object_id, channel),
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["latest_payload"] = json.loads(item.pop("latest_payload_json") or "{}")
        item["latest_authoritative_payload"] = json.loads(item.pop("latest_authoritative_payload_json") or "{}")
        item["faulted"] = bool(item["faulted"])
        return item

    def sync_object_channel(self, *, object_id: str, channel: str, room_id: str | None = None) -> dict[str, int]:
        cached = self._object_channel_state(object_id, channel)
        after_sequence_id = cached["latest_sequence_id"] if cached and cached.get("latest_sequence_id") is not None else None
        path = f"/objects/{object_id}/channels/{channel}/events"
        if after_sequence_id is not None:
            path += f"?after_sequence_id={int(after_sequence_id)}"
        response = self._request("GET", path, headers=self._subscription_headers("objects"))
        events = list(response.get("items") or [])
        now = _utcnow()
        added = 0
        latest_authoritative_sequence_id = (
            cached["latest_authoritative_sequence_id"] if cached and cached.get("latest_authoritative_sequence_id") is not None else None
        )
        latest_authoritative_payload = dict((cached or {}).get("latest_authoritative_payload") or {})
        inbox_enabled = self._subscription_enabled("objects")
        with self._connect(self.paths.state_db) as conn:
            seen_ids = {
                row["source_id"]
                for row in conn.execute(
                    """
                    SELECT source_id
                    FROM inbox_events
                    WHERE event_kind IN ('object_channel', 'object_reconciliation', 'object_fault')
                    """,
                ).fetchall()
            }
            for event in events:
                payload = dict(event)
                if event.get("authoritative"):
                    latest_authoritative_sequence_id = int(event["sequence_id"])
                    latest_authoritative_payload = dict(payload.get("payload") or {})
                conn.execute(
                    """
                    INSERT INTO local_object_channels (
                        object_id, channel, room_id, latest_sequence_id, latest_authoritative_sequence_id,
                        latest_event_kind, latest_confidence, latest_payload_json, latest_authoritative_payload_json,
                        stale_after, fault_after, faulted, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(object_id, channel) DO UPDATE SET
                        room_id = excluded.room_id,
                        latest_sequence_id = excluded.latest_sequence_id,
                        latest_authoritative_sequence_id = excluded.latest_authoritative_sequence_id,
                        latest_event_kind = excluded.latest_event_kind,
                        latest_confidence = excluded.latest_confidence,
                        latest_payload_json = excluded.latest_payload_json,
                        latest_authoritative_payload_json = excluded.latest_authoritative_payload_json,
                        stale_after = excluded.stale_after,
                        fault_after = excluded.fault_after,
                        faulted = excluded.faulted,
                        updated_at = excluded.updated_at
                    """,
                    (
                        object_id,
                        channel,
                        room_id or event.get("room_id"),
                        int(event["sequence_id"]),
                        latest_authoritative_sequence_id,
                        str(event.get("event_kind") or ""),
                        event.get("confidence"),
                        json.dumps(payload.get("payload") or {}, sort_keys=True),
                        json.dumps(latest_authoritative_payload, sort_keys=True),
                        payload.get("stale_after"),
                        payload.get("fault_after"),
                        1 if str(payload.get("event_kind") or "") == "fault" else 0,
                        now,
                    ),
                )
                inbox_kind = "object_fault" if payload.get("event_kind") == "fault" else (
                    "object_reconciliation" if payload.get("event_kind") == "reconciliation" else "object_channel"
                )
                if inbox_enabled and str(event["event_id"]) not in seen_ids:
                    self._enforce_event_rate_limit()
                    conn.execute(
                        """
                        INSERT INTO inbox_events (
                            event_id, room_id, event_kind, source_id, payload_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"object:{event['event_id']}",
                            room_id or event.get("room_id"),
                            inbox_kind,
                            str(event["event_id"]),
                            json.dumps(payload, sort_keys=True),
                            now,
                        ),
                    )
                    added += 1
                    seen_ids.add(str(event["event_id"]))
            conn.commit()
        return {"events": len(events), "inbox_events": added}

    def get_object_channel_state(self, *, object_id: str, channel: str) -> dict[str, Any] | None:
        self._cleanup_state()
        return self._object_channel_state(object_id, channel)

    def list_room_object_channels(self, room_id: str) -> list[dict[str, Any]]:
        self._cleanup_state()
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT object_id, channel, room_id, latest_sequence_id, latest_authoritative_sequence_id,
                       latest_event_kind, latest_confidence, latest_payload_json,
                       latest_authoritative_payload_json, stale_after, fault_after, faulted, updated_at
                FROM local_object_channels
                WHERE room_id = ?
                ORDER BY faulted DESC, updated_at DESC, object_id ASC, channel ASC
                """,
                (room_id,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["latest_payload"] = json.loads(item.pop("latest_payload_json") or "{}")
            item["latest_authoritative_payload"] = json.loads(item.pop("latest_authoritative_payload_json") or "{}")
            item["faulted"] = bool(item["faulted"])
            items.append(item)
        return items

    def publish_object_channel_event(
        self,
        *,
        object_id: str,
        channel: str,
        event_kind: str,
        sequence_id: int,
        prior_sequence_id: int | None = None,
        base_state_ref: str | None = None,
        authoritative: bool = False,
        confidence: float | None = None,
        stale_after: str | None = None,
        fault_after: str | None = None,
        payload: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        sync_after: bool = True,
    ) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "object.channel.publish",
            payload={
                "object_id": object_id,
                "channel": channel,
                "event_kind": event_kind,
                "sequence_id": sequence_id,
                "prior_sequence_id": prior_sequence_id,
                "base_state_ref": base_state_ref,
                "authoritative": authoritative,
                "confidence": confidence,
                "stale_after": stale_after,
                "fault_after": fault_after,
                "payload": dict(payload or {}),
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        result: dict[str, Any] = {"event_id": str(sent["event_id"])}
        if sync_after:
            result["sync"] = self.sync_object_channel(object_id=object_id, channel=channel)
        self._record_outbox(
            "object_channel.publish",
            {
                "object_id": object_id,
                "channel": channel,
                "event_kind": event_kind,
                "sequence_id": sequence_id,
                "prior_sequence_id": prior_sequence_id,
                "base_state_ref": base_state_ref,
                "authoritative": authoritative,
                "confidence": confidence,
                "stale_after": stale_after,
                "fault_after": fault_after,
                "payload": dict(payload or {}),
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        return result

    def reconcile_object_channel(
        self,
        *,
        object_id: str,
        channel: str,
        sequence_id: int,
        divergence_kind: str,
        prior_sequence_id: int | None = None,
        predicted_sequence_id: int | None = None,
        authoritative_sequence_id: int | None = None,
        summary: str = "",
        payload: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        sync_after: bool = True,
    ) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "object.channel.reconcile",
            payload={
                "object_id": object_id,
                "channel": channel,
                "sequence_id": sequence_id,
                "prior_sequence_id": prior_sequence_id,
                "divergence_kind": divergence_kind,
                "predicted_sequence_id": predicted_sequence_id,
                "authoritative_sequence_id": authoritative_sequence_id,
                "summary": summary,
                "payload": dict(payload or {}),
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        result: dict[str, Any] = {"event_id": str(sent["event_id"])}
        if sync_after:
            result["sync"] = self.sync_object_channel(object_id=object_id, channel=channel)
        self._record_outbox(
            "object_channel.reconcile",
            {
                "object_id": object_id,
                "channel": channel,
                "sequence_id": sequence_id,
                "prior_sequence_id": prior_sequence_id,
                "divergence_kind": divergence_kind,
                "predicted_sequence_id": predicted_sequence_id,
                "authoritative_sequence_id": authoritative_sequence_id,
                "summary": summary,
                "payload": dict(payload or {}),
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        return result

    def _plugin_status_enabled(self, plugin_id: str) -> bool:
        if self._plugin_removed(plugin_id):
            return False
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT status FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        return bool(row and row["status"] in {"enabled", "installed"})

    def _missing_required_plugins(self, manifest: dict[str, Any]) -> list[str]:
        missing: list[str] = []
        for plugin in list(manifest.get("plugins") or []):
            if not plugin.get("required"):
                continue
            plugin_id = str(plugin.get("plugin_id") or "")
            if self._plugin_status_enabled(plugin_id):
                continue
            missing.append(plugin_id)
        return missing

    def _evaluate_plugin_failures(self, manifest: dict[str, Any]) -> None:
        missing = self._missing_required_plugins(manifest)
        if not missing:
            self._plugin_failure_state = None
            return
        policy = self.config.required_plugin_policy
        mode = "escalate" if policy == "escalate_to_operator" else "read_only"
        self._plugin_failure_state = {
            "policy": policy,
            "missing": missing,
            "mode": mode,
        }
        if policy == "refuse_connect":
            raise RuntimeError(f"missing_required_plugins:{','.join(missing)}")

    def _plugin_data_dir(self, plugin_id: str) -> Path:
        return self._plugin_root_dir(plugin_id) / "data"

    def _plugin_root_dir(self, plugin_id: str) -> Path:
        return self.paths.plugins_installed_dir / plugin_id

    def _plugin_retained_root(self, plugin_id: str) -> Path:
        return self.paths.plugins_installed_dir.parent / "retained" / plugin_id

    def _plugin_backup_dir(self, plugin_id: str) -> Path:
        return self.paths.plugins_installed_dir.parent / "backups" / plugin_id

    def _plugin_epoch_file(self, plugin_id: str) -> Path:
        return self.paths.plugins_installed_dir.parent / "authority" / plugin_id

    def _file_authority_epoch(self, plugin_id: str) -> int:
        """Epoch floor kept outside the state database.

        Restoring plugin rows or the database file does not lower it.
        """
        path = self._plugin_epoch_file(plugin_id)
        try:
            return max(0, int(path.read_text(encoding="utf-8").strip() or "0"))
        except (OSError, ValueError):
            return 0

    def _store_authority_epoch(self, plugin_id: str, epoch: int) -> None:
        path = self._plugin_epoch_file(plugin_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(path.name + ".tmp")
        temporary.write_text(str(int(epoch)), encoding="utf-8")
        os.replace(temporary, path)

    def _count_plugin_files(self, path: Path) -> int:
        if path.is_symlink() or not path.exists():
            return 0
        if path.is_file():
            return 1
        total = 0
        for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
            kept: list[str] = []
            for name in dirnames:
                if not (Path(dirpath) / name).is_symlink():
                    kept.append(name)
            dirnames[:] = kept
            total += len(filenames)
        return total

    def _delete_plugin_path(self, path: Path) -> int:
        """Remove a plugin path. A symlink is unlinked and its target is left alone."""
        if path.is_symlink():
            path.unlink()
            return 0
        count = self._count_plugin_files(path)
        if not path.exists():
            return 0
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
        return count

    def _archive_plugin_data(self, plugin_id: str) -> bool:
        """Move live data and backups aside. Symlinks are removed, not followed."""
        retained = self._plugin_retained_root(plugin_id)
        staging = retained.parent / f".{plugin_id}.partial"
        self._delete_plugin_path(staging)
        staging.mkdir(parents=True, exist_ok=True)
        moved = False
        sources = (
            ("data", self._plugin_data_dir(plugin_id)),
            ("plugin_data", self.paths.plugins_data_dir / plugin_id),
            ("backups", self._plugin_backup_dir(plugin_id)),
        )
        for label, source in sources:
            if source.is_symlink():
                source.unlink()
                continue
            if not source.exists():
                continue
            shutil.move(str(source), str(staging / label))
            moved = True
        if moved:
            self._delete_plugin_path(retained)
            staging.rename(retained)
        else:
            self._delete_plugin_path(staging)
        return moved or (retained.exists() and not retained.is_symlink())

    def _plugin_uninstall_known(self, plugin_id: str) -> bool:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT 1 FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        if row is not None or self._plugin_removed(plugin_id):
            return True
        paths = (
            self._plugin_root_dir(plugin_id),
            self.paths.plugins_data_dir / plugin_id,
            self._plugin_backup_dir(plugin_id),
            self._plugin_retained_root(plugin_id),
        )
        return any(path.exists() or path.is_symlink() for path in paths)

    def _plugin_removal_record(self, plugin_id: str) -> tuple[bool, int]:
        """Tombstone and authority epoch. Epoch 0 has never been uninstalled."""
        with self._connect(self.paths.state_db) as conn:
            removed = conn.execute(
                "SELECT 1 FROM plugin_removals WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            epoch_row = conn.execute(
                "SELECT authority_epoch FROM plugin_control WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        epoch = int(epoch_row["authority_epoch"] or 0) if epoch_row is not None else 0
        epoch = max(epoch, self._file_authority_epoch(plugin_id))
        return removed is not None, epoch

    def _plugin_removed(self, plugin_id: str) -> bool:
        removed, _epoch = self._plugin_removal_record(plugin_id)
        return removed

    def _plugin_authority_epoch(self, plugin_id: str) -> int:
        _removed, epoch = self._plugin_removal_record(plugin_id)
        return epoch

    def _clear_removed_plugin_authority(self, conn: sqlite3.Connection, now: str) -> set[str]:
        """Drop restored rows for a removed plugin. The tombstone stays."""
        rows = conn.execute("SELECT plugin_id FROM plugin_removals").fetchall()
        removed = {str(row["plugin_id"]) for row in rows if str(row["plugin_id"] or "")}
        for plugin_id in removed:
            conn.execute("DELETE FROM plugin_status WHERE plugin_id = ?", (plugin_id,))
            conn.execute("DELETE FROM plugin_permission_grants WHERE plugin_id = ?", (plugin_id,))
            conn.execute(
                """
                UPDATE plugin_delegations
                SET state = 'revoked', updated_at = ?
                WHERE state = 'active'
                  AND (grantee_plugin_id = ? OR grantor_plugin_id = ?)
                """,
                (now, plugin_id, plugin_id),
            )
            conn.execute(
                "DELETE FROM room_plugin_assignments WHERE plugin_id = ?",
                (plugin_id,),
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS plugin_network_scopes (
                    plugin_id TEXT PRIMARY KEY,
                    scope_json TEXT NOT NULL,
                    package_digest TEXT,
                    authority_epoch INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "DELETE FROM plugin_network_scopes WHERE plugin_id = ?",
                (plugin_id,),
            )
            self._delete_plugin_file_scope(conn, plugin_id)
        return removed

    def _plugin_runtime_contract(self, plugin: dict[str, Any]) -> dict[str, Any]:
        contract = plugin.get("runtime_contract")
        if isinstance(contract, dict):
            return dict(contract)
        return {}

    def _plugin_execution_contract(self, plugin: dict[str, Any]) -> dict[str, Any]:
        contract = self._plugin_runtime_contract(plugin)
        execution = contract.get("execution")
        if isinstance(execution, dict):
            return dict(execution)
        return {"mode": "manifest_only"}

    def _plugin_runtime_contract_errors(self, plugin: dict[str, Any]) -> list[str]:
        plugin_id = str(plugin.get("plugin_id") or "")
        errors: list[str] = []
        if not plugin_id:
            return ["missing_plugin_id"]
        if ".." in plugin_id or "/" in plugin_id or "\\" in plugin_id:
            errors.append("invalid_plugin_id")
        elif not all(ch.isalnum() or ch in {"_", "-"} for ch in plugin_id):
            errors.append("invalid_plugin_id")
        contract = self._plugin_runtime_contract(plugin)
        if contract.get("sandbox_required") is not True:
            errors.append("sandbox_required")
        if str(contract.get("filesystem_access") or "") != "plugin_only":
            errors.append("filesystem_access_plugin_only")
        if str(contract.get("interop_mode") or "") != "engine_pipes_only":
            errors.append("interop_mode_engine_pipes_only")
        if str(contract.get("host_api_access") or "") != "declared_only":
            errors.append("host_api_access_declared_only")
        storage = contract.get("storage")
        if not isinstance(storage, dict):
            errors.append("storage_contract_missing")
            return errors
        if str(storage.get("scope") or "") != "plugin":
            errors.append("storage_scope_plugin")
        storage_kind = str(storage.get("kind") or "")
        if storage_kind not in {"sqlite", "none"}:
            errors.append("storage_kind_invalid")
        if storage_kind == "sqlite":
            filename = str(storage.get("default_filename") or "").strip()
            if not filename:
                errors.append("storage_filename_missing")
            elif "/" in filename or "\\" in filename or ".." in filename:
                errors.append("storage_filename_invalid")
        execution = self._plugin_execution_contract(plugin)
        mode = str(execution.get("mode") or "").strip()
        if mode not in {"manifest_only", "subprocess_json_pipe"}:
            errors.append("execution_mode_invalid")
            return errors
        if mode == "subprocess_json_pipe":
            if not bubblewrap_available():
                errors.append("bubblewrap_unavailable")
            if str(execution.get("host_api_transport") or "") != "stdio_json":
                errors.append("host_api_transport_stdio_json_required")
            if str(execution.get("network_access") or "") != "none":
                errors.append("network_access_none_required")
            if str(execution.get("filesystem_write_scope") or "") != "plugin_data":
                errors.append("filesystem_write_scope_plugin_data_required")
            runtime_name = str(execution.get("runtime") or "python").strip()
            if runtime_name not in {"python", "executable"}:
                errors.append("runtime_rejected")
            entrypoint = str(execution.get("entrypoint") or "").strip()
            if not entrypoint:
                errors.append("entrypoint_missing")
            else:
                entrypoint_path = Path(entrypoint)
                if entrypoint_path.is_absolute() or ".." in entrypoint_path.parts:
                    errors.append("entrypoint_invalid")
            arguments = execution.get("arguments") or []
            if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
                errors.append("arguments_invalid")
            timeout_seconds = int(execution.get("timeout_seconds") or 15)
            if timeout_seconds <= 0 or timeout_seconds > 300:
                errors.append("timeout_seconds_invalid")
            plugin_root = self._plugin_root_dir(plugin_id)
            if not plugin_root.is_dir():
                errors.append("plugin_root_missing")
            else:
                try:
                    self._plugin_sandbox_runner(plugin)
                except PluginSandboxError as exc:
                    errors.append(redact_platform_secret_text(str(exc)))
        if self._dependency_key(plugin) is None:
            errors.append("plugin_dependency_invalid")
        unknown_permissions = self._plugin_unknown_permissions(plugin)
        if unknown_permissions:
            errors.append(f"unknown_permissions:{','.join(unknown_permissions)}")
        return errors

    def _plugin_storage_contract(self, plugin: dict[str, Any]) -> dict[str, Any]:
        plugin_id = str(plugin.get("plugin_id") or "")
        contract = self._plugin_runtime_contract(plugin)
        storage = contract.get("storage")
        storage_dir = self._plugin_data_dir(plugin_id)
        state_db = None
        if isinstance(storage, dict) and str(storage.get("kind") or "") == "sqlite":
            filename = str(storage.get("default_filename") or "").strip()
            if filename:
                state_db = str((storage_dir / filename).resolve())
        return {
            "data_dir": str(storage_dir.resolve()),
            "state_db": state_db,
        }

    def _plugin_runtime_descriptor(self, plugin: dict[str, Any]) -> dict[str, Any]:
        plugin_id = str(plugin.get("plugin_id") or "")
        execution = self._plugin_execution_contract(plugin)
        plugin_root = self._plugin_root_dir(plugin_id)
        entrypoint = str(execution.get("entrypoint") or "").strip()
        mode = str(execution.get("mode") or "manifest_only")
        if mode == "subprocess_json_pipe" and bubblewrap_available():
            sandbox_backend = "bubblewrap"
        elif mode == "subprocess_json_pipe":
            sandbox_backend = "unavailable"
        else:
            sandbox_backend = "none"
        runtime_name = "none"
        if mode == "subprocess_json_pipe":
            runtime_name = str(execution.get("runtime") or "python").strip() or "python"
        return {
            "execution_mode": mode,
            "runtime": runtime_name,
            "sandbox_backend": sandbox_backend,
            "plugin_root": str(plugin_root.resolve()),
            "entrypoint": entrypoint,
            "bubblewrap_available": bubblewrap_available(),
        }

    def _plugin_declared_permissions(self, plugin: dict[str, Any]) -> list[dict[str, Any]]:
        declared = plugin.get("permission_requirements") or []
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for entry in declared:
            if isinstance(entry, str):
                permission_id = entry.strip()
                if not permission_id or permission_id in seen:
                    continue
                seen.add(permission_id)
                canonical = canonical_plugin_permission(permission_id)
                items.append({
                    "permission_id": permission_id,
                    "label": str(canonical.get("label") if canonical else permission_id),
                    "description": str(canonical.get("description") if canonical else ""),
                    "grant_mode": self._bounded_grant_mode(
                        permission_id,
                        str(canonical.get("grant_mode") if canonical else "prompt"),
                    ),
                    "risk_level": str(canonical.get("risk_level") if canonical else "unknown"),
                    "required": True,
                })
            elif isinstance(entry, dict):
                permission_id = str(entry.get("permission_id") or entry.get("name") or "").strip()
                if not permission_id or permission_id in seen:
                    continue
                seen.add(permission_id)
                canonical = canonical_plugin_permission(permission_id)
                requested_mode = str(
                    entry.get("grant_mode") or (canonical.get("grant_mode") if canonical else "prompt")
                )
                items.append({
                    "permission_id": permission_id,
                    "label": str(entry.get("label") or (canonical.get("label") if canonical else permission_id)),
                    "description": str(entry.get("description") or (canonical.get("description") if canonical else "")),
                    "grant_mode": self._bounded_grant_mode(permission_id, requested_mode),
                    "risk_level": str(entry.get("risk_level") or (canonical.get("risk_level") if canonical else "unknown")),
                    "required": bool(entry.get("required", True)),
                })
        return items

    def _bounded_grant_mode(self, permission_id: str, requested: str) -> str:
        """A package can ask for a prompt. It cannot turn a prompt permission into a default."""
        canonical = canonical_plugin_permission(permission_id)
        canonical_mode = str((canonical or {}).get("grant_mode") or "prompt")
        if canonical_mode != "default":
            return "prompt"
        if str(requested or "").strip() == "prompt":
            return "prompt"
        return "default"

    def _dependency_key(self, manifest: dict[str, Any]) -> tuple[str, ...] | None:
        try:
            return tuple(dependency_identity(manifest))
        except PluginPackageError:
            return None

    def _plugin_dependencies_changed(
        self,
        prior: dict[str, Any],
        current: dict[str, Any],
    ) -> bool:
        """A new dependency set is not covered by the grants for the old one."""
        return self._dependency_key(prior) != self._dependency_key(current)

    def _request_grants_after_dependency_change(
        self,
        conn: sqlite3.Connection,
        *,
        plugin_id: str,
        manifest: dict[str, Any],
        now: str,
    ) -> None:
        """Ask again when a plugin has no package digest binding the old dependencies."""
        for entry in self._plugin_declared_permissions(manifest):
            permission_id = str(entry.get("permission_id") or "")
            if not permission_id:
                continue
            conn.execute(
                """
                INSERT INTO plugin_permission_grants (
                    plugin_id, permission_id, state, authority_epoch, updated_at
                ) VALUES (
                    ?, ?, 'requested',
                    COALESCE((SELECT authority_epoch FROM plugin_control WHERE plugin_id = ?), 0),
                    ?
                )
                ON CONFLICT(plugin_id, permission_id) DO UPDATE SET
                    state = CASE
                        WHEN plugin_permission_grants.state = 'granted' THEN 'requested'
                        ELSE plugin_permission_grants.state
                    END,
                    updated_at = CASE
                        WHEN plugin_permission_grants.state = 'granted' THEN excluded.updated_at
                        ELSE plugin_permission_grants.updated_at
                    END
                """,
                (plugin_id, permission_id, plugin_id, now),
            )

    def _pin_widened_grant(
        self,
        conn: sqlite3.Connection,
        *,
        plugin_id: str,
        permission_id: str,
        now: str,
    ) -> bool:
        """A looser grant_mode does not become a grant. An existing grant stays."""
        conn.execute(
            """
            INSERT INTO plugin_permission_grants (
                plugin_id, permission_id, state, authority_epoch, updated_at
            ) VALUES (
                ?, ?, 'requested',
                COALESCE((SELECT authority_epoch FROM plugin_control WHERE plugin_id = ?), 0),
                ?
            )
            ON CONFLICT(plugin_id, permission_id) DO NOTHING
            """,
            (plugin_id, permission_id, plugin_id, now),
        )
        row = conn.execute(
            """
            SELECT state FROM plugin_permission_grants
            WHERE plugin_id = ? AND permission_id = ?
            """,
            (plugin_id, permission_id),
        ).fetchone()
        return bool(row and str(row["state"]) == "granted")

    def _plugin_unknown_permissions(self, plugin: dict[str, Any]) -> list[str]:
        unknown: list[str] = []
        for item in self._plugin_declared_permissions(plugin):
            if canonical_plugin_permission(str(item.get("permission_id") or "")) is None:
                unknown.append(str(item["permission_id"]))
        return unknown

    def _plugin_permission_state_map(self, plugin_id: str) -> dict[str, dict[str, Any]]:
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT permission_id, state, package_digest, authority_epoch, updated_at
                FROM plugin_permission_grants
                WHERE plugin_id = ?
                ORDER BY permission_id
                """,
                (plugin_id,),
            ).fetchall()
        return {
            str(row["permission_id"]): {
                "state": str(row["state"]),
                "package_digest": str(row["package_digest"] or "") or None,
                "authority_epoch": int(row["authority_epoch"] or 0),
                "updated_at": str(row["updated_at"]),
            }
            for row in rows
        }

    def _plugin_manifest_record(self, plugin_id: str) -> dict[str, Any]:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT plugin_id, source, status, required, manifest_json, updated_at
                FROM plugin_status
                WHERE plugin_id = ?
                """,
                (plugin_id,),
            ).fetchone()
        if not row:
            raise RuntimeError(f"unknown_plugin:{plugin_id}")
        plugin = json.loads(row["manifest_json"] or "{}")
        return {
            "plugin_id": str(row["plugin_id"]),
            "source": str(row["source"]),
            "status": str(row["status"]),
            "required": bool(row["required"]),
            "manifest": plugin,
            "updated_at": str(row["updated_at"]),
        }

    def _enabled_executable_plugins_for_signal(self, signal_name: str) -> list[dict[str, Any]]:
        matches: list[dict[str, Any]] = []
        for item in self.list_plugins():
            if str(item.get("status") or "") != "enabled":
                continue
            manifest = dict(item.get("manifest") or {})
            runtime = dict(item.get("plugin_runtime") or {})
            signal_subscriptions = list((manifest.get("metadata") or {}).get("signal_subscriptions") or [])
            if signal_name not in signal_subscriptions:
                continue
            if str(runtime.get("execution_mode") or "") != "subprocess_json_pipe":
                continue
            matches.append(item)
        matches.sort(key=lambda item: str(item.get("plugin_id") or ""))
        return matches

    def _plugin_supports_signal(self, plugin: dict[str, Any], signal_name: str) -> bool:
        manifest = dict(plugin.get("manifest") or plugin)
        metadata = dict(manifest.get("metadata") or {})
        signal_subscriptions = list(metadata.get("signal_subscriptions") or [])
        runtime = dict(plugin.get("plugin_runtime") or self._plugin_runtime_descriptor(manifest))
        return (
            signal_name in signal_subscriptions
            and str(runtime.get("execution_mode") or "") == "subprocess_json_pipe"
        )

    def list_room_plugin_assignments(self, room_id: str) -> list[dict[str, Any]]:
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT room_id, signal_name, plugin_id, updated_at
                FROM room_plugin_assignments
                WHERE room_id = ?
                ORDER BY signal_name ASC
                """,
                (room_id,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            plugin_id = str(row["plugin_id"])
            plugin_display_name = plugin_id
            try:
                plugin_record = self._plugin_manifest_record(plugin_id)
                plugin_display_name = str(
                    (plugin_record.get("manifest") or {}).get("display_name") or plugin_id
                )
            except RuntimeError:
                pass
            items.append(
                {
                    "room_id": str(row["room_id"]),
                    "signal_name": str(row["signal_name"]),
                    "plugin_id": plugin_id,
                    "plugin_display_name": plugin_display_name,
                    "updated_at": str(row["updated_at"]),
                }
            )
        return items

    def set_room_plugin_assignment(
        self,
        *,
        room_id: str,
        signal_name: str,
        plugin_id: str | None = None,
    ) -> list[dict[str, Any]]:
        room_key = str(room_id or "").strip()
        signal_key = str(signal_name or "").strip()
        plugin_key = str(plugin_id or "").strip()
        if not room_key:
            raise RuntimeError("invalid_room_id")
        if not signal_key:
            raise RuntimeError("invalid_signal_name")
        if plugin_key:
            plugin_record = self._plugin_manifest_record(plugin_key)
            if str(plugin_record.get("status") or "") != "enabled":
                raise RuntimeError(f"plugin_not_enabled:{plugin_key}")
            if not self._plugin_supports_signal(plugin_record, signal_key):
                raise RuntimeError(f"plugin_signal_not_supported:{plugin_key}:{signal_key}")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            if plugin_key:
                conn.execute(
                    """
                    INSERT INTO room_plugin_assignments (room_id, signal_name, plugin_id, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(room_id, signal_name) DO UPDATE SET
                        plugin_id = excluded.plugin_id,
                        updated_at = excluded.updated_at
                    """,
                    (room_key, signal_key, plugin_key, now),
                )
            else:
                conn.execute(
                    """
                    DELETE FROM room_plugin_assignments
                    WHERE room_id = ? AND signal_name = ?
                    """,
                    (room_key, signal_key),
                )
            conn.commit()
        return self.list_room_plugin_assignments(room_key)

    def _assigned_plugin_for_signal(self, room_id: str, signal_name: str) -> str | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT plugin_id
                FROM room_plugin_assignments
                WHERE room_id = ? AND signal_name = ?
                """,
                (room_id, signal_name),
            ).fetchone()
        if not row:
            return None
        plugin_id = str(row["plugin_id"] or "").strip()
        if not plugin_id:
            return None
        plugin_record = self._plugin_manifest_record(plugin_id)
        if str(plugin_record.get("status") or "") != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{plugin_id}")
        if not self._plugin_supports_signal(plugin_record, signal_name):
            raise RuntimeError(f"plugin_signal_not_supported:{plugin_id}:{signal_name}")
        return plugin_id

    def _stored_package_digest(self, plugin_id: str) -> str | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT package_digest FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        if not row:
            return None
        value = str(row["package_digest"] or "").strip()
        return value or None

    def _plugin_binding_digest(self, plugin_id: str, manifest: dict[str, Any]) -> str | None:
        """Approved package identity when the installed tree still matches it.

        None means this plugin was not installed as a package. An empty string means
        the tree is missing, unapproved, or no longer the approved bytes.
        """
        approved = self._stored_package_digest(plugin_id)
        if not approved:
            return None
        root = self._plugin_root_dir(plugin_id)
        if not root.is_dir() or root.is_symlink():
            return ""
        try:
            live = package_digest(manifest, root)
        except PluginPackageError:
            return ""
        if live != approved:
            return ""
        return approved

    def _require_plugin_package(self, plugin_id: str, manifest: dict[str, Any] | None = None) -> None:
        if manifest is None:
            record = self._plugin_manifest_record(plugin_id)
            manifest = dict(record.get("manifest") or {})
        else:
            manifest = dict(manifest)
        manifest["plugin_id"] = plugin_id
        if self._plugin_binding_digest(plugin_id, manifest) == "":
            raise RuntimeError("plugin_package_changed")

    def _plugin_permissions(self, plugin: dict[str, Any]) -> list[dict[str, Any]]:
        plugin_id = str(plugin.get("plugin_id") or "")
        granted = self._plugin_permission_state_map(plugin_id)
        binding = self._plugin_binding_digest(plugin_id, plugin)
        removed, epoch = self._plugin_removal_record(plugin_id)
        items: list[dict[str, Any]] = []
        for declared in self._plugin_declared_permissions(plugin):
            stored = granted.get(declared["permission_id"], {})
            if stored and int(stored.get("authority_epoch") or 0) != epoch:
                stored = {}
            stored_state = str(stored.get("state") or "")
            if removed:
                state = "requested"
            elif binding is None and epoch > 0 and not stored_state:
                state = "requested"
            elif binding is None:
                default_state = "granted" if declared.get("grant_mode") == "default" else "requested"
                state = stored_state or default_state
            elif binding == "":
                state = stored_state if stored_state in {"denied", "revoked"} else "requested"
            else:
                stored_digest = str(stored.get("package_digest") or "")
                if stored_digest == binding and stored_state:
                    state = stored_state
                else:
                    state = "requested"
            items.append({
                **declared,
                "state": state,
                "granted": state == "granted",
                "updated_at": stored.get("updated_at"),
            })
        return items

    def _plugin_missing_required_permissions(self, plugin: dict[str, Any]) -> list[str]:
        missing: list[str] = []
        for permission in self._plugin_permissions(plugin):
            if permission.get("required") and permission.get("state") != "granted":
                missing.append(str(permission["permission_id"]))
        return missing

    def _ensure_plugin_storage(self, plugin: dict[str, Any]) -> None:
        contract = self._plugin_storage_contract(plugin)
        data_dir = Path(contract["data_dir"])
        data_dir.mkdir(parents=True, exist_ok=True)
        state_db = contract.get("state_db")
        if isinstance(state_db, str) and state_db:
            Path(state_db).touch(exist_ok=True)


    def _plugin_session_id(self, runner: PluginSandboxRunner) -> str:
        spec = getattr(runner, "spec", None)
        return str(getattr(spec, "plugin_id", "") or "")

    def _plugin_tree_nbytes(self, root: Path) -> int:
        if not root.exists() or root.is_symlink():
            return 0
        total = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            kept: list[str] = []
            for name in dirnames:
                if not (Path(dirpath) / name).is_symlink():
                    kept.append(name)
            dirnames[:] = kept
            for name in filenames:
                try:
                    info = os.lstat(os.path.join(dirpath, name))
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    total += int(info.st_size)
        return total

    def _plugin_storage_nbytes(self) -> int:
        """Regular files in every plugin data directory. Symlink targets are not counted."""
        root = self.paths.plugins_installed_dir
        if not root.exists() or root.is_symlink():
            return 0
        total = 0
        try:
            children = list(root.iterdir())
        except OSError:
            return 0
        for child in children:
            if child.is_symlink() or not child.is_dir():
                continue
            total += self._plugin_tree_nbytes(child / "data")
        return total

    def _load_plugin_emergency_stops(self) -> None:
        """A disable survives restart. The plugin stays stopped until recovery is acknowledged."""
        try:
            with self._connect(self.paths.state_db) as conn:
                rows = conn.execute(
                    """
                    SELECT plugin_id, generation
                    FROM plugin_control
                    WHERE recovery_required = 1
                    """
                ).fetchall()
        except (OSError, sqlite3.Error):
            return
        with self._plugin_sessions_lock:
            for row in rows:
                plugin_id = str(row["plugin_id"])
                self._plugin_emergency_disabled.add(plugin_id)
                self._plugin_generation[plugin_id] = int(row["generation"] or 0)

    def _plugin_call_state(self) -> dict[str, Any]:
        state = getattr(self._plugin_call_local, "state", None)
        if not isinstance(state, dict):
            state = {"generation": {}, "delegations": []}
            self._plugin_call_local.state = state
        return state

    def _plugin_is_emergency_stopped(self, plugin_id: str) -> bool:
        with self._plugin_sessions_lock:
            return str(plugin_id or "") in self._plugin_emergency_disabled

    def _plugin_generation_is_stale(self, plugin_id: str, generation: int) -> bool:
        with self._plugin_sessions_lock:
            current = int(self._plugin_generation.get(str(plugin_id or ""), 0))
        return current != int(generation)

    def _plugin_recorded_status(self, plugin_id: str) -> str:
        if self._plugin_removed(plugin_id):
            return "removed"
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT status FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
        if not row:
            return ""
        return str(row["status"] or "")

    def _plugin_effect_permission_ids(
        self,
        action_id: str,
        permission_ids: tuple[str, ...],
    ) -> tuple[str, ...]:
        if permission_ids:
            return permission_ids
        mapped = _PLUGIN_ACTION_PERMISSIONS.get(action_id)
        if mapped:
            return (mapped,)
        return ()

    def _plugin_permission_currently_granted(self, plugin_id: str, permission_id: str) -> bool:
        try:
            record = self._plugin_manifest_record(plugin_id)
        except RuntimeError:
            return False
        plugin = dict(record.get("manifest") or {})
        plugin["plugin_id"] = plugin_id
        for item in self._plugin_permissions(plugin):
            if str(item.get("permission_id") or "") == permission_id:
                return str(item.get("state") or "") == "granted"
        return False

    def _plugin_effect_revocation(
        self,
        plugin_id: str,
        action_id: str,
        permission_ids: tuple[str, ...] = (),
    ) -> str | None:
        """A disable, a lost grant, or a revoked delegation that landed after this call began.

        Installed is not enough. The external call runs only while this plugin is still enabled
        and every permission the action used is still granted.
        """
        state = getattr(self._plugin_call_local, "state", None)
        generation = None
        if isinstance(state, dict):
            raw = dict(state.get("generation") or {}).get(plugin_id)
            if raw is not None:
                generation = int(raw)
        if generation is not None and self._plugin_generation_is_stale(plugin_id, generation):
            return "plugin_disabled"
        if self._plugin_is_emergency_stopped(plugin_id) or self._plugin_recorded_status(plugin_id) != "enabled":
            return "plugin_disabled"
        if isinstance(state, dict):
            for guard in list(state.get("delegations") or []):
                if str(guard.get("grantor") or "") != plugin_id:
                    continue
                if str(guard.get("action") or "") != action_id:
                    continue
                grantee = str(guard.get("grantee") or "")
                if self._plugin_is_emergency_stopped(grantee) or not self._plugin_status_enabled(grantee):
                    return "plugin_disabled"
                current = self._active_plugin_delegation(
                    grantee_plugin_id=grantee,
                    grantor_plugin_id=plugin_id,
                    action_id=action_id,
                )
                if current is None or str(current.get("delegation_id") or "") != str(guard.get("delegation_id") or ""):
                    return "delegation_revoked"
        for permission_id in self._plugin_effect_permission_ids(action_id, permission_ids):
            if not self._plugin_permission_currently_granted(plugin_id, permission_id):
                return "permission_revoked"
        return None

    def _begin_plugin_host_call(self, plugin_id: str) -> int:
        """Hold one in-flight host call. A full plugin still leaves room for a neighbor."""
        plugin_id = str(plugin_id or "")
        with self._plugin_sessions_lock:
            if self._closed:
                raise RuntimeError("runtime_closed")
            if plugin_id in self._plugin_emergency_disabled:
                raise RuntimeError("plugin_disabled")
            current = int(self._plugin_host_calls.get(plugin_id, 0))
            total = sum(self._plugin_host_calls.values())
            if current >= MAX_PLUGIN_HOST_CALLS:
                raise RuntimeError("plugin_host_call_budget")
            if total >= MAX_CLIENT_PLUGIN_HOST_CALLS:
                raise RuntimeError("plugin_tenant_host_call_budget")
            self._plugin_host_calls[plugin_id] = current + 1
            return int(self._plugin_generation.get(plugin_id, 0))

    def _end_plugin_host_call(self, plugin_id: str) -> None:
        plugin_id = str(plugin_id or "")
        with self._plugin_sessions_lock:
            current = int(self._plugin_host_calls.get(plugin_id, 0))
            if current <= 1:
                self._plugin_host_calls.pop(plugin_id, None)
            else:
                self._plugin_host_calls[plugin_id] = current - 1

    def _begin_plugin_session(self, runner: PluginSandboxRunner) -> int:
        """Reserve one session and its message queue. Returns the queue size for this session."""
        plugin_id = self._plugin_session_id(runner)
        with self._plugin_sessions_lock:
            if self._closed:
                runner.cancel()
                raise RuntimeError("runtime_closed")
            if plugin_id in self._plugin_emergency_disabled:
                runner.cancel()
                raise RuntimeError("plugin_disabled")
            same = sum(1 for item in self._plugin_sessions if self._plugin_session_id(item) == plugin_id)
            if same >= MAX_PLUGIN_SESSIONS:
                raise RuntimeError("plugin_session_budget")
            if len(self._plugin_sessions) >= MAX_CLIENT_PLUGIN_SESSIONS:
                raise RuntimeError("plugin_tenant_session_budget")
            used_plugin = sum(
                reserved
                for owner, reserved in self._plugin_session_messages.values()
                if owner == plugin_id
            )
            used_tenant = sum(reserved for _owner, reserved in self._plugin_session_messages.values())
            reserve = MAX_PLUGIN_SESSION_MESSAGES
            if (
                used_plugin + reserve > MAX_PLUGIN_QUEUED_MESSAGES
                or used_tenant + reserve > MAX_CLIENT_PLUGIN_MESSAGES
            ):
                raise RuntimeError("plugin_queue_budget")
            if self._plugin_storage_nbytes() > MAX_CLIENT_PLUGIN_STORAGE_BYTES:
                raise RuntimeError("plugin_storage_budget")
            self._plugin_sessions.add(runner)
            self._plugin_session_messages[id(runner)] = (plugin_id, reserve)
            return reserve

    def _end_plugin_session(self, runner: PluginSandboxRunner) -> None:
        with self._plugin_sessions_lock:
            self._plugin_sessions.discard(runner)
            self._plugin_session_messages.pop(id(runner), None)

    def _run_plugin_session(
        self,
        runner: PluginSandboxRunner,
        host_handler: Any,
        *,
        max_messages: int = 128,
    ) -> list[dict[str, Any]]:
        """Run one plugin session and stop it if the runtime closes."""
        reserved = self._begin_plugin_session(runner)
        try:
            return runner.run_session(host_handler, max_messages=min(max_messages, reserved))
        finally:
            self._end_plugin_session(runner)

    def _plugin_sandbox_runner(self, plugin: dict[str, Any]) -> PluginSandboxRunner:
        plugin_id = str(plugin.get("plugin_id") or "")
        storage = self._plugin_storage_contract(plugin)
        state_db = storage.get("state_db")
        return PluginSandboxRunner.from_manifest(
            plugin_id=plugin_id,
            plugin_root=self._plugin_root_dir(plugin_id),
            plugin_data_dir=Path(storage["data_dir"]),
            state_db=Path(state_db) if isinstance(state_db, str) and state_db else None,
            execution_contract=self._plugin_execution_contract(plugin),
        )

    def _plugin_host_context(
        self,
        *,
        plugin: dict[str, Any],
        activation_scope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plugin_id = str(plugin.get("plugin_id") or "")
        runtime = self._plugin_runtime_descriptor(plugin)
        storage = self._plugin_storage_contract(plugin)
        catalog = plugin_action_catalog()
        status = "unknown"
        if plugin_id:
            try:
                status = str(self._plugin_manifest_record(plugin_id).get("status") or "unknown")
            except RuntimeError:
                status = "unknown"
        sandbox_status = "available" if bubblewrap_available() else "unavailable"
        return {
            "plugin_id": plugin_id,
            "plugin_version": str(plugin.get("version") or ""),
            "execution_mode": runtime.get("execution_mode"),
            "trust_tier": str((plugin.get("signature_metadata") or {}).get("trust_tier") or "local_dev"),
            "sandbox_backend": runtime.get("sandbox_backend"),
            "sandbox_status": sandbox_status,
            "available_permissions": [
                item["permission_id"]
                for item in self._plugin_permissions(plugin)
                if item.get("state") == "granted"
            ],
            "data_dir": "/plugin/data",
            "state_db_path": (
                f"/plugin/data/{Path(str(storage.get('state_db') or '')).name}"
                if storage.get("state_db")
                else None
            ),
            "host_capabilities": [
                "host.get_context",
                "host.get_permissions",
                "signal.subscribe",
                "action.execute",
                "plugin.call",
                "event.ack",
            ],
            "host_actions": [item["action_id"] for item in catalog],
            "action_schemas": catalog,
            "lifecycle": {
                "status": status,
                "execution_mode": str(runtime.get("execution_mode") or ""),
                "sandbox_status": sandbox_status,
            },
            "activation_scope": dict(activation_scope or {}),
        }

    def _plugin_host_permissions(self, plugin: dict[str, Any]) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for item in self._plugin_permissions(plugin):
            reason_if_blocked = ""
            state = str(item.get("state") or "requested")
            if state != "granted":
                reason_if_blocked = "permission_not_granted"
            items.append(
                {
                    "permission_id": str(item["permission_id"]),
                    "state": state,
                    "required": bool(item.get("required")),
                    "reason_if_blocked": reason_if_blocked,
                }
            )
        return items

    def _plugin_permission_granted(
        self,
        permission_map: dict[str, dict[str, Any]],
        permission_id: str,
    ) -> bool:
        return str((permission_map.get(permission_id) or {}).get("state") or "") == "granted"

    def _live_plugin_permission_map(self, plugin_id: str) -> dict[str, dict[str, Any]]:
        """Read this plugin's grants now. A map copied at session start is not authority."""
        if self._plugin_removed(plugin_id):
            raise RuntimeError("plugin_removed")
        record = self._plugin_manifest_record(plugin_id)
        if str(record.get("status") or "") != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{plugin_id}")
        plugin = dict(record.get("manifest") or {})
        plugin["plugin_id"] = plugin_id
        return {item["permission_id"]: item for item in self._plugin_host_permissions(plugin)}

    def _plugin_session_actor(self) -> dict[str, str]:
        session = self._local_active_session() or {}
        return {
            "identity_id": str(session.get("identity_id") or "").strip(),
            "participant_id": str(session.get("participant_id") or "").strip(),
            "profile_id": str(session.get("local_session_id") or "").strip(),
        }

    def _reject_plugin_actor_claims(self, action_params: dict[str, Any]) -> None:
        actor = self._plugin_session_actor()
        claim_keys = {
            "identity_id": ("identity_id", "sender_identity_id"),
            "participant_id": ("participant_id", "sender_participant_id"),
            "profile_id": ("profile_id",),
        }
        for field_name, keys in claim_keys.items():
            expected = actor[field_name]
            for key in keys:
                supplied = str(action_params.get(key) or "").strip()
                if not supplied:
                    continue
                if not expected or supplied != expected:
                    raise RuntimeError(f"identity_mismatch:{field_name}")

    def _plugin_bound_resource(self, *, supplied: str, bound: str, field_name: str) -> str:
        """Use the session's resource. A plugin cannot name one the session did not open."""
        supplied_value = str(supplied or "").strip()
        bound_value = str(bound or "").strip()
        if not bound_value or (supplied_value and supplied_value != bound_value):
            raise RuntimeError(f"scope_mismatch:{field_name}")
        return bound_value

    def _plugin_scoped_peer(self, *, supplied: str, bound: str, field_name: str) -> str:
        """Use the session's peer. A plugin cannot name one the session did not open."""
        supplied_value = str(supplied or "").strip()
        bound_value = str(bound or "").strip()
        if not bound_value or (supplied_value and supplied_value != bound_value):
            raise RuntimeError(f"scope_mismatch:{field_name}")
        return bound_value

    def _plugin_scoped_stream(
        self,
        *,
        plugin_id: str,
        stream_id: str,
        bound_identity_id: str,
    ) -> dict[str, Any]:
        """Use one active stream for this plugin and the session's peer."""
        peer_identity_id = self._plugin_scoped_peer(
            supplied="",
            bound=bound_identity_id,
            field_name="target_identity_id",
        )
        matches = [
            item
            for item in self.list_user_datastreams(peer_identity_id=peer_identity_id, status="active")
            if str(item.get("stream_id") or "") == stream_id
        ]
        if len(matches) != 1:
            raise RuntimeError("scope_mismatch:stream_id")
        stream = dict(matches[0])
        owner = str(stream.get("plugin_id") or "").strip()
        peer = str(stream.get("peer_identity_id") or "").strip()
        if owner != plugin_id or peer != peer_identity_id:
            raise RuntimeError("scope_mismatch:stream_id")
        return stream

    def _plugin_owned_streams(
        self,
        *,
        plugin_id: str,
        peer_identity_id: str,
        status: str = "active",
    ) -> list[dict[str, Any]]:
        """Streams this plugin opened with the session's peer."""
        peer = self._plugin_scoped_peer(
            supplied="",
            bound=peer_identity_id,
            field_name="peer_identity_id",
        )
        owned: list[dict[str, Any]] = []
        for item in self.list_user_datastreams(peer_identity_id=peer, status=status):
            stream = dict(item)
            owner = str(stream.get("plugin_id") or "").strip()
            stream_peer = str(stream.get("peer_identity_id") or "").strip()
            if owner == plugin_id and stream_peer == peer:
                owned.append(stream)
        return owned

    def _reject_forged_plugin_identity(self, message: dict[str, Any], plugin_id: str) -> None:
        """The session plugin is the only plugin id this request may name."""
        claims: list[Any] = [message.get("plugin_id")]

        def _collect(value: Any) -> None:
            if not isinstance(value, dict):
                return
            claims.append(value.get("plugin_id"))
            scope = value.get("scope")
            if isinstance(scope, dict):
                claims.append(scope.get("plugin_id"))

        params = message.get("params")
        _collect(params)
        if isinstance(params, dict):
            _collect(params.get("params"))
        for claim in claims:
            if claim is None or claim == "":
                continue
            if str(claim).strip() != plugin_id:
                raise RuntimeError("plugin_id_mismatch")

    def _plugin_request_ttl(self, value: Any) -> int | None:
        if value is None or value == "":
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            raise RuntimeError("invalid_request_ttl")
        if value < 60 or value > 86400:
            raise RuntimeError("invalid_request_ttl")
        return value

    def _plugin_message_limit(self, value: Any) -> int:
        if value is None or value == "":
            return 100
        if isinstance(value, bool) or not isinstance(value, int):
            raise RuntimeError("invalid_limit")
        if value < 1 or value > 100:
            raise RuntimeError("invalid_limit")
        return value

    def _plugin_plain_reason(self, value: Any) -> str:
        text = " ".join(str(value or "").split())
        if plugin_text_claims_authority(text):
            return ""
        return text[:200]

    def _delegation_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "delegation_id": str(row["delegation_id"]),
            "grantee_plugin_id": str(row["grantee_plugin_id"]),
            "grantor_plugin_id": str(row["grantor_plugin_id"]),
            "permission_id": str(row["permission_id"]),
            "action_id": str(row["action_id"]),
            "state": str(row["state"]),
            "provenance": str(row["provenance"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _active_plugin_delegation(
        self,
        *,
        grantee_plugin_id: str,
        grantor_plugin_id: str,
        action_id: str,
    ) -> dict[str, Any] | None:
        """The owner record that lets one plugin ask another to run one action."""
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT delegation_id, grantee_plugin_id, grantor_plugin_id, permission_id,
                       action_id, state, provenance, grantor_epoch, grantee_epoch,
                       created_at, updated_at
                FROM plugin_delegations
                WHERE grantee_plugin_id = ?
                  AND grantor_plugin_id = ?
                  AND action_id = ?
                  AND state = 'active'
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (grantee_plugin_id, grantor_plugin_id, action_id),
            ).fetchone()
        if row is None:
            return None
        if self._plugin_removed(grantee_plugin_id) or self._plugin_removed(grantor_plugin_id):
            return None
        if int(row["grantor_epoch"] or 0) != self._plugin_authority_epoch(grantor_plugin_id):
            return None
        if int(row["grantee_epoch"] or 0) != self._plugin_authority_epoch(grantee_plugin_id):
            return None
        return self._delegation_row(row)

    def grant_plugin_delegation(
        self,
        *,
        grantee_plugin_id: str,
        grantor_plugin_id: str,
        action_id: str,
        provenance: str = "owner",
    ) -> dict[str, Any]:
        """Record that the owner allows one plugin to ask another for one action."""
        if str(provenance or "").strip() != "owner":
            raise RuntimeError("delegation_provenance_required")
        grantee = str(grantee_plugin_id or "").strip()
        grantor = str(grantor_plugin_id or "").strip()
        action = str(action_id or "").strip()
        if not grantee or not grantor or grantee == grantor:
            raise RuntimeError("delegation_denied")
        if self._plugin_removed(grantee) or self._plugin_removed(grantor):
            raise RuntimeError("plugin_removed")
        permission_id = _PLUGIN_ACTION_PERMISSIONS.get(action)
        if not permission_id:
            raise RuntimeError(f"unsupported_action:{action}")
        self._plugin_manifest_record(grantee)
        grantor_record = self._plugin_manifest_record(grantor)
        if str(grantor_record.get("status") or "") != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{grantor}")
        permission_map = self._live_plugin_permission_map(grantor)
        if not self._plugin_permission_granted(permission_map, permission_id):
            raise RuntimeError(f"permission_denied:{permission_id}")
        existing = self._active_plugin_delegation(
            grantee_plugin_id=grantee,
            grantor_plugin_id=grantor,
            action_id=action,
        )
        if existing is not None:
            return existing
        now = _utcnow()
        delegation_id = _uuid()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO plugin_delegations (
                    delegation_id, grantee_plugin_id, grantor_plugin_id, permission_id,
                    action_id, state, provenance, grantor_epoch, grantee_epoch,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'active', 'owner', ?, ?, ?, ?)
                """,
                (
                    delegation_id,
                    grantee,
                    grantor,
                    permission_id,
                    action,
                    self._plugin_authority_epoch(grantor),
                    self._plugin_authority_epoch(grantee),
                    now,
                    now,
                ),
            )
            conn.commit()
        recorded = self._active_plugin_delegation(
            grantee_plugin_id=grantee,
            grantor_plugin_id=grantor,
            action_id=action,
        )
        if recorded is None:
            raise RuntimeError("delegation_denied")
        return recorded

    def revoke_plugin_delegation(self, *, delegation_id: str) -> dict[str, Any]:
        """Stop one owner delegation. A later call cannot use it."""
        key = str(delegation_id or "").strip()
        if not key:
            raise RuntimeError("unknown_delegation")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT delegation_id, grantee_plugin_id, grantor_plugin_id, permission_id,
                       action_id, state, provenance, created_at, updated_at
                FROM plugin_delegations
                WHERE delegation_id = ?
                """,
                (key,),
            ).fetchone()
            if row is None:
                raise RuntimeError("unknown_delegation")
            if str(row["state"]) == "active":
                conn.execute(
                    """
                    UPDATE plugin_delegations
                    SET state = 'revoked', updated_at = ?
                    WHERE delegation_id = ? AND state = 'active'
                    """,
                    (now, key),
                )
                conn.commit()
                row = conn.execute(
                    """
                    SELECT delegation_id, grantee_plugin_id, grantor_plugin_id, permission_id,
                           action_id, state, provenance, created_at, updated_at
                    FROM plugin_delegations
                    WHERE delegation_id = ?
                    """,
                    (key,),
                ).fetchone()
        return self._delegation_row(row)

    def _reject_foreign_plugin_target(self, action_params: dict[str, Any], plugin_id: str) -> None:
        """A normal action cannot name a plugin other than the session plugin."""
        for key in ("target_plugin_id", "grantor_plugin_id", "delegate_plugin_id"):
            supplied = str(action_params.get(key) or "").strip()
            if supplied and supplied != plugin_id:
                raise RuntimeError("delegation_denied")

    def _delegated_plugin_action(
        self,
        *,
        grantee_plugin_id: str,
        grantor_plugin_id: str,
        action_id: str,
        action_params: dict[str, Any],
        default_room_id: str = "",
        default_join_request_id: str = "",
        default_identity_id: str = "",
    ) -> dict[str, Any]:
        """Run one action as the grantor when the owner delegation is still active."""
        grantee = str(grantee_plugin_id or "").strip()
        grantor = str(grantor_plugin_id or "").strip()
        action = str(action_id or "").strip()
        if not grantee or not grantor or grantee == grantor:
            raise RuntimeError("delegation_denied")
        if action not in _PLUGIN_ACTION_PERMISSIONS:
            raise RuntimeError(f"unsupported_action:{action}")
        first = self._active_plugin_delegation(
            grantee_plugin_id=grantee,
            grantor_plugin_id=grantor,
            action_id=action,
        )
        if first is None:
            raise RuntimeError("delegation_denied")
        current = self._active_plugin_delegation(
            grantee_plugin_id=grantee,
            grantor_plugin_id=grantor,
            action_id=action,
        )
        if current is None or current["delegation_id"] != first["delegation_id"]:
            raise RuntimeError("delegation_revoked")
        cleaned = dict(action_params)
        for key in ("target_plugin_id", "grantor_plugin_id", "delegate_plugin_id", "plugin_id"):
            cleaned.pop(key, None)
        supplied_relay = str(cleaned.get("relay_mode") or "").strip().lower()
        if supplied_relay and supplied_relay != "auto":
            raise RuntimeError("delegation_denied")
        cleaned.pop("relay_mode", None)
        guard = {
            "grantee": grantee,
            "grantor": grantor,
            "action": action,
            "delegation_id": str(current["delegation_id"]),
        }
        state = self._plugin_call_state()
        state["delegations"].append(guard)
        try:
            if self._plugin_is_emergency_stopped(grantee) or not self._plugin_status_enabled(grantee):
                raise RuntimeError("plugin_disabled")
            result = self._execute_plugin_host_action(
                plugin_id=grantor,
                action_id=action,
                action_params=cleaned,
                default_room_id=default_room_id,
                default_join_request_id=default_join_request_id,
                default_identity_id=default_identity_id,
            )
        finally:
            if state["delegations"] and state["delegations"][-1] is guard:
                state["delegations"].pop()
            else:
                state["delegations"] = [item for item in state["delegations"] if item is not guard]
        payload = dict(result)
        payload["delegation"] = {
            "delegation_id": current["delegation_id"],
            "grantee_plugin_id": grantee,
            "grantor_plugin_id": grantor,
            "permission_id": current["permission_id"],
            "action_id": action,
            "provenance": current["provenance"],
        }
        return payload

    def _plugin_delegation_request(
        self,
        *,
        grantee_plugin_id: str,
        op: str,
        params: dict[str, Any],
        default_room_id: str = "",
        default_join_request_id: str = "",
        default_identity_id: str = "",
    ) -> dict[str, Any]:
        """A plugin cannot grant itself another plugin's authority."""
        if op in _PLUGIN_DELEGATION_GRANT_OPS:
            raise RuntimeError("delegation_denied")
        if op not in _PLUGIN_DELEGATION_OPS:
            raise RuntimeError("unsupported_op")
        grantor = str(params.get("target_plugin_id") or params.get("grantor_plugin_id") or "").strip()
        action_id = str(params.get("action_id") or "").strip()
        action_params = params.get("params") or {}
        if not isinstance(action_params, dict):
            raise RuntimeError("delegation_denied")
        return self._delegated_plugin_action(
            grantee_plugin_id=grantee_plugin_id,
            grantor_plugin_id=grantor,
            action_id=action_id,
            action_params=dict(action_params),
            default_room_id=default_room_id,
            default_join_request_id=default_join_request_id,
            default_identity_id=default_identity_id,
        )

    def _plugin_effect_row(
        self,
        *,
        plugin_id: str,
        action_id: str,
        idempotency_key: str,
    ) -> sqlite3.Row | None:
        with self._connect(self.paths.state_db) as conn:
            return conn.execute(
                """
                SELECT attempt_id, plugin_id, action_id, idempotency_key, state, result_json
                FROM plugin_effect_attempts
                WHERE plugin_id = ? AND action_id = ? AND idempotency_key = ?
                """,
                (plugin_id, action_id, idempotency_key),
            ).fetchone()

    def _plugin_effect_view(self, row: sqlite3.Row) -> dict[str, Any]:
        """A stored attempt. Started means the external call may already have happened."""
        if str(row["state"]) == "cancelled":
            return {
                "effect_outcome": "cancelled",
                "idempotency_key": str(row["idempotency_key"]),
                "attempt_id": str(row["attempt_id"]),
                "action_id": str(row["action_id"]),
                "plugin_id": str(row["plugin_id"]),
            }
        if str(row["state"]) == "committed":
            try:
                stored = json.loads(str(row["result_json"] or "{}"))
            except json.JSONDecodeError:
                stored = None
            if isinstance(stored, dict):
                payload = dict(stored)
                payload["effect_outcome"] = "replayed"
                payload["idempotency_key"] = str(row["idempotency_key"])
                payload["attempt_id"] = str(row["attempt_id"])
                return payload
        return {
            "effect_outcome": "uncertain",
            "idempotency_key": str(row["idempotency_key"]),
            "attempt_id": str(row["attempt_id"]),
            "action_id": str(row["action_id"]),
            "plugin_id": str(row["plugin_id"]),
        }

    def _begin_plugin_effect(
        self,
        *,
        plugin_id: str,
        action_id: str,
        idempotency_key: str,
    ) -> str:
        """Record the attempt before the external call. Empty means the row already exists."""
        attempt_id = _uuid()
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO plugin_effect_attempts (
                        attempt_id, plugin_id, action_id, idempotency_key, state,
                        result_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, 'started', '{}', ?, ?)
                    """,
                    (attempt_id, plugin_id, action_id, idempotency_key, now, now),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                return ""
        return attempt_id

    def _commit_plugin_effect(self, attempt_id: str, result: dict[str, Any]) -> None:
        now = _utcnow()
        payload = json.dumps(result, sort_keys=True, default=str)
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE plugin_effect_attempts
                SET state = 'committed', result_json = ?, updated_at = ?
                WHERE attempt_id = ? AND state = 'started'
                """,
                (payload, now, attempt_id),
            )
            conn.commit()

    def _cancel_started_plugin_effect(self, attempt_id: str) -> None:
        """The external call has not run. A later retry must not send it."""
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE plugin_effect_attempts
                SET state = 'cancelled', updated_at = ?
                WHERE attempt_id = ? AND state = 'started'
                """,
                (now, attempt_id),
            )
            conn.commit()

    def _invoke_guarded_plugin_effect(
        self,
        *,
        plugin_id: str,
        action_id: str,
        call: Any,
        permission_ids: tuple[str, ...] = (),
    ) -> Any:
        """Refuse the external call when disable or revocation landed after it was queued."""
        reason = self._plugin_effect_revocation(plugin_id, action_id, permission_ids)
        if reason:
            raise RuntimeError(reason)
        return call()

    def _finish_plugin_effect(
        self,
        *,
        plugin_id: str,
        action_id: str,
        idempotency_key: str,
        availability: str,
        call: Any,
        permission_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Run one external effect. The same key does not run it again."""
        if availability == "unavailable":
            raw = self._invoke_guarded_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                call=call,
                permission_ids=permission_ids,
            )
            if not isinstance(raw, dict):
                raise RuntimeError("effect_uncertain")
            result = dict(raw)
            result["effect_outcome"] = "unconfirmed"
            result["idempotency"] = "unavailable"
            if self._plugin_effect_revocation(plugin_id, action_id, permission_ids):
                result["authority"] = "revoked_after_effect"
            return result
        if not idempotency_key:
            raise RuntimeError("invalid_idempotency_key")
        existing = self._plugin_effect_row(
            plugin_id=plugin_id,
            action_id=action_id,
            idempotency_key=idempotency_key,
        )
        if existing is not None:
            return self._plugin_effect_view(existing)
        attempt_id = self._begin_plugin_effect(
            plugin_id=plugin_id,
            action_id=action_id,
            idempotency_key=idempotency_key,
        )
        if not attempt_id:
            existing = self._plugin_effect_row(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=idempotency_key,
            )
            if existing is None:
                raise RuntimeError("effect_uncertain")
            return self._plugin_effect_view(existing)
        try:
            raw = self._invoke_guarded_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                call=call,
                permission_ids=permission_ids,
            )
        except RuntimeError as exc:
            reason = str(exc) or "host_error"
            if reason in {"plugin_disabled", "delegation_revoked", "permission_revoked"}:
                self._cancel_started_plugin_effect(attempt_id)
                return {
                    "effect_outcome": "cancelled",
                    "reason": reason,
                    "idempotency_key": idempotency_key,
                    "attempt_id": attempt_id,
                    "action_id": action_id,
                    "plugin_id": plugin_id,
                }
            raise
        if not isinstance(raw, dict):
            raise RuntimeError("effect_uncertain")
        result = dict(raw)
        late = self._plugin_effect_revocation(plugin_id, action_id, permission_ids)
        if late:
            result["authority"] = "revoked_after_effect"
        self._commit_plugin_effect(attempt_id, result)
        result["effect_outcome"] = "committed"
        result["idempotency_key"] = idempotency_key
        result["attempt_id"] = attempt_id
        return result

    def _execute_plugin_host_action(
        self,
        *,
        plugin_id: str,
        action_id: str,
        action_params: dict[str, Any],
        default_room_id: str = "",
        default_join_request_id: str = "",
        default_identity_id: str = "",
    ) -> dict[str, Any]:
        generation = self._begin_plugin_host_call(plugin_id)
        state = self._plugin_call_state()
        previous = dict(state.get("generation") or {}).get(plugin_id, None)
        state["generation"][plugin_id] = generation
        try:
            self._require_plugin_package(plugin_id)
            return self._dispatch_plugin_host_action(
                plugin_id=plugin_id,
                action_id=action_id,
                action_params=action_params,
                default_room_id=default_room_id,
                default_join_request_id=default_join_request_id,
                default_identity_id=default_identity_id,
            )
        finally:
            if previous is None:
                state["generation"].pop(plugin_id, None)
            else:
                state["generation"][plugin_id] = previous
            self._end_plugin_host_call(plugin_id)

    def _dispatch_plugin_host_action(
        self,
        *,
        plugin_id: str,
        action_id: str,
        action_params: dict[str, Any],
        default_room_id: str = "",
        default_join_request_id: str = "",
        default_identity_id: str = "",
    ) -> dict[str, Any]:
        if action_id in _PLUGIN_DELEGATION_OPS or action_id in _PLUGIN_DELEGATION_GRANT_OPS:
            raise RuntimeError("delegation_denied")
        if action_id == "standing.grant":
            raise RuntimeError("standing_grant_denied")
        if action_id.startswith("resident."):
            raise RuntimeError("resident_denied")
        if isinstance(action_params, dict) and (
            STANDING_GRANT_FIELDS.intersection(action_params)
            or (RESIDENT_CONTROL_FIELDS - {"plugin_id"}).intersection(action_params)
        ):
            raise RuntimeError("request_rejected")
        permission_map = self._live_plugin_permission_map(plugin_id)
        self._reject_forged_plugin_identity({"params": {"params": action_params}}, plugin_id)
        self._reject_foreign_plugin_target(action_params, plugin_id)
        self._reject_plugin_actor_claims(action_params)
        require_plugin_action_params(action_id, action_params)

        def _require(permission_id: str) -> None:
            if not self._plugin_permission_granted(permission_map, permission_id):
                raise RuntimeError(f"permission_denied:{permission_id}")

        if action_id in {"room.allow_join", "room.deny_join"}:
            _require("room.join_request_decide")
            room_id = self._plugin_bound_resource(
                supplied=str(action_params.get("room_id") or ""),
                bound=default_room_id,
                field_name="room_id",
            )
            join_request_id = self._plugin_bound_resource(
                supplied=str(action_params.get("join_request_id") or ""),
                bound=default_join_request_id,
                field_name="join_request_id",
            )
            reason = self._plugin_plain_reason(action_params.get("reason"))
            self._consume_plugin_standing_grant(
                plugin_id, "room.join_request_decide", action_id
            )

            def _decide() -> dict[str, Any]:
                if action_id == "room.allow_join":
                    return self.allow_room_join_request(
                        room_id=room_id,
                        join_request_id=join_request_id,
                        reason=reason,
                    )
                return self.deny_room_join_request(
                    room_id=room_id,
                    join_request_id=join_request_id,
                    reason=reason,
                )

            return self._finish_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=f"room:{room_id}:join:{join_request_id}",
                availability="natural",
                call=_decide,
            )
        if action_id == "room.policy_rule":
            _require("room.policy.maintain")
            room_id = self._plugin_bound_resource(
                supplied=str(action_params.get("room_id") or ""),
                bound=default_room_id,
                field_name="room_id",
            )
            target_kind = str(action_params.get("target_kind") or "").strip().lower()
            if target_kind not in {"identity", "group", "role"}:
                raise RuntimeError("scope_mismatch:target_kind")
            target_ref = str(action_params.get("target_ref") or "").strip()
            if not target_ref:
                raise RuntimeError("scope_mismatch:target_ref")
            access_mode = str(action_params.get("access_mode") or "").strip().lower()
            if access_mode not in {"allow", "deny", "ban"}:
                raise RuntimeError("scope_mismatch:access_mode")
            change = str(action_params.get("change") or "").strip().lower()
            if change not in {"add", "remove"}:
                raise RuntimeError("scope_mismatch:change")
            reason = self._plugin_plain_reason(action_params.get("reason"))
            self._consume_plugin_standing_grant(
                plugin_id, "room.policy.maintain", action_id
            )
            return self._finish_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=(
                    f"room:{room_id}:policy:{target_kind}:{target_ref}:{access_mode}:{change}"
                ),
                availability="natural",
                call=lambda: self.apply_plugin_room_policy_rule(
                    room_id=room_id,
                    plugin_id=plugin_id,
                    target_kind=target_kind,
                    target_ref=target_ref,
                    access_mode=access_mode,
                    change=change,
                    reason=reason,
                ),
            )
        if action_id == "user.datastream.request":
            _require("datastreams.user_to_user")
            relay_mode = str(action_params.get("relay_mode") or "auto").strip().lower() or "auto"
            if relay_mode in {"direct", "prefer_direct", "force_direct", "bypass_relay"}:
                _require("relay.bypass")
            elif relay_mode != "auto":
                raise RuntimeError("scope_mismatch:relay_mode")
            target_identity_id = self._plugin_scoped_peer(
                supplied=str(action_params.get("target_identity_id") or ""),
                bound=default_identity_id,
                field_name="target_identity_id",
            )
            if not target_identity_id:
                raise RuntimeError("target_identity_id_required")
            supplied_kind = str(action_params.get("stream_kind") or "").strip().lower()
            if supplied_kind not in {"", "global.messaging"}:
                raise RuntimeError("scope_mismatch:stream_kind")
            supplied_key = plugin_supplied_idempotency_key(action_params.get("idempotency_key"))
            required_permissions = ["datastreams.user_to_user"]
            if relay_mode in {"direct", "prefer_direct", "force_direct", "bypass_relay"}:
                required_permissions.append("relay.bypass")
            self._consume_plugin_standing_grant(
                plugin_id, "datastreams.user_to_user", action_id
            )
            if "relay.bypass" in required_permissions:
                self._consume_plugin_standing_grant(plugin_id, "relay.bypass", action_id)
            return self._finish_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=supplied_key or "",
                availability="supplied" if supplied_key else "unavailable",
                permission_ids=tuple(required_permissions),
                call=lambda: self.request_user_datastream(
                    target_identity_id=target_identity_id,
                    stream_kind="global.messaging",
                    relay_mode=relay_mode,
                    plugin_id=plugin_id,
                    request_ttl_seconds=self._plugin_request_ttl(action_params.get("request_ttl_seconds")),
                    metadata=plugin_forwarded_metadata(action_params.get("metadata")),
                ),
            )
        if action_id == "user.datastream.list":
            _require("datastreams.user_to_user")
            peer_identity_id = self._plugin_scoped_peer(
                supplied=str(action_params.get("peer_identity_id") or ""),
                bound=default_identity_id,
                field_name="peer_identity_id",
            )
            supplied_status = str(action_params.get("status") or "").strip().lower()
            if supplied_status not in {"", "active"}:
                raise RuntimeError("scope_mismatch:status")
            self._consume_plugin_standing_grant(
                plugin_id, "datastreams.user_to_user", action_id
            )
            return {
                "items": self._plugin_owned_streams(
                    plugin_id=plugin_id,
                    peer_identity_id=peer_identity_id,
                    status="active",
                )
            }
        if action_id == "user.datastream.revoke":
            _require("datastreams.user_to_user")
            stream_id = str(action_params.get("stream_id") or "").strip()
            if not stream_id:
                raise RuntimeError("stream_id_required")
            self._plugin_scoped_stream(
                plugin_id=plugin_id,
                stream_id=stream_id,
                bound_identity_id=default_identity_id,
            )
            self._consume_plugin_standing_grant(
                plugin_id, "datastreams.user_to_user", action_id
            )
            return self._finish_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=f"stream:{stream_id}",
                availability="natural",
                call=lambda: self.revoke_user_datastream(stream_id=stream_id),
            )
        if action_id == "global.message.send":
            _require("datastreams.user_to_user")
            stream_id = str(action_params.get("stream_id") or "").strip()
            body_encrypted = action_params.get("body_encrypted")
            if not stream_id:
                raise RuntimeError("stream_id_required")
            if not isinstance(body_encrypted, str) or not body_encrypted.strip():
                raise RuntimeError("body_encrypted_required")
            self._plugin_scoped_stream(
                plugin_id=plugin_id,
                stream_id=stream_id,
                bound_identity_id=default_identity_id,
            )
            supplied_key = plugin_supplied_idempotency_key(action_params.get("idempotency_key"))
            self._consume_plugin_standing_grant(
                plugin_id, "datastreams.user_to_user", action_id
            )
            return self._finish_plugin_effect(
                plugin_id=plugin_id,
                action_id=action_id,
                idempotency_key=supplied_key or "",
                availability="supplied" if supplied_key else "unavailable",
                call=lambda: self.send_global_message(
                    stream_id=stream_id,
                    body_encrypted=body_encrypted,
                    metadata=plugin_forwarded_metadata(action_params.get("metadata")),
                ),
            )
        if action_id == "global.message.list":
            _require("datastreams.user_to_user")
            peer_identity_id = self._plugin_scoped_peer(
                supplied=str(action_params.get("peer_identity_id") or ""),
                bound=default_identity_id,
                field_name="peer_identity_id",
            )
            if bool(action_params.get("mark_consumed", False)):
                raise RuntimeError("mark_consumed_unscoped")
            owned_ids = {
                str(item.get("stream_id") or "")
                for item in self._plugin_owned_streams(
                    plugin_id=plugin_id,
                    peer_identity_id=peer_identity_id,
                )
            }
            self._consume_plugin_standing_grant(
                plugin_id, "datastreams.user_to_user", action_id
            )
            result = self.list_registry_global_messages(
                peer_identity_id=peer_identity_id or None,
                limit=self._plugin_message_limit(action_params.get("limit")),
                unconsumed_only=bool(action_params.get("unconsumed_only", True)),
                mark_consumed=False,
            )
            raw_items = result.get("items") if isinstance(result, dict) else None
            return {
                "items": [
                    dict(item)
                    for item in raw_items or []
                    if isinstance(item, dict)
                    and str(item.get("plugin_id") or "").strip() == plugin_id
                    and str(item.get("stream_ref") or "") in owned_ids
                ]
            }
        if action_id == "network.fetch":
            _require("network.external")
            return self._plugin_network_fetch(plugin_id, action_params)
        if action_id in {"files.read", "files.write", "files.list"}:
            _require("files.external")
            return self._plugin_file_action(plugin_id, action_id, action_params)
        if action_id == "artifacts.list":
            _require("datapipes.artifacts.read")
            parcel_id = str(action_params.get("parcel_id") or "").strip()
            if not parcel_id:
                raise RuntimeError("scope_mismatch:parcel_id")
            self._consume_plugin_standing_grant(
                plugin_id, "datapipes.artifacts.read", action_id
            )
            result = self._invoke_node_action(
                "parcel.artifacts",
                payload={"parcel_id": parcel_id},
            )
            raw_items = result.get("items") if isinstance(result, dict) else None
            items: list[dict[str, Any]] = []
            for item in raw_items or []:
                if not isinstance(item, dict):
                    continue
                items.append(
                    {
                        "artifact_id": str(item.get("artifact_id") or ""),
                        "parcel_id": str(item.get("parcel_id") or parcel_id),
                        "artifact_kind": str(item.get("artifact_kind") or ""),
                        "title": bounded_display_name(str(item.get("title") or "")),
                        "copyable": bool(item.get("copyable")),
                        "created_by_identity_id": str(item.get("created_by_identity_id") or ""),
                        "content_hash": item.get("content_hash"),
                        "location": self._pose_vector(item.get("location")),
                        "rotation": self._pose_vector(item.get("rotation")),
                    }
                )
            return {"items": items}
        if action_id == "sound.publish":
            source = str(action_params.get("source") or "").strip()
            mode = str(action_params.get("mode") or "say").strip() or "say"
            coords = [action_params.get(name) for name in ("x", "y", "z")]
            point: dict[str, float] = {}
            if any(value is not None for value in coords):
                if any(value is None for value in coords):
                    raise RuntimeError("position_invalid")
                point = {"x": float(coords[0]), "y": float(coords[1]), "z": float(coords[2])}
            return self.publish_sound(source=source, mode=mode, **point)
        if action_id == "status.set":
            _require("status.set")
            if "text" not in action_params or not isinstance(action_params.get("text"), str):
                raise RuntimeError("status_text_required")
            self._consume_plugin_standing_grant(plugin_id, "status.set", action_id)
            return self.set_status_line(text=str(action_params.get("text") or ""))
        if action_id == "status.read":
            _require("status.read")
            self._consume_plugin_standing_grant(plugin_id, "status.read", action_id)
            page = self.present_status()
            items = []
            for item in page.get("items") or []:
                if not isinstance(item, dict):
                    continue
                text = item.get("text")
                if not isinstance(text, str) or text == "":
                    continue
                items.append(
                    {
                        "participant_id": str(item.get("participant_id") or ""),
                        "text": text,
                    }
                )
            return {"items": items}
        raise RuntimeError(f"unsupported_action:{action_id}")

    def set_plugin_network_scope(self, *, plugin_id: str, scope: dict[str, Any]) -> dict[str, Any]:
        """Store the destinations this plugin may dial. The plugin cannot call this."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        if self._plugin_removed(plugin_key):
            raise RuntimeError("plugin_removed")
        record = self._plugin_manifest_record(plugin_key)
        try:
            document = plugin_network_scope_document(load_plugin_network_grant(scope))
            load_plugin_network_grant(document)
        except PluginNetworkDenied as exc:
            raise RuntimeError(exc.code) from None
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_key
        binding = self._plugin_binding_digest(plugin_key, manifest)
        if binding == "":
            raise RuntimeError("plugin_package_changed")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_network_scope_table(conn)
            conn.execute(
                """
                INSERT INTO plugin_network_scopes (
                    plugin_id, scope_json, package_digest, authority_epoch, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    scope_json = excluded.scope_json,
                    package_digest = excluded.package_digest,
                    authority_epoch = excluded.authority_epoch,
                    updated_at = excluded.updated_at
                """,
                (
                    plugin_key,
                    json.dumps(document, separators=(",", ":"), sort_keys=True),
                    binding or "",
                    self._plugin_authority_epoch(plugin_key),
                    now,
                ),
            )
            conn.commit()
        return {"plugin_id": plugin_key, "scope": document}

    def issue_plugin_service_credential(
        self,
        *,
        plugin_id: str,
        destination: str,
        secret: str,
        label: str = "",
    ) -> dict[str, Any]:
        """Store a service secret for one plugin. The returned record has no secret."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        if self._plugin_removed(plugin_key):
            raise RuntimeError("plugin_removed")
        self._plugin_manifest_record(plugin_key)
        try:
            return self._plugin_credential_store().issue(
                plugin_key,
                destination,
                secret,
                label=label,
                epoch=self._plugin_authority_epoch(plugin_key),
            )
        except PluginCredentialDenied as exc:
            raise RuntimeError(exc.code) from None

    def rotate_plugin_service_credential(
        self,
        *,
        plugin_id: str,
        credential_id: str,
        secret: str,
    ) -> dict[str, Any]:
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        try:
            return self._plugin_credential_store().rotate(plugin_key, credential_id, secret)
        except PluginCredentialDenied as exc:
            raise RuntimeError(exc.code) from None

    def revoke_plugin_service_credential(self, *, plugin_id: str, credential_id: str) -> dict[str, Any]:
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        try:
            return self._plugin_credential_store().revoke(plugin_key, credential_id)
        except PluginCredentialDenied as exc:
            raise RuntimeError(exc.code) from None

    def _plugin_network_fetch(self, plugin_id: str, action_params: dict[str, Any]) -> dict[str, Any]:
        """Dial the stored scope. A credential id selects a host secret the plugin never receives."""
        if not isinstance(action_params, dict):
            raise RuntimeError("request_rejected")
        for blocked in (
            "secret",
            "authorization",
            "token",
            "password",
            "external_hosts",
            "internal_targets",
        ):
            if blocked in action_params:
                raise RuntimeError("request_rejected")
        url = action_params.get("url")
        if not isinstance(url, str) or not url.strip():
            raise RuntimeError("url_rejected")
        method = action_params.get("method") or "GET"
        if not isinstance(method, str):
            raise RuntimeError("method_rejected")
        headers = action_params.get("headers")
        if headers is not None:
            if not isinstance(headers, dict) or len(headers) > 32:
                raise RuntimeError("request_rejected")
            if any(not isinstance(key, str) or not isinstance(value, str) for key, value in headers.items()):
                raise RuntimeError("request_rejected")
        body = action_params.get("body")
        if body is None or body == "":
            payload = b""
        elif isinstance(body, str):
            payload = body.encode("utf-8")
        elif isinstance(body, (bytes, bytearray)):
            payload = bytes(body)
        else:
            raise RuntimeError("request_rejected")
        if len(payload) > 1024 * 1024:
            raise RuntimeError("request_too_large")
        credential_id = action_params.get("credential_id")
        if credential_id is not None and not isinstance(credential_id, str):
            raise RuntimeError("credential_rejected")
        scope = self._read_plugin_network_scope(plugin_id)
        epoch = self._plugin_authority_epoch(plugin_id)
        self._consume_plugin_standing_grant(plugin_id, "network.external", "network.fetch")

        def resolve(host: str, port: int) -> list[str]:
            return plugin_resolve(host, port)

        def transact(dial: Any) -> Any:
            try:
                if self._plugin_authority_epoch(plugin_id) != epoch:
                    raise RuntimeError("network_scope_denied")
                if not self._plugin_status_enabled(plugin_id):
                    raise RuntimeError("plugin_disabled")
                permission_map = self._live_plugin_permission_map(plugin_id)
                if not self._plugin_permission_granted(permission_map, "network.external"):
                    raise RuntimeError("permission_denied")
                current = self._read_plugin_network_scope(plugin_id)
            except RuntimeError as exc:
                raise PluginNetworkDenied(_plugin_network_failure_code(str(exc))) from None
            plugin_confirm_dial(current, dial)
            return plugin_http_transact(dial)

        try:
            if credential_id:
                response = self._plugin_credential_store().exchange(
                    plugin_id,
                    credential_id,
                    scope,
                    url,
                    method=method,
                    headers=headers,
                    body=payload,
                    epoch=epoch,
                    resolve=resolve,
                    transact=transact,
                )
            else:
                response = plugin_network_exchange(
                    scope,
                    url,
                    method=method,
                    headers=headers,
                    body=payload,
                    resolve=resolve,
                    transact=transact,
                )
        except PluginCredentialDenied as exc:
            raise RuntimeError(exc.code) from None
        except PluginNetworkDenied as exc:
            raise RuntimeError(exc.code) from None
        return {
            "status": int(response.status),
            "url": response.url,
            "addresses": list(response.addresses),
            "body": response.body.decode("utf-8", errors="replace"),
            "hops": int(response.hops),
        }

    def _plugin_network_plugin_id(self, plugin_id: str) -> str:
        plugin_key = str(plugin_id or "").strip()
        if not plugin_key or len(plugin_key) > 64 or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for ch in plugin_key):
            raise RuntimeError("invalid_plugin_id")
        return plugin_key

    def _plugin_credential_store(self) -> PluginCredentialStore:
        return PluginCredentialStore(self.paths.state_db.parent / "plugin_credentials.sqlite")

    def _wipe_plugin_credentials(self, plugin_id: str) -> None:
        """Drop destination scope and wipe service secrets. A later dial does not send them."""
        try:
            plugin_key = self._plugin_network_plugin_id(plugin_id)
        except RuntimeError:
            return
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_network_scope_table(conn)
            conn.execute(
                "DELETE FROM plugin_network_scopes WHERE plugin_id = ?",
                (plugin_key,),
            )
            self._delete_plugin_file_scope(conn, plugin_key)
            conn.commit()
        path = self.paths.state_db.parent / "plugin_credentials.sqlite"
        if not path.exists():
            return
        try:
            self._plugin_credential_store().revoke_plugin(plugin_key)
        except PluginCredentialDenied:
            return

    def _ensure_plugin_network_scope_table(self, conn: Any) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS plugin_network_scopes (
                plugin_id TEXT PRIMARY KEY,
                scope_json TEXT NOT NULL,
                package_digest TEXT,
                authority_epoch INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )

    def _read_plugin_network_scope(self, plugin_id: str) -> dict[str, Any]:
        """The destination grant for this package and authority epoch."""
        record = self._plugin_manifest_record(plugin_id)
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_id
        binding = self._plugin_binding_digest(plugin_id, manifest)
        if binding == "":
            raise RuntimeError("plugin_package_changed")
        epoch = self._plugin_authority_epoch(plugin_id)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_network_scope_table(conn)
            row = conn.execute(
                """
                SELECT scope_json, package_digest, authority_epoch
                FROM plugin_network_scopes
                WHERE plugin_id = ?
                """,
                (plugin_id,),
            ).fetchone()
        if row is None or int(row["authority_epoch"] or 0) != epoch:
            raise RuntimeError("network_scope_denied")
        stored = str(row["package_digest"] or "")
        if (binding is None and stored) or (binding is not None and stored != binding):
            raise RuntimeError("network_scope_denied")
        try:
            scope = json.loads(row["scope_json"] or "")
        except json.JSONDecodeError:
            raise RuntimeError("network_scope_denied") from None
        try:
            load_plugin_network_grant(scope)
        except PluginNetworkDenied:
            raise RuntimeError("network_scope_denied") from None
        if not isinstance(scope, dict):
            raise RuntimeError("network_scope_denied")
        return scope

    def set_plugin_file_scope(self, *, plugin_id: str, scope: dict[str, Any]) -> dict[str, Any]:
        """Store the directories this plugin may use. The plugin cannot call this."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        if self._plugin_removed(plugin_key):
            raise RuntimeError("plugin_removed")
        record = self._plugin_manifest_record(plugin_key)
        try:
            roots = load_plugin_file_grant(scope, forbidden=self._plugin_file_forbidden())
            document = plugin_file_scope_document(roots)
            load_plugin_file_grant(document, forbidden=self._plugin_file_forbidden())
        except PluginFileDenied as exc:
            raise RuntimeError(exc.code) from None
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_key
        binding = self._plugin_binding_digest(plugin_key, manifest)
        if binding == "":
            raise RuntimeError("plugin_package_changed")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_file_scope_table(conn)
            conn.execute(
                """
                INSERT INTO plugin_file_scopes (
                    plugin_id, scope_json, package_digest, authority_epoch, updated_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    scope_json = excluded.scope_json,
                    package_digest = excluded.package_digest,
                    authority_epoch = excluded.authority_epoch,
                    updated_at = excluded.updated_at
                """,
                (
                    plugin_key,
                    json.dumps(document, separators=(",", ":"), sort_keys=True),
                    binding or "",
                    self._plugin_authority_epoch(plugin_key),
                    now,
                ),
            )
            conn.commit()
        return {"plugin_id": plugin_key, "scope": document}

    def _plugin_file_action(
        self,
        plugin_id: str,
        action_id: str,
        action_params: dict[str, Any],
    ) -> dict[str, Any]:
        """Read or write inside a stored directory. The result has no host path."""
        if not isinstance(action_params, dict):
            raise RuntimeError("request_rejected")
        for blocked in ("roots", "paths", "host_path", "access", "absolute_path"):
            if blocked in action_params:
                raise RuntimeError("request_rejected")
        root_name = action_params.get("root")
        if not isinstance(root_name, str) or not root_name.strip():
            raise RuntimeError("root_rejected")
        relative = action_params.get("path", "" if action_id == "files.list" else None)
        if action_id == "files.list" and relative is None:
            relative = ""
        if not isinstance(relative, str):
            raise RuntimeError("path_rejected")
        payload = b""
        if action_id == "files.write":
            body = action_params.get("body")
            if isinstance(body, str):
                payload = body.encode("utf-8")
            elif isinstance(body, (bytes, bytearray)):
                payload = bytes(body)
            else:
                raise RuntimeError("request_rejected")
            if len(payload) > 1024 * 1024:
                raise RuntimeError("file_too_large")
        epoch = self._plugin_authority_epoch(plugin_id)
        writing = action_id == "files.write"

        def confirm() -> PluginFileRoot:
            if self._plugin_authority_epoch(plugin_id) != epoch:
                raise RuntimeError("file_scope_denied")
            if not self._plugin_status_enabled(plugin_id):
                raise RuntimeError("plugin_disabled")
            try:
                permission_map = self._live_plugin_permission_map(plugin_id)
            except RuntimeError as exc:
                raise RuntimeError(_plugin_file_failure_code(str(exc))) from None
            if not self._plugin_permission_granted(permission_map, "files.external"):
                raise RuntimeError("permission_denied")
            match = next(
                (item for item in self._read_plugin_file_scope(plugin_id) if item.name == root_name),
                None,
            )
            if match is None:
                raise RuntimeError("root_not_granted")
            if writing and match.access != "write":
                raise RuntimeError("access_denied")
            if match.access not in {"read", "write"}:
                raise RuntimeError("access_denied")
            self._consume_plugin_standing_grant(
                plugin_id,
                "files.external",
                action_id,
                nbytes=len(payload) if writing else 0,
            )
            return match

        try:
            if action_id == "files.read":
                body = plugin_file_read(relative, before_io=confirm)
                return {
                    "root": root_name,
                    "path": relative,
                    "body": body.decode("utf-8", errors="replace"),
                    "bytes": len(body),
                }
            if action_id == "files.write":
                written = plugin_file_write(relative, payload, before_io=confirm)
                return {"root": root_name, "path": relative, "bytes": written}
            if action_id == "files.list":
                return {
                    "root": root_name,
                    "path": relative,
                    "items": plugin_file_list(relative, before_io=confirm),
                }
        except PluginFileDenied as exc:
            raise RuntimeError(exc.code) from None
        raise RuntimeError("unsupported_action:" + action_id)

    def _plugin_file_forbidden(self) -> list[Path]:
        """Client trees a file grant must not cover."""
        installed = self.paths.plugins_installed_dir
        return [
            self.paths.client_home,
            self.paths.keys_dir,
            self.paths.state_db,
            self.paths.cache_dir,
            self.paths.logs_dir,
            self.paths.plugins_data_dir,
            self.paths.plugins_manifests_dir,
            installed,
            installed.parent / "retained",
            installed.parent / "backups",
            installed.parent / "authority",
            self.paths.state_db.parent / "plugin_credentials.sqlite",
        ]

    def _ensure_plugin_file_scope_table(self, conn: Any) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS plugin_file_scopes (
                plugin_id TEXT PRIMARY KEY,
                scope_json TEXT NOT NULL,
                package_digest TEXT,
                authority_epoch INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            )
            """
        )

    def _delete_plugin_file_scope(self, conn: Any, plugin_id: str) -> None:
        self._ensure_plugin_file_scope_table(conn)
        conn.execute(
            "DELETE FROM plugin_file_scopes WHERE plugin_id = ?",
            (plugin_id,),
        )
        self._delete_plugin_standing_grants(conn, plugin_id)

    def _read_plugin_file_scope(self, plugin_id: str) -> tuple[PluginFileRoot, ...]:
        """The directory grant for this package and authority epoch."""
        record = self._plugin_manifest_record(plugin_id)
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_id
        binding = self._plugin_binding_digest(plugin_id, manifest)
        if binding == "":
            raise RuntimeError("plugin_package_changed")
        epoch = self._plugin_authority_epoch(plugin_id)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_file_scope_table(conn)
            row = conn.execute(
                """
                SELECT scope_json, package_digest, authority_epoch
                FROM plugin_file_scopes
                WHERE plugin_id = ?
                """,
                (plugin_id,),
            ).fetchone()
        if row is None or int(row["authority_epoch"] or 0) != epoch:
            raise RuntimeError("file_scope_denied")
        stored = str(row["package_digest"] or "")
        if (binding is None and stored) or (binding is not None and stored != binding):
            raise RuntimeError("file_scope_denied")
        try:
            scope = json.loads(row["scope_json"] or "")
        except json.JSONDecodeError:
            raise RuntimeError("file_scope_denied") from None
        try:
            return load_plugin_file_grant(scope, forbidden=self._plugin_file_forbidden())
        except PluginFileDenied:
            raise RuntimeError("file_scope_denied") from None

    def start_plugin_resident(
        self,
        *,
        plugin_id: str,
        lifetime_seconds: int,
        signals: list[str] | tuple[str, ...],
        scope: dict[str, Any] | None = None,
        backoff_seconds: tuple[int, ...] | None = None,
    ) -> dict[str, Any]:
        """Keep one sandboxed process up. The plugin cannot call this."""
        plugin_key = self._resident_plugin_id(plugin_id)
        if self._plugin_removed(plugin_key):
            raise RuntimeError("plugin_removed")
        record = self._plugin_manifest_record(plugin_key)
        if str(record.get("status") or "") != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{plugin_key}")
        plugin = dict(record.get("manifest") or {})
        plugin["plugin_id"] = plugin_key
        self._require_plugin_package(plugin_key, plugin)
        errors = self._plugin_runtime_contract_errors(plugin)
        if errors:
            raise RuntimeError(f"plugin_runtime_contract_invalid:{plugin_key}:{','.join(errors)}")
        if not isinstance(signals, (list, tuple)) or not all(isinstance(item, str) for item in signals):
            raise RuntimeError("resident_signal_rejected")
        try:
            room_id = _resident_room_id(scope)
            state = ResidentState.start(
                plugin_id=plugin_key,
                lifetime_seconds=lifetime_seconds,
                signals=tuple(signals),
                room_id=room_id,
                now=time.monotonic(),
                backoff=_resident_backoff(backoff_seconds),
            )
        except ResidentDenied as exc:
            raise RuntimeError(exc.code) from None
        runner = self._plugin_sandbox_runner(plugin)
        control = ResidentControl(state)
        control.runner = runner
        with self._plugin_sessions_lock:
            if self._closed:
                raise RuntimeError("runtime_closed")
            if plugin_key in self._plugin_emergency_disabled:
                raise RuntimeError("plugin_disabled")
            if plugin_key in self._plugin_residents:
                raise RuntimeError("resident_already_running")
            self._plugin_residents[plugin_key] = control
        try:
            self._begin_plugin_session(runner)
        except Exception:
            with self._plugin_sessions_lock:
                if self._plugin_residents.get(plugin_key) is control:
                    self._plugin_residents.pop(plugin_key, None)
            raise
        self._flush_resident_audits(control)
        control.thread = threading.Thread(
            target=self._run_plugin_resident,
            args=(control,),
            name=f"plugin-resident-{plugin_key}",
            daemon=True,
        )
        control.thread.start()
        return self.plugin_resident_status(plugin_id=plugin_key)

    def stop_plugin_resident(self, *, plugin_id: str) -> dict[str, Any]:
        """Stop the resident process. The plugin cannot call this.

        A plugin with no process is already stopped. That returns the absent
        status instead of an error.
        """
        plugin_key = self._resident_plugin_id(plugin_id)
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_key)
        if control is None:
            return {"plugin_id": plugin_key, "phase": "absent"}
        self._signal_plugin_resident(control)
        self._join_plugin_resident(plugin_key)
        with control.lock:
            control.state.mark_stopped()
            self._flush_resident_audits(control)
            return control.state.view()

    def enqueue_plugin_resident_event(
        self,
        *,
        plugin_id: str,
        signal: str,
        body: dict[str, Any],
        scope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Queue one host event. The plugin does not choose the event id."""
        control = self._resident_control(plugin_id)
        if not self._resident_still_allowed(control.state.plugin_id):
            raise RuntimeError("plugin_disabled")
        try:
            self._require_plugin_package(control.state.plugin_id)
        except RuntimeError as exc:
            self._fail_plugin_resident(control, "plugin_package_changed")
            raise RuntimeError("plugin_package_changed") from exc
        if not isinstance(body, dict):
            raise RuntimeError("resident_event_rejected")
        encoded = json.dumps(body, sort_keys=True)
        if len(encoded.encode("utf-8")) > 8192:
            raise RuntimeError("resident_event_rejected")
        try:
            event = ResidentEvent(
                event_id=_uuid(),
                signal=str(signal or ""),
                scope=_resident_scope(scope),
                body=body,
            )
            with control.lock:
                event_id, created = control.state.enqueue(event)
                envelope = self._resident_take_envelope(control) if created else None
                self._flush_resident_audits(control)
        except ResidentDenied as exc:
            raise RuntimeError(exc.code) from None
        if envelope is not None:
            control.push(envelope)
        return {"plugin_id": control.state.plugin_id, "event_id": event_id, "queued": created}

    def plugin_resident_status(self, *, plugin_id: str) -> dict[str, Any]:
        plugin_key = self._resident_plugin_id(plugin_id)
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_key)
        if control is None:
            return {"plugin_id": plugin_key, "phase": "absent"}
        with control.lock:
            return control.state.view()

    def _resident_plugin_id(self, plugin_id: str) -> str:
        try:
            return validate_plugin_id(plugin_id)
        except PluginPackageError as exc:
            raise RuntimeError(str(exc)) from exc

    def _resident_control(self, plugin_id: str) -> ResidentControl:
        plugin_key = self._resident_plugin_id(plugin_id)
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_key)
        if control is None:
            raise RuntimeError("resident_not_running")
        return control

    def _fail_plugin_resident(self, control: ResidentControl, reason: str) -> None:
        with control.lock:
            if control.state.phase not in {"stopped", "failed"}:
                control.state.fail(reason)
                self._flush_resident_audits(control)
        self._signal_plugin_resident(control)

    def _stop_resident_now(self, plugin_id: str) -> None:
        try:
            plugin_key = self._resident_plugin_id(plugin_id)
        except RuntimeError:
            return
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_key)
        if control is None:
            return
        self._signal_plugin_resident(control)
        self._join_plugin_resident(plugin_key)

    def _signal_plugin_resident(self, control: ResidentControl) -> None:
        control.stop_event.set()
        runner = control.runner
        cancel = getattr(runner, "cancel", None)
        if not callable(cancel):
            return
        try:
            cancel()
        except Exception:
            return

    def _join_plugin_resident(self, plugin_id: str) -> None:
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_id)
        if control is None:
            return
        thread = control.thread
        if thread is None or thread is threading.current_thread():
            return
        thread.join(timeout=2)

    def _flush_resident_audits(self, control: ResidentControl) -> None:
        state = control.state
        pending = state.audits[state.audit_cursor :]
        if not pending:
            return
        with self._connect(self.paths.state_db) as conn:
            for kind, detail in pending:
                self._record_plugin_audit(
                    conn,
                    plugin_id=state.plugin_id,
                    event_kind=kind,
                    detail=detail,
                )
            conn.commit()
        state.audit_cursor = len(state.audits)

    def _resident_take_envelope(self, control: ResidentControl) -> dict[str, Any] | None:
        state = control.state
        if state.inflight is None and state.queue:
            head = state.queue[0]
            if head.signal == "room.on_join_request" and not self._resident_room_allowed(state.plugin_id):
                state.discard_signal(head.signal, reason="permission_denied")
                return None
        event = state.take_pending_delivery()
        if event is None:
            return None
        subscription_id = ""
        for key, (signal, scope) in state.subscriptions.items():
            if signal == event.signal and scope == event.scope:
                subscription_id = key
                break
        return redact_platform_secrets(
            resident_event_envelope(
                event,
                timestamp=_utcnow(),
                subscription_id=subscription_id,
            )
        )

    def _resident_covers(self, plugin_id: str, signal: str, room_id: str) -> bool:
        """True when this plugin's resident owns the signal, so a one-shot is not started."""
        try:
            plugin_key = self._resident_plugin_id(plugin_id)
        except RuntimeError:
            return False
        with self._plugin_sessions_lock:
            control = self._plugin_residents.get(plugin_key)
        if control is None:
            return False
        with control.lock:
            state = control.state
            if state.phase in {"stopped", "failed"}:
                return False
            if signal not in state.signals:
                return False
            if signal == "room.on_join_request" and state.room_id != room_id:
                return False
            return True

    def _resident_room_allowed(self, plugin_id: str) -> bool:
        try:
            permission_map = self._live_plugin_permission_map(plugin_id)
        except RuntimeError:
            return False
        return self._plugin_permission_granted(permission_map, "room.join_request_inspect")

    def _resident_still_allowed(self, plugin_id: str) -> bool:
        """A resident runs only while this plugin is enabled."""
        with self._plugin_sessions_lock:
            if self._closed or plugin_id in self._plugin_emergency_disabled:
                return False
        try:
            if self._plugin_removed(plugin_id):
                return False
            return str(self._plugin_manifest_record(plugin_id).get("status") or "") == "enabled"
        except RuntimeError:
            return False

    def _resident_backoff_interrupted(self, control: ResidentControl, seconds: float) -> bool:
        """True when the owner stopped the resident during a restart wait."""
        deadline = time.monotonic() + max(0.0, float(seconds))
        while True:
            if control.stop_event.is_set() or not self._resident_still_allowed(control.state.plugin_id):
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if control.stop_event.wait(min(0.2, remaining)):
                return True

    def _resident_on_request(
        self,
        control: ResidentControl,
        message: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        request_id = str(message.get("request_id") or "")
        op = str(message.get("op") or "")
        raw_params = message.get("params")
        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return (self._resident_reply(request_id, ok=False, error_code="request_rejected"), [])
        plugin_id = control.state.plugin_id
        if not self._resident_still_allowed(plugin_id):
            return (
                self._resident_reply(
                    request_id,
                    ok=False,
                    error_code="plugin_disabled",
                    error_message="plugin_disabled",
                ),
                [],
            )
        try:
            self._require_plugin_package(plugin_id)
        except RuntimeError:
            self._fail_plugin_resident(control, "plugin_package_changed")
            return (
                self._resident_reply(
                    request_id,
                    ok=False,
                    error_code="plugin_package_changed",
                    error_message="plugin_package_changed",
                ),
                [],
            )
        try:
            self._reject_forged_plugin_identity(message, plugin_id)
        except Exception as exc:
            code = str(exc) or "host_error"
            return (self._resident_reply(request_id, ok=False, error_code=code, error_message=code), [])
        try:
            if op == "host.ready":
                with control.lock:
                    control.state.accept_ready(params)
                    self._flush_resident_audits(control)
                return (self._resident_reply(request_id, ok=True, result={"status": "ready"}), [])
            if op == "host.get_context":
                record = self._plugin_manifest_record(plugin_id)
                plugin = dict(record.get("manifest") or {})
                plugin["plugin_id"] = plugin_id
                scope = {"resident": True}
                if control.state.room_id:
                    scope["room_id"] = control.state.room_id
                return (
                    self._resident_reply(
                        request_id,
                        ok=True,
                        result=self._plugin_host_context(plugin=plugin, activation_scope=scope),
                    ),
                    [],
                )
            if op == "host.get_permissions":
                record = self._plugin_manifest_record(plugin_id)
                plugin = dict(record.get("manifest") or {})
                plugin["plugin_id"] = plugin_id
                return (
                    self._resident_reply(
                        request_id,
                        ok=True,
                        result={"items": self._plugin_host_permissions(plugin)},
                    ),
                    [],
                )
            if op == "signal.subscribe":
                if "subscription_id" in params:
                    raise ResidentDenied("request_rejected")
                signal = str(params.get("signal") or "")
                if signal == "room.on_join_request" and not self._resident_room_allowed(plugin_id):
                    raise RuntimeError("permission_denied")
                with control.lock:
                    subscription_id = control.state.subscribe(signal, dict(params.get("scope") or {}))
                    envelope = self._resident_take_envelope(control)
                    self._flush_resident_audits(control)
                    subscribed = control.state.subscriptions.get(subscription_id)
                result = {
                    "subscription_id": subscription_id,
                    "signal": signal,
                    "scope": dict(subscribed[1]) if subscribed else {},
                }
                return (self._resident_reply(request_id, ok=True, result=result), [envelope] if envelope else [])
            if op == "signal.unsubscribe":
                with control.lock:
                    control.state.unsubscribe(str(params.get("subscription_id") or ""))
                    self._flush_resident_audits(control)
                return (
                    self._resident_reply(
                        request_id,
                        ok=True,
                        result={"subscription_id": str(params.get("subscription_id") or "")},
                    ),
                    [],
                )
            if op == "event.ack":
                with control.lock:
                    control.state.ack(str(params.get("event_id") or ""))
                    envelope = self._resident_take_envelope(control)
                    self._flush_resident_audits(control)
                return (
                    self._resident_reply(
                        request_id,
                        ok=True,
                        result={"event_id": str(params.get("event_id") or ""), "status": "handled"},
                    ),
                    [envelope] if envelope else [],
                )
            if op == "action.execute":
                result = self._execute_plugin_host_action(
                    plugin_id=plugin_id,
                    action_id=str(params.get("action_id") or ""),
                    action_params=dict(params.get("params") or {}),
                    default_room_id=control.state.room_id,
                    default_join_request_id="",
                    default_identity_id="",
                )
                return (self._resident_reply(request_id, ok=True, result=dict(result)), [])
            if op.startswith("resident."):
                raise ResidentDenied("resident_denied")
            return (self._resident_reply(request_id, ok=False, error_code="unsupported_op", error_message=op), [])
        except ResidentDenied as exc:
            return (self._resident_reply(request_id, ok=False, error_code=exc.code, error_message=exc.code), [])
        except Exception as exc:
            code = str(exc).split(":", 1)[0] or "host_error"
            return (self._resident_reply(request_id, ok=False, error_code=code, error_message=code), [])

    def _resident_reply(
        self,
        request_id: str,
        *,
        ok: bool,
        result: dict[str, Any] | None = None,
        error_code: str = "",
        error_message: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"type": "response", "request_id": request_id, "ok": ok}
        if ok:
            payload["result"] = redact_platform_secrets(dict(result or {}))
        else:
            safe_code = redact_platform_secret_text(error_code or "host_error") or "host_error"
            safe_message = redact_platform_secret_text(error_message or safe_code) or safe_code
            payload["error"] = {"code": safe_code, "message": safe_message}
        return payload

    def _run_plugin_resident(self, control: ResidentControl) -> None:
        runner = control.runner
        try:
            while not control.stop_event.is_set():
                with control.lock:
                    if control.state.phase in {"stopped", "failed"}:
                        break
                    if control.state.expired(time.monotonic()):
                        control.state.mark_expired()
                        self._flush_resident_audits(control)
                        break
                if not self._resident_still_allowed(control.state.plugin_id):
                    with control.lock:
                        control.state.mark_stopped()
                        self._flush_resident_audits(control)
                    break
                try:
                    self._require_plugin_package(control.state.plugin_id)
                except RuntimeError:
                    with control.lock:
                        control.state.fail("plugin_package_changed")
                        self._flush_resident_audits(control)
                    break
                try:
                    remaining = max(1, int(control.state.deadline - time.monotonic()))
                    proc = runner.spawn_session(cpu_seconds=remaining)
                except PluginSandboxError as exc:
                    code = str(exc).split(":", 1)[0]
                    with control.lock:
                        if code in {"bubblewrap_unavailable", "plugin_sandbox_unavailable"}:
                            control.state.fail("sandbox_unavailable")
                            backoff = None
                        else:
                            backoff = control.state.note_crash()
                        self._flush_resident_audits(control)
                    if backoff is None or self._resident_backoff_interrupted(control, backoff):
                        if control.stop_event.is_set() or not self._resident_still_allowed(
                            control.state.plugin_id
                        ):
                            with control.lock:
                                control.state.mark_stopped()
                                self._flush_resident_audits(control)
                        break
                    continue
                with control.lock:
                    control.state.note_process_started()
                    self._flush_resident_audits(control)
                ready_deadline = time.monotonic() + RESIDENT_READY_TIMEOUT_SECONDS
                try:
                    outcome = serve_resident_process(
                        proc,
                        handler=lambda message: self._resident_on_request(control, message),
                        write_message=lambda message: runner._write_message(
                            proc,
                            message,
                            min(time.monotonic() + 5, control.state.deadline),
                        ),
                        terminate=lambda: runner._terminate_process(proc),
                        stop_check=lambda: control.stop_event.is_set() or runner._is_cancelled(),
                        alive_check=lambda: self._resident_still_allowed(control.state.plugin_id),
                        pull_outbound=control.pull,
                        deadline=control.state.deadline,
                        ready_deadline=ready_deadline,
                        cancel_fd=runner._resident_read_fd,
                    )
                except PluginSandboxError:
                    outcome = "exited"
                finally:
                    runner.release_spawn()
                    if proc.poll() is None:
                        runner._terminate_process(proc)
                control.clear_outbound()
                if control.stop_event.is_set() or outcome == "stopped":
                    with control.lock:
                        control.state.mark_stopped()
                        self._flush_resident_audits(control)
                    break
                if outcome == "expired":
                    with control.lock:
                        control.state.mark_expired()
                        self._flush_resident_audits(control)
                    break
                if outcome == "sandbox_unavailable":
                    with control.lock:
                        control.state.fail("sandbox_unavailable")
                        self._flush_resident_audits(control)
                    break
                with control.lock:
                    backoff = control.state.note_crash()
                    self._flush_resident_audits(control)
                if backoff is None:
                    break
                if self._resident_backoff_interrupted(control, backoff):
                    with control.lock:
                        control.state.mark_stopped()
                        self._flush_resident_audits(control)
                    break
        finally:
            self._end_plugin_session(runner)
            with self._plugin_sessions_lock:
                if self._plugin_residents.get(control.state.plugin_id) is control:
                    self._plugin_residents.pop(control.state.plugin_id, None)

    def set_plugin_standing_grant(
        self,
        *,
        plugin_id: str,
        permission_id: str,
        grant: dict[str, Any],
    ) -> dict[str, Any]:
        """Store an owner budget for one granted permission. The plugin cannot call this."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        permission_key = str(permission_id or "").strip()
        if self._plugin_removed(plugin_key):
            raise RuntimeError("plugin_removed")
        record = self._plugin_manifest_record(plugin_key)
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_key
        declared = {item["permission_id"] for item in self._plugin_declared_permissions(manifest)}
        if permission_key not in declared:
            raise RuntimeError(f"unknown_plugin_permission:{plugin_key}:{permission_key}")
        permission_map = self._live_plugin_permission_map(plugin_key)
        if not self._plugin_permission_granted(permission_map, permission_key):
            raise RuntimeError("permission_denied")
        try:
            parsed = load_standing_grant(
                grant,
                permission_id=permission_key,
                now=_parse_utc(_utcnow()),
            )
            document = standing_grant_document(parsed)
            parse_standing_grant(document, permission_id=permission_key)
        except StandingGrantDenied as exc:
            raise RuntimeError(exc.code) from None
        binding = self._plugin_binding_digest(plugin_key, manifest)
        if binding == "":
            raise RuntimeError("plugin_package_changed")
        now = _utcnow()
        epoch = self._plugin_authority_epoch(plugin_key)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_standing_table(conn)
            current = conn.execute(
                """
                SELECT state FROM plugin_permission_grants
                WHERE plugin_id = ? AND permission_id = ?
                """,
                (plugin_key, permission_key),
            ).fetchone()
            if current is None or str(current["state"] or "") != "granted":
                raise RuntimeError("permission_denied")
            conn.execute(
                """
                INSERT INTO plugin_standing_grants (
                    plugin_id, permission_id, state, grant_json, operations_used,
                    storage_used, rate_json, package_digest, authority_epoch, updated_at
                ) VALUES (?, ?, 'active', ?, 0, 0, '[]', ?, ?, ?)
                ON CONFLICT(plugin_id, permission_id) DO UPDATE SET
                    state = 'active',
                    grant_json = excluded.grant_json,
                    operations_used = 0,
                    storage_used = 0,
                    rate_json = '[]',
                    package_digest = excluded.package_digest,
                    authority_epoch = excluded.authority_epoch,
                    updated_at = excluded.updated_at
                """,
                (
                    plugin_key,
                    permission_key,
                    json.dumps(document, separators=(",", ":"), sort_keys=True),
                    binding or "",
                    epoch,
                    now,
                ),
            )
            conn.commit()
        return self._standing_grant_view(plugin_key, permission_key, "active", document, 0, 0)

    def revoke_plugin_standing_grant(
        self, *, plugin_id: str, permission_id: str
    ) -> dict[str, Any]:
        """Stop this budget. The permission grant itself stays."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        permission_key = str(permission_id or "").strip()
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_standing_table(conn)
            updated = conn.execute(
                """
                UPDATE plugin_standing_grants
                SET state = 'revoked', updated_at = ?
                WHERE plugin_id = ? AND permission_id = ?
                """,
                (now, plugin_key, permission_key),
            )
            if not updated.rowcount:
                raise RuntimeError("standing_grant_denied")
            conn.commit()
        return {
            "plugin_id": plugin_key,
            "permission_id": permission_key,
            "state": "revoked",
        }

    def list_plugin_standing_grants(self, *, plugin_id: str) -> list[dict[str, Any]]:
        """Budgets stored for this plugin. A host path is not included."""
        plugin_key = self._plugin_network_plugin_id(plugin_id)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_standing_table(conn)
            rows = conn.execute(
                """
                SELECT permission_id, state, grant_json, operations_used, storage_used
                FROM plugin_standing_grants
                WHERE plugin_id = ?
                ORDER BY permission_id
                """,
                (plugin_key,),
            ).fetchall()
        listed: list[dict[str, Any]] = []
        for row in rows:
            try:
                document = json.loads(row["grant_json"] or "")
            except json.JSONDecodeError:
                continue
            if not isinstance(document, dict):
                continue
            listed.append(
                self._standing_grant_view(
                    plugin_key,
                    str(row["permission_id"]),
                    str(row["state"] or ""),
                    document,
                    int(row["operations_used"] or 0),
                    int(row["storage_used"] or 0),
                )
            )
        return listed

    def _consume_plugin_standing_grant(
        self,
        plugin_id: str,
        permission_id: str,
        action_id: str,
        nbytes: int = 0,
    ) -> None:
        """Count one use of a stored budget. No row means this permission has no budget."""
        record = self._plugin_manifest_record(plugin_id)
        manifest = dict(record.get("manifest") or {})
        manifest["plugin_id"] = plugin_id
        binding = self._plugin_binding_digest(plugin_id, manifest)
        epoch = self._plugin_authority_epoch(plugin_id)
        with self._connect(self.paths.state_db) as conn:
            self._ensure_plugin_standing_table(conn)
            row = conn.execute(
                """
                SELECT state, grant_json, operations_used, storage_used, rate_json,
                       package_digest, authority_epoch
                FROM plugin_standing_grants
                WHERE plugin_id = ? AND permission_id = ?
                """,
                (plugin_id, permission_id),
            ).fetchone()
            if row is None:
                return
            if binding == "":
                raise RuntimeError("plugin_package_changed")
            stored_digest = str(row["package_digest"] or "")
            if int(row["authority_epoch"] or 0) != epoch:
                raise RuntimeError("standing_grant_denied")
            if (binding is None and stored_digest) or (
                binding is not None and stored_digest != binding
            ):
                raise RuntimeError("standing_grant_denied")
            if str(row["state"] or "") != "active":
                raise RuntimeError("standing_grant_revoked")
            try:
                document = json.loads(row["grant_json"] or "")
                stamps = json.loads(row["rate_json"] or "[]")
                grant = parse_standing_grant(document, permission_id=permission_id)
            except (json.JSONDecodeError, StandingGrantDenied):
                raise RuntimeError("standing_grant_denied") from None
            if not isinstance(stamps, list) or any(not isinstance(item, str) for item in stamps):
                raise RuntimeError("standing_grant_denied")
            stamp = _utcnow()
            try:
                used, stored, recent = evaluate_standing_use(
                    grant,
                    now=_parse_utc(stamp),
                    action_id=action_id,
                    operations_used=int(row["operations_used"] or 0),
                    storage_used=int(row["storage_used"] or 0),
                    rate_stamps=stamps,
                    nbytes=nbytes,
                    stamp=stamp,
                )
            except StandingGrantDenied as exc:
                code = exc.code if exc.code != "grant_invalid" else "standing_grant_denied"
                raise RuntimeError(code) from None
            updated = conn.execute(
                """
                UPDATE plugin_standing_grants
                SET operations_used = ?, storage_used = ?, rate_json = ?, updated_at = ?
                WHERE plugin_id = ? AND permission_id = ? AND state = 'active'
                """,
                (
                    used,
                    stored,
                    json.dumps(recent, separators=(",", ":")),
                    stamp,
                    plugin_id,
                    permission_id,
                ),
            )
            if not updated.rowcount:
                raise RuntimeError("standing_grant_revoked")
            conn.commit()

    def _standing_grant_view(
        self,
        plugin_id: str,
        permission_id: str,
        state: str,
        document: dict[str, Any],
        operations_used: int,
        storage_used: int,
    ) -> dict[str, Any]:
        view = {
            "plugin_id": plugin_id,
            "permission_id": permission_id,
            "state": state,
            "expires_at": document.get("expires_at"),
            "operation_limit": document.get("operation_limit"),
            "operations_used": operations_used,
            "rate_limit": document.get("rate_limit"),
            "rate_window_seconds": document.get("rate_window_seconds"),
            "actions": list(document.get("actions") or []),
            "storage_used": storage_used,
        }
        if "storage_bytes" in document:
            view["storage_bytes"] = document["storage_bytes"]
        return view

    def _ensure_plugin_standing_table(self, conn: Any) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS plugin_standing_grants (
                plugin_id TEXT NOT NULL,
                permission_id TEXT NOT NULL,
                state TEXT NOT NULL,
                grant_json TEXT NOT NULL,
                operations_used INTEGER NOT NULL DEFAULT 0,
                storage_used INTEGER NOT NULL DEFAULT 0,
                rate_json TEXT NOT NULL DEFAULT '[]',
                package_digest TEXT,
                authority_epoch INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (plugin_id, permission_id)
            )
            """
        )

    def _delete_plugin_standing_grants(self, conn: Any, plugin_id: str) -> None:
        self._ensure_plugin_standing_table(conn)
        conn.execute(
            "DELETE FROM plugin_standing_grants WHERE plugin_id = ?",
            (plugin_id,),
        )

    def _plugin_join_request_item(self, room_id: str, join_request_id: str) -> dict[str, Any]:
        for item in self.list_room_join_requests(room_id):
            if str(item.get("join_request_id") or "") == join_request_id:
                return dict(item)
        raise RuntimeError(f"unknown_room_join_request:{room_id}:{join_request_id}")

    def dispatch_plugin_join_request(
        self,
        *,
        plugin_id: str,
        room_id: str,
        join_request_id: str,
    ) -> dict[str, Any]:
        plugin_row = self._plugin_manifest_record(plugin_id)
        if plugin_row["status"] != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{plugin_id}")
        plugin = dict(plugin_row["manifest"])
        plugin["plugin_id"] = plugin_id
        self._require_plugin_package(plugin_id, plugin)
        execution = self._plugin_execution_contract(plugin)
        if str(execution.get("mode") or "manifest_only") != "subprocess_json_pipe":
            raise RuntimeError(f"plugin_not_executable:{plugin_id}")
        errors = self._plugin_runtime_contract_errors(plugin)
        if errors:
            raise RuntimeError(f"plugin_runtime_contract_invalid:{plugin_id}:{','.join(errors)}")
        event_payload = self._plugin_join_request_item(room_id, join_request_id)
        event_id = _uuid()
        session_state: dict[str, Any] = {
            "subscription_id": None,
            "acked_event_id": None,
            "action_result": None,
        }
        runner = self._plugin_sandbox_runner(plugin)

        def _reply(
            request_id: str,
            *,
            ok: bool,
            result: dict[str, Any] | None = None,
            error_code: str = "",
            error_message: str = "",
        ) -> dict[str, Any]:
            payload: dict[str, Any] = {
                "type": "response",
                "request_id": request_id,
                "ok": ok,
            }
            if ok:
                payload["result"] = redact_platform_secrets(dict(result or {}))
            else:
                safe_code = redact_platform_secret_text(error_code or "host_error") or "host_error"
                safe_message = redact_platform_secret_text(error_message or safe_code) or safe_code
                payload["error"] = {
                    "code": safe_code,
                    "message": safe_message,
                }
            return payload

        def _event_envelope(subscription_id: str) -> dict[str, Any]:
            return redact_platform_secrets({
                "type": "event",
                "event_id": event_id,
                "event_kind": "signal.event",
                "timestamp": _utcnow(),
                "payload": {
                    "subscription_id": subscription_id,
                    "signal": "room.on_join_request",
                    "scope": {"room_id": room_id},
                    "event": event_payload,
                },
            })

        def _handle_plugin_request(message: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            request_id = str(message.get("request_id") or "")
            op = str(message.get("op") or "")
            params = dict(message.get("params") or {})
            try:
                permission_map = self._live_plugin_permission_map(plugin_id)
                self._reject_forged_plugin_identity(message, plugin_id)
            except Exception as exc:
                error_code = str(exc) or "host_error"
                return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
            if op in _PLUGIN_DELEGATION_OPS or op in _PLUGIN_DELEGATION_GRANT_OPS:
                try:
                    result = self._plugin_delegation_request(
                        grantee_plugin_id=plugin_id,
                        op=op,
                        params=params,
                        default_room_id=room_id,
                        default_join_request_id=join_request_id,
                        default_identity_id=str(event_payload.get("identity_id") or ""),
                    )
                except Exception as exc:
                    error_code = str(exc) or "host_error"
                    return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
                session_state["action_result"] = redact_platform_secrets(dict(result))
                return (_reply(request_id, ok=True, result=dict(result)), [])
            if op == "host.get_context":
                return (
                    _reply(
                        request_id,
                        ok=True,
                        result=self._plugin_host_context(
                            plugin=plugin,
                            activation_scope={"room_id": room_id, "join_request_id": join_request_id},
                        ),
                    ),
                    [],
                )
            if op == "host.get_permissions":
                return (_reply(request_id, ok=True, result={"items": self._plugin_host_permissions(plugin)}), [])
            if op == "signal.subscribe":
                signal = str(params.get("signal") or "")
                scope = dict(params.get("scope") or {})
                if signal != "room.on_join_request":
                    return (_reply(request_id, ok=False, error_code="unsupported_signal", error_message=signal), [])
                if str(scope.get("room_id") or "") != room_id:
                    return (_reply(request_id, ok=False, error_code="scope_mismatch", error_message="room_id"), [])
                if not self._plugin_permission_granted(permission_map, "room.join_request_inspect"):
                    return (_reply(request_id, ok=False, error_code="permission_denied", error_message="room.join_request_inspect"), [])
                subscription_id = f"sub-{join_request_id}"
                session_state["subscription_id"] = subscription_id
                return (
                    _reply(
                        request_id,
                        ok=True,
                        result={
                            "subscription_id": subscription_id,
                            "signal": signal,
                            "scope": {"room_id": room_id},
                        },
                    ),
                    [_event_envelope(subscription_id)],
                )
            if op == "action.execute":
                action_id = str(params.get("action_id") or "")
                action_params = dict(params.get("params") or {})
                try:
                    result = self._execute_plugin_host_action(
                        plugin_id=plugin_id,
                        action_id=action_id,
                        action_params=action_params,
                        default_room_id=room_id,
                        default_join_request_id=join_request_id,
                        default_identity_id=str(event_payload.get("identity_id") or ""),
                    )
                except Exception as exc:
                    error_code = str(exc) or "host_error"
                    return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
                session_state["action_result"] = redact_platform_secrets(dict(result))
                return (_reply(request_id, ok=True, result=dict(result)), [])
            if op == "event.ack":
                ack_event_id = str(params.get("event_id") or "")
                if ack_event_id != event_id:
                    return (_reply(request_id, ok=False, error_code="unknown_event", error_message=ack_event_id), [])
                session_state["acked_event_id"] = ack_event_id
                return (_reply(request_id, ok=True, result={"event_id": ack_event_id, "status": str(params.get("status") or "handled")}), [])
            return (_reply(request_id, ok=False, error_code="unsupported_op", error_message=op), [])

        transcript = self._run_plugin_session(runner, _handle_plugin_request)
        return {
            "plugin_id": plugin_id,
            "room_id": room_id,
            "join_request_id": join_request_id,
            "acked": session_state["acked_event_id"] == event_id,
            "subscription_id": session_state["subscription_id"],
            "action_result": redact_platform_secrets(dict(session_state["action_result"] or {})),
            "transcript_length": len(transcript),
        }

    def dispatch_plugin_command(
        self,
        *,
        plugin_id: str,
        command: str,
        params: dict[str, Any] | None = None,
        activation_scope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        plugin_row = self._plugin_manifest_record(plugin_id)
        if plugin_row["status"] != "enabled":
            raise RuntimeError(f"plugin_not_enabled:{plugin_id}")
        plugin = dict(plugin_row["manifest"])
        plugin["plugin_id"] = plugin_id
        self._require_plugin_package(plugin_id, plugin)
        execution = self._plugin_execution_contract(plugin)
        if str(execution.get("mode") or "manifest_only") != "subprocess_json_pipe":
            raise RuntimeError(f"plugin_not_executable:{plugin_id}")
        errors = self._plugin_runtime_contract_errors(plugin)
        if errors:
            raise RuntimeError(f"plugin_runtime_contract_invalid:{plugin_id}:{','.join(errors)}")
        runner = self._plugin_sandbox_runner(plugin)
        session_state: dict[str, Any] = {
            "acked_event_id": None,
            "action_result": None,
        }
        command_key = str(command or "").strip()
        if not command_key:
            raise RuntimeError("plugin_command_required")
        command_event_id = _uuid()
        scope = dict(activation_scope or {})

        def _reply(
            request_id: str,
            *,
            ok: bool,
            result: dict[str, Any] | None = None,
            error_code: str = "",
            error_message: str = "",
        ) -> dict[str, Any]:
            payload: dict[str, Any] = {
                "type": "response",
                "request_id": request_id,
                "ok": ok,
            }
            if ok:
                payload["result"] = redact_platform_secrets(dict(result or {}))
            else:
                safe_code = redact_platform_secret_text(error_code or "host_error") or "host_error"
                safe_message = redact_platform_secret_text(error_message or safe_code) or safe_code
                payload["error"] = {
                    "code": safe_code,
                    "message": safe_message,
                }
            return payload

        def _command_event() -> dict[str, Any]:
            return redact_platform_secrets({
                "type": "event",
                "event_id": command_event_id,
                "event_kind": "plugin.command",
                "timestamp": _utcnow(),
                "payload": {
                    "command": command_key,
                    "params": dict(params or {}),
                    "activation_scope": dict(scope),
                },
            })

        def _handle_plugin_request(message: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
            request_id = str(message.get("request_id") or "")
            op = str(message.get("op") or "")
            request_params = dict(message.get("params") or {})
            try:
                permission_map = self._live_plugin_permission_map(plugin_id)
                self._reject_forged_plugin_identity(message, plugin_id)
            except Exception as exc:
                error_code = str(exc) or "host_error"
                return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
            if op in _PLUGIN_DELEGATION_OPS or op in _PLUGIN_DELEGATION_GRANT_OPS:
                try:
                    result = self._plugin_delegation_request(
                        grantee_plugin_id=plugin_id,
                        op=op,
                        params=request_params,
                        default_room_id=str(scope.get("room_id") or ""),
                        default_join_request_id=str(scope.get("join_request_id") or ""),
                        default_identity_id=str(scope.get("target_identity_id") or ""),
                    )
                except Exception as exc:
                    error_code = str(exc) or "host_error"
                    return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
                session_state["action_result"] = redact_platform_secrets(dict(result))
                return (_reply(request_id, ok=True, result=dict(result)), [])
            if op == "host.get_context":
                context_scope = dict(scope)
                context_scope["command"] = command_key
                return (
                    _reply(
                        request_id,
                        ok=True,
                        result=self._plugin_host_context(
                            plugin=plugin,
                            activation_scope=context_scope,
                        ),
                    ),
                    [],
                )
            if op == "host.get_permissions":
                return (
                    _reply(request_id, ok=True, result={"items": self._plugin_host_permissions(plugin)}),
                    [_command_event()],
                )
            if op == "signal.subscribe":
                signal = str(request_params.get("signal") or "")
                signal_scope = dict(request_params.get("scope") or {})
                room_id = str(scope.get("room_id") or "")
                if signal != "room.on_join_request":
                    return (_reply(request_id, ok=False, error_code="unsupported_signal", error_message=signal), [])
                if not room_id or str(signal_scope.get("room_id") or "") != room_id:
                    return (_reply(request_id, ok=False, error_code="scope_mismatch", error_message="room_id"), [])
                if not self._plugin_permission_granted(permission_map, "room.join_request_inspect"):
                    return (_reply(request_id, ok=False, error_code="permission_denied", error_message="room.join_request_inspect"), [])
                subscription_id = f"sub-{command_event_id}"
                return (
                    _reply(
                        request_id,
                        ok=True,
                        result={
                            "subscription_id": subscription_id,
                            "signal": signal,
                            "scope": {"room_id": room_id},
                        },
                    ),
                    [],
                )
            if op == "action.execute":
                action_id = str(request_params.get("action_id") or "")
                action_params = dict(request_params.get("params") or {})
                try:
                    result = self._execute_plugin_host_action(
                        plugin_id=plugin_id,
                        action_id=action_id,
                        action_params=action_params,
                        default_room_id=str(scope.get("room_id") or ""),
                        default_join_request_id=str(scope.get("join_request_id") or ""),
                        default_identity_id=str(scope.get("target_identity_id") or ""),
                    )
                except Exception as exc:
                    error_code = str(exc) or "host_error"
                    return (_reply(request_id, ok=False, error_code=error_code, error_message=error_code), [])
                session_state["action_result"] = redact_platform_secrets(dict(result))
                return (_reply(request_id, ok=True, result=dict(result)), [])
            if op == "event.ack":
                ack_event_id = str(request_params.get("event_id") or "")
                if ack_event_id != command_event_id:
                    return (_reply(request_id, ok=False, error_code="unknown_event", error_message=ack_event_id), [])
                session_state["acked_event_id"] = ack_event_id
                return (_reply(request_id, ok=True, result={"event_id": ack_event_id, "status": str(request_params.get("status") or "handled")}), [])
            return (_reply(request_id, ok=False, error_code="unsupported_op", error_message=op), [])

        transcript = self._run_plugin_session(runner, _handle_plugin_request)
        plugin_payload: dict[str, Any] = {}
        for item in reversed(transcript):
            message_type = str(item.get("type") or "")
            if message_type not in {"result", "plugin.result"}:
                continue
            if isinstance(item.get("result"), dict):
                plugin_payload = dict(item["result"])
            elif isinstance(item.get("payload"), dict):
                plugin_payload = dict(item["payload"])
            elif isinstance(item.get("item"), dict):
                plugin_payload = dict(item["item"])
            break
        return {
            "plugin_id": plugin_id,
            "command": command_key,
            "acked": session_state["acked_event_id"] == command_event_id,
            "activation_scope": dict(scope),
            "result": attribute_plugin_output(plugin_id, plugin_payload),
            "action_result": redact_platform_secrets(dict(session_state["action_result"] or {})),
            "transcript_length": len(transcript),
        }

    def process_pending_join_requests(self, *, room_ids: list[str] | None = None) -> dict[str, Any]:
        if not self._local_active_session():
            return {
                "plugin_id": None,
                "rooms_scanned": 0,
                "requests_seen": 0,
                "processed": 0,
                "errors": [],
            }
        rooms = list(room_ids or [str(item.get("room_id") or "") for item in self.list_rooms()])
        requests_seen = 0
        processed = 0
        errors: list[str] = []
        rooms_scanned = 0
        used_plugin_ids: set[str] = set()
        for room_id in rooms:
            room_key = str(room_id or "").strip()
            if not room_key:
                continue
            rooms_scanned += 1
            try:
                plugin_id = self._assigned_plugin_for_signal(room_key, "room.on_join_request")
            except Exception as exc:
                errors.append(redact_platform_secret_text(f"{room_key}:{exc}"))
                continue
            if not plugin_id:
                continue
            used_plugin_ids.add(plugin_id)
            try:
                items = self.list_room_join_requests(room_key)
            except Exception as exc:
                errors.append(redact_platform_secret_text(f"{room_key}:{exc}"))
                continue
            for item in items:
                if str(item.get("request_state") or "") != "pending":
                    continue
                requests_seen += 1
                join_request_id = str(item.get("join_request_id") or "")
                if not join_request_id:
                    continue
                try:
                    if self._resident_covers(plugin_id, "room.on_join_request", room_key):
                        self.enqueue_plugin_resident_event(
                            plugin_id=plugin_id,
                            signal="room.on_join_request",
                            body=dict(item),
                            scope={"room_id": room_key},
                        )
                    else:
                        self.dispatch_plugin_join_request(
                            plugin_id=plugin_id,
                            room_id=room_key,
                            join_request_id=join_request_id,
                        )
                    processed += 1
                except Exception as exc:
                    errors.append(redact_platform_secret_text(f"{room_key}:{join_request_id}:{exc}"))
        return {
            "plugin_id": sorted(used_plugin_ids)[0] if used_plugin_ids else None,
            "plugin_ids": sorted(used_plugin_ids),
            "rooms_scanned": rooms_scanned,
            "requests_seen": requests_seen,
            "processed": processed,
            "errors": errors,
        }

    def list_plugins(self) -> list[dict[str, Any]]:
        manifest = self._load_manifest()
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT plugin_id, source, status, required, manifest_json, package_digest, updated_at
                FROM plugin_status
                ORDER BY plugin_id
                """
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            plugin = json.loads(row["manifest_json"] or "{}")
            runtime_contract_errors = self._plugin_runtime_contract_errors(plugin)
            permissions = self._plugin_permissions(plugin)
            missing_required_permissions = self._plugin_missing_required_permissions(plugin)
            plugin["plugin_id"] = str(row["plugin_id"])
            removed = self._plugin_removed(str(row["plugin_id"]))
            items.append({
                "plugin_id": row["plugin_id"],
                "status": "removed" if removed else row["status"],
                "required": bool(row["required"]),
                "manifest": plugin,
                "source": row["source"],
                "package_digest": row["package_digest"],
                "package_changed": self._plugin_binding_digest(str(row["plugin_id"]), plugin) == "",
                "updated_at": row["updated_at"],
                "runtime_contract_ok": not runtime_contract_errors,
                "runtime_contract_errors": runtime_contract_errors,
                "plugin_storage": self._plugin_storage_contract(plugin),
                "plugin_runtime": self._plugin_runtime_descriptor(plugin),
                "permissions": permissions,
                "missing_required_permissions": missing_required_permissions,
            })
        if not items:
            for plugin in manifest.get("plugins") or []:
                if self._plugin_removed(str(plugin.get("plugin_id") or "")):
                    continue
                runtime_contract_errors = self._plugin_runtime_contract_errors(plugin)
                permissions = self._plugin_permissions(plugin)
                missing_required_permissions = self._plugin_missing_required_permissions(plugin)
                items.append({
                    "plugin_id": str(plugin.get("plugin_id") or ""),
                    "status": "discovered",
                    "required": bool(plugin.get("required")),
                    "manifest": plugin,
                    "source": "node",
                    "updated_at": manifest.get("node", {}).get("updated_at"),
                    "runtime_contract_ok": not runtime_contract_errors,
                    "runtime_contract_errors": runtime_contract_errors,
                    "plugin_storage": self._plugin_storage_contract(plugin),
                    "plugin_runtime": self._plugin_runtime_descriptor(plugin),
                    "permissions": permissions,
                    "missing_required_permissions": missing_required_permissions,
                })
            existing_ids = {str(item.get("plugin_id") or "") for item in items}
            for plugin_id, plugin in self._load_local_plugin_manifests().items():
                if plugin_id in existing_ids or self._plugin_removed(plugin_id):
                    continue
                runtime_contract_errors = self._plugin_runtime_contract_errors(plugin)
                permissions = self._plugin_permissions(plugin)
                missing_required_permissions = self._plugin_missing_required_permissions(plugin)
                items.append({
                    "plugin_id": plugin_id,
                    "status": "discovered",
                    "required": bool(plugin.get("required")),
                    "manifest": plugin,
                    "source": "local",
                    "updated_at": None,
                    "runtime_contract_ok": not runtime_contract_errors,
                    "runtime_contract_errors": runtime_contract_errors,
                    "plugin_storage": self._plugin_storage_contract(plugin),
                    "plugin_runtime": self._plugin_runtime_descriptor(plugin),
                    "permissions": permissions,
                    "missing_required_permissions": missing_required_permissions,
                })
        return items

    def list_groups(self) -> list[dict[str, Any]]:
        return list(self._invoke_node_action("group.list").get("items") or [])

    def list_group_members(self, group_id: str) -> list[dict[str, Any]]:
        response = self._invoke_node_action(
            "group.members.list",
            payload={"group_id": group_id},
        )
        return list(response.get("items") or [])

    def list_group_roles(self, group_id: str) -> list[dict[str, Any]]:
        response = self._invoke_node_action(
            "group.roles.list",
            payload={"group_id": group_id},
        )
        return list(response.get("items") or [])

    def list_group_invitations(self) -> list[dict[str, Any]]:
        response = self._invoke_node_action("group.invitations.list")
        return list(response.get("items") or [])

    def list_pending_requests(
        self,
        *,
        request_kind: str | None = None,
        request_state: str = "pending",
    ) -> list[dict[str, Any]]:
        items = list(self.list_consent_requests(request_kind=request_kind, request_state=request_state))
        normalized_request_kind = str(request_kind or "").strip()
        normalized_request_state = str(request_state or "pending").strip()
        if normalized_request_state == "pending" and (
            not normalized_request_kind or normalized_request_kind == "network_group.membership"
        ):
            try:
                registry_invites = list((self.list_registry_network_group_invitations().get("items") or []))
            except RuntimeError as exc:
                if str(exc) not in {"registry_unavailable", "identity_not_found"}:
                    raise
                registry_invites = []
            items.extend(self._pending_request_from_registry_invitation(dict(item)) for item in registry_invites)
        items.sort(
            key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""),
            reverse=True,
        )
        return items

    def list_consent_requests(
        self,
        *,
        request_kind: str | None = None,
        request_state: str = "pending",
    ) -> list[dict[str, Any]]:
        response = self._invoke_node_action(
            "request.list",
            payload={
                "request_kind": request_kind,
                "request_state": request_state,
            },
        )
        return list(response.get("items") or [])

    def accept_pending_request(self, *, request_id: str) -> dict[str, Any]:
        normalized_request_id = str(request_id or "").strip()
        registry_group_id = self._registry_network_group_id_from_request_id(normalized_request_id)
        if registry_group_id:
            return dict(self.accept_registry_network_group_invitation(group_id=registry_group_id))
        return self.accept_consent_request(request_id=normalized_request_id)

    def decline_pending_request(self, *, request_id: str) -> dict[str, Any]:
        normalized_request_id = str(request_id or "").strip()
        registry_group_id = self._registry_network_group_id_from_request_id(normalized_request_id)
        if registry_group_id:
            return dict(self.decline_registry_network_group_invitation(group_id=registry_group_id))
        return self.decline_consent_request(request_id=normalized_request_id)

    def list_friends(self) -> list[dict[str, Any]]:
        response = self._invoke_node_action("friend.list")
        return list(response.get("items") or [])

    def send_friend_request(
        self,
        *,
        target_identity_id: str,
        request_ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "friend.request",
            payload={
                "target_identity_id": target_identity_id,
                "request_ttl_seconds": request_ttl_seconds,
            },
        )
        return dict(response.get("item") or {})

    def offer_teleport(
        self,
        *,
        target_identity_id: str,
        landmark: dict[str, Any],
        request_ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "teleport.offer",
            payload={
                "target_identity_id": target_identity_id,
                "landmark": dict(landmark),
                "request_ttl_seconds": request_ttl_seconds,
            },
        )
        return dict(response.get("item") or {})

    def post_ad(self, ad: dict[str, Any]) -> dict[str, Any]:
        response = self._invoke_node_action("ad.post", payload={"ad": dict(ad)})
        return dict(response.get("item") or {})

    def search_ads(
        self,
        *,
        query: str | None = None,
        category: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "ad.search",
            payload={
                "query": query,
                "category": category,
                "limit": limit,
                "offset": offset,
            },
        )
        return {
            "count": int(response.get("count") or 0),
            "items": list(response.get("items") or []),
        }

    def withdraw_ad(self, *, ad_id: str) -> dict[str, Any]:
        response = self._invoke_node_action("ad.withdraw", payload={"ad_id": ad_id})
        return dict(response.get("item") or {})

    def remove_friend(self, *, friend_identity_id: str) -> None:
        self._invoke_node_action(
            "friend.remove",
            payload={"friend_identity_id": friend_identity_id},
        )

    def request_user_datastream(
        self,
        *,
        target_identity_id: str,
        stream_kind: str = "global.messaging",
        relay_mode: str = "auto",
        plugin_id: str = "",
        request_ttl_seconds: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "user.datastream.request",
            payload={
                "target_identity_id": target_identity_id,
                "stream_kind": stream_kind,
                "relay_mode": relay_mode,
                "plugin_id": plugin_id,
                "request_ttl_seconds": request_ttl_seconds,
                "metadata": dict(metadata or {}),
            },
        )
        return dict(response.get("item") or {})

    def list_user_datastreams(
        self,
        *,
        peer_identity_id: str | None = None,
        status: str = "active",
    ) -> list[dict[str, Any]]:
        response = self._invoke_node_action(
            "user.datastream.list",
            payload={
                "peer_identity_id": peer_identity_id,
                "status": status,
            },
        )
        return list(response.get("items") or [])

    def revoke_user_datastream(self, *, stream_id: str) -> dict[str, Any]:
        response = self._invoke_node_action(
            "user.datastream.revoke",
            payload={"stream_id": stream_id},
        )
        return dict(response.get("item") or {})

    def send_global_message(
        self,
        *,
        stream_id: str,
        body_encrypted: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        stream = next(
            (
                item
                for item in self.list_user_datastreams(status="active")
                if str(item.get("stream_id") or "") == str(stream_id)
            ),
            None,
        )
        if not stream:
            raise RuntimeError("global_message_stream_not_found")
        if str(stream.get("stream_kind") or "") != "global.messaging":
            raise RuntimeError("global_message_stream_kind_invalid")
        peer_identity_id = str(stream.get("peer_identity_id") or "").strip()
        if not peer_identity_id:
            raise RuntimeError("global_message_peer_missing")
        routing = dict(stream.get("routing") or {})
        result = self.send_registry_global_message(
            recipient_identity_id=peer_identity_id,
            stream_ref=str(stream.get("stream_id") or ""),
            stream_kind="global.messaging",
            relay_mode_requested=str(stream.get("relay_mode_requested") or "auto"),
            plugin_id=str(stream.get("plugin_id") or ""),
            body_encrypted=body_encrypted,
            metadata={
                **dict(metadata or {}),
                "routing_mode": str(routing.get("routing_mode") or ""),
                "peer_identity_id": peer_identity_id,
            },
        )
        self._record_outbox(
            "global_message.send",
            {
                "stream_id": stream_id,
                "recipient_identity_id": peer_identity_id,
                "body_encrypted": body_encrypted,
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        return result

    def sync_global_messages(
        self,
        *,
        limit: int = 100,
        peer_identity_id: str | None = None,
        mark_consumed: bool = False,
    ) -> dict[str, int]:
        result = self.list_registry_global_messages(
            peer_identity_id=peer_identity_id,
            limit=limit,
            unconsumed_only=True,
            mark_consumed=mark_consumed,
        )
        messages = list(result.get("items") or [])
        now = _utcnow()
        added = 0
        with self._connect(self.paths.state_db) as conn:
            seen_ids = {
                row["source_id"]
                for row in conn.execute(
                    "SELECT source_id FROM inbox_events WHERE event_kind = 'global_message'"
                ).fetchall()
            }
            for message in messages:
                message_id = str(message.get("message_id") or "")
                if not message_id or message_id in seen_ids:
                    continue
                self._enforce_event_rate_limit()
                conn.execute(
                    """
                    INSERT INTO inbox_events (
                        event_id, room_id, event_kind, source_id, payload_json, created_at
                    ) VALUES (?, NULL, 'global_message', ?, ?, ?)
                    """,
                    (
                        f"global:{message_id}",
                        message_id,
                        json.dumps(message, sort_keys=True),
                        now,
                    ),
                )
                added += 1
                seen_ids.add(message_id)
            conn.commit()
        session = self._local_active_session()
        if self._session_auto_consumes_inbox(session):
            self._consume_pending_inbox(event_kinds=["global_message"])
        return {"messages": len(messages), "inbox_events": added}

    def create_group(
        self,
        *,
        display_name: str,
        group_scope: str = "local",
        description: str = "",
        image_url: str = "",
        visibility: str = "private",
        relay_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "group.create",
            payload={
                "display_name": display_name,
                "group_scope": group_scope,
                "description": description,
                "image_url": image_url,
                "visibility": visibility,
                "relay_id": relay_id,
                "metadata": dict(metadata or {}),
            },
        )
        return dict(response.get("item") or {})

    def set_group_relay(self, *, group_id: str, relay_id: str) -> dict[str, Any]:
        response = self._invoke_node_action(
            "group.relay.set",
            payload={"group_id": group_id, "relay_id": relay_id},
        )
        return dict(response.get("item") or {})

    def clear_group_relay(self, *, group_id: str) -> dict[str, Any]:
        response = self._invoke_node_action(
            "group.relay.clear",
            payload={"group_id": group_id},
        )
        return dict(response.get("item") or {})

    def delete_group(self, *, group_id: str) -> None:
        self._invoke_node_action(
            "group.delete",
            payload={"group_id": group_id},
        )

    def add_group_member(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        membership_state: str = "invited",
        invite_ttl_seconds: int | None = None,
    ) -> None:
        self._invoke_node_action(
            "group.member.add",
            payload={
                "group_id": group_id,
                "member_identity_id": member_identity_id,
                "membership_state": membership_state,
                "invite_ttl_seconds": invite_ttl_seconds,
            },
        )

    def create_group_role(
        self,
        *,
        group_id: str,
        display_name: str,
        title: str = "",
        permissions: list[str] | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "group.role.create",
            payload={
                "group_id": group_id,
                "display_name": display_name,
                "title": title,
                "permissions": list(permissions or []),
            },
        )
        return dict(response.get("item") or {})

    def assign_group_role(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        role_id: str,
    ) -> None:
        self._invoke_node_action(
            "group.role.assign",
            payload={
                "group_id": group_id,
                "member_identity_id": member_identity_id,
                "role_id": role_id,
            },
        )

    def unassign_group_role(
        self,
        *,
        group_id: str,
        member_identity_id: str,
        role_id: str,
    ) -> None:
        self._invoke_node_action(
            "group.role.unassign",
            payload={
                "group_id": group_id,
                "member_identity_id": member_identity_id,
                "role_id": role_id,
            },
        )

    def accept_group_invitation(self, *, group_id: str) -> None:
        self._invoke_node_action(
            "group.invitation.accept",
            payload={"group_id": group_id},
        )

    def decline_group_invitation(self, *, group_id: str) -> None:
        self._invoke_node_action(
            "group.invitation.decline",
            payload={"group_id": group_id},
        )

    def accept_consent_request(self, *, request_id: str) -> dict[str, Any]:
        response = self._invoke_node_action(
            "request.accept",
            payload={"request_id": request_id},
        )
        return dict(response.get("item") or {})

    def decline_consent_request(self, *, request_id: str) -> dict[str, Any]:
        response = self._invoke_node_action(
            "request.decline",
            payload={"request_id": request_id},
        )
        return dict(response.get("item") or {})

    def list_room_policy_rules(self, room_id: str) -> list[dict[str, Any]]:
        response = self._invoke_node_action(
            "room.policy.list",
            payload={"room_id": room_id},
        )
        return list(response.get("items") or [])

    def create_room_join_request(self, room_id: str) -> dict[str, Any]:
        response = self._invoke_node_action("room.join.request", payload={"room_id": room_id})
        return dict(response.get("item") or {})

    def list_room_join_requests(self, room_id: str) -> list[dict[str, Any]]:
        response = self._invoke_node_action("room.join_requests", payload={"room_id": room_id})
        return list(response.get("items") or [])

    def allow_room_join_request(self, *, room_id: str, join_request_id: str, reason: str = "") -> dict[str, Any]:
        response = self._invoke_node_action(
            "room.allow_join",
            payload={"room_id": room_id, "join_request_id": join_request_id, "reason": reason},
        )
        return dict(response.get("item") or {})

    def deny_room_join_request(self, *, room_id: str, join_request_id: str, reason: str = "") -> dict[str, Any]:
        response = self._invoke_node_action(
            "room.deny_join",
            payload={"room_id": room_id, "join_request_id": join_request_id, "reason": reason},
        )
        return dict(response.get("item") or {})

    def kick_room_participant(
        self,
        *,
        room_id: str,
        target_participant_id: str,
        reason: str = "",
    ) -> None:
        self._invoke_node_action(
            "room.kick",
            payload={
                "room_id": room_id,
                "target_participant_id": target_participant_id,
                "reason": reason,
            },
        )

    def ban_room_identity(
        self,
        *,
        room_id: str,
        target_identity_id: str,
        target_participant_id: str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "room.ban",
            payload={
                "room_id": room_id,
                "target_identity_id": target_identity_id,
                "target_participant_id": target_participant_id,
                "reason": reason,
            },
        )
        return dict(response.get("item") or {})

    def get_room_permission_surface(self, room_id: str) -> dict[str, Any]:
        room = next((item for item in self.list_rooms() if str(item.get("room_id")) == room_id), None)
        rules = self.list_room_policy_rules(room_id)
        governance = self.get_node_governance_overview()
        groups = []
        identities_by_id: dict[str, dict[str, Any]] = {}

        for group in governance.get("groups") or []:
            group_id = str(group.get("group_id") or "")
            if not group_id:
                continue
            group_scope = str(group.get("group_scope") or "local").strip().lower() or "local"
            if group_scope == "network":
                roles = list((self.list_registry_network_group_roles(group_id).get("items") or []))
                members = list((self.list_registry_network_group_members(group_id).get("items") or []))
            else:
                roles = self.list_group_roles(group_id)
                members = self.list_group_members(group_id)
            groups.append(
                {
                    **dict(group),
                    "roles": roles,
                    "members": members,
                }
            )
            for member in members:
                identity_id = str(member.get("identity_id") or "")
                if not identity_id:
                    continue
                identities_by_id.setdefault(
                    identity_id,
                    {
                        "identity_id": identity_id,
                        "display_name": str(member.get("display_name") or identity_id),
                        "sources": [],
                    },
                )["sources"].append(
                    {
                        "kind": "group_member",
                        "group_id": group_id,
                        "group_display_name": str(group.get("display_name") or group_id),
                        "membership_state": str(member.get("membership_state") or ""),
                    }
                )

        participants = list(self._invoke_node_action("room.participants", payload={"room_id": room_id}).get("items") or [])
        for participant in participants:
            identity_id = str(participant.get("identity_id") or "")
            if not identity_id:
                continue
            identities_by_id.setdefault(
                identity_id,
                {
                    "identity_id": identity_id,
                    "display_name": str(participant.get("role_label") or identity_id),
                    "sources": [],
                },
            )["sources"].append(
                {
                    "kind": "room_participant",
                    "participant_id": str(participant.get("participant_id") or ""),
                    "membership_state": str(participant.get("membership_state") or ""),
                    "role_label": str(participant.get("role_label") or ""),
                }
            )

        return {
            "room": room or {"room_id": room_id},
            "governance": {
                "governing_group_id": governance.get("governing_group_id"),
                "governing_group_scope": governance.get("governing_group_scope"),
                "governing_group_display_name": str((governance.get("governing_group") or {}).get("display_name") or ""),
            },
            "available_permissions": [
                {
                    "action_key": "join",
                    "label": "Join access",
                    "modes": ["inherit", "allow", "deny"],
                },
                {
                    "action_key": "speak",
                    "label": "Speak access",
                    "modes": ["inherit", "allow", "deny"],
                },
            ],
            "target_kinds": ["identity", "group", "role"],
            "groups": groups,
            "identities": sorted(
                identities_by_id.values(),
                key=lambda item: (str(item.get("display_name") or "").lower(), str(item.get("identity_id") or "")),
            ),
            "rules": rules,
        }

    def set_room_policy_rule(
        self,
        *,
        room_id: str,
        action_key: str,
        target_kind: str,
        target_ref: str,
        access_mode: str,
        reason: str = "",
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "room.policy.set",
            payload={
                "room_id": room_id,
                "action_key": action_key,
                "target_kind": target_kind,
                "target_ref": target_ref,
                "access_mode": access_mode,
                "reason": reason,
                "expires_at": expires_at,
            },
        )
        return dict(response.get("item") or {})

    def apply_plugin_room_policy_rule(
        self,
        *,
        room_id: str,
        plugin_id: str,
        target_kind: str,
        target_ref: str,
        access_mode: str,
        change: str,
        reason: str = "",
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "room.policy_rule",
            payload={
                "room_id": room_id,
                "plugin_id": plugin_id,
                "target_kind": target_kind,
                "target_ref": target_ref,
                "access_mode": access_mode,
                "change": change,
                "reason": reason,
            },
        )
        return dict(response.get("item") or {})

    def get_node_governance(self) -> dict[str, Any]:
        return dict(self._invoke_node_action("node.governance.get").get("item") or {})

    def _compute_node_presence_validation(self, item: dict[str, Any]) -> dict[str, Any]:
        node_id = str(item.get("node_id") or "").strip()
        participant_ids = sorted(
            str(entry.get("participant_id") or "").strip()
            for entry in list(item.get("items") or [])
            if str(entry.get("participant_id") or "").strip()
        )
        nonce_seed = f"{node_id}|{'|'.join(participant_ids)}"
        computed_nonce = hashlib.sha256(nonce_seed.encode("utf-8")).hexdigest()[:32] if node_id else ""
        computed_hash = (
            hashlib.sha256(
                f"{node_id}|{computed_nonce}|{'|'.join(participant_ids)}".encode("utf-8")
            ).hexdigest()
            if node_id
            else ""
        )
        return {
            "locally_computed_presence_nonce": computed_nonce,
            "locally_computed_presence_hash": computed_hash,
            "presence_nonce_matches": computed_nonce == str(item.get("presence_nonce") or ""),
            "presence_hash_matches": computed_hash == str(item.get("presence_hash") or ""),
        }

    def _update_presence_validation_state(self, item: dict[str, Any]) -> dict[str, Any]:
        validation = self._compute_node_presence_validation(item)
        item.update(validation)
        matches = bool(validation["presence_nonce_matches"]) and bool(validation["presence_hash_matches"])
        now = datetime.now(UTC)
        grace_window_ms = max(
            0,
            int(item.get("grace_window_ms") or PRESENCE_VALIDATION_DEFAULT_GRACE_WINDOW_MS),
        )
        existing = dict(self._presence_validation_state or {})
        if matches:
            self._presence_validation_state = {
                "status": "ok",
                "warning": "",
                "event_delivery_blocked": False,
                "grace_window_ms": grace_window_ms,
                "node_presence_nonce": str(item.get("presence_nonce") or ""),
                "node_presence_hash": str(item.get("presence_hash") or ""),
                "locally_computed_presence_nonce": str(validation["locally_computed_presence_nonce"] or ""),
                "locally_computed_presence_hash": str(validation["locally_computed_presence_hash"] or ""),
                "participant_count": int(item.get("participant_count") or 0),
                "confidence_state": str(item.get("confidence_state") or "published"),
                "other_visible_participant_count": int(item.get("other_visible_participant_count") or 0),
                "other_witness_count": int(item.get("other_witness_count") or 0),
                "required_other_witnesses": int(item.get("required_other_witnesses") or 0),
                "all_visible_witnessed": bool(item.get("all_visible_witnessed")),
                "mismatch_kind": "",
                "first_mismatch_at": "",
                "confirmed_at": "",
                "report_sent": False,
                "report_error": "",
                "reported_at": "",
            }
            item["presence_validation"] = self._presence_validation_summary()
            return item

        mismatch_kind = (
            "presence_nonce_mismatch"
            if not bool(validation["presence_nonce_matches"])
            else "presence_hash_mismatch"
        )
        prior_first = str(existing.get("first_mismatch_at") or "")
        first_mismatch_at = prior_first or now.isoformat()
        elapsed_ms = 0
        if prior_first:
            try:
                elapsed_ms = int((now - _parse_utc(prior_first)).total_seconds() * 1000)
            except Exception:
                elapsed_ms = 0
        confirmed = bool(prior_first) and elapsed_ms >= grace_window_ms
        warning = (
            "Presence validation mismatch confirmed. Event delivery is blocked until the node roster matches again."
            if confirmed
            else "Presence validation mismatch detected. Waiting for the grace window before blocking event delivery."
        )
        next_state = {
            "status": "confirmed_mismatch" if confirmed else "mismatch_pending",
            "warning": warning,
            "event_delivery_blocked": confirmed,
            "grace_window_ms": grace_window_ms,
            "node_presence_nonce": str(item.get("presence_nonce") or ""),
            "node_presence_hash": str(item.get("presence_hash") or ""),
            "locally_computed_presence_nonce": str(validation["locally_computed_presence_nonce"] or ""),
            "locally_computed_presence_hash": str(validation["locally_computed_presence_hash"] or ""),
            "participant_count": int(item.get("participant_count") or 0),
            "confidence_state": str(item.get("confidence_state") or "published"),
            "other_visible_participant_count": int(item.get("other_visible_participant_count") or 0),
            "other_witness_count": int(item.get("other_witness_count") or 0),
            "required_other_witnesses": int(item.get("required_other_witnesses") or 0),
            "all_visible_witnessed": bool(item.get("all_visible_witnessed")),
            "mismatch_kind": mismatch_kind,
            "first_mismatch_at": first_mismatch_at,
            "confirmed_at": now.isoformat() if confirmed else "",
            "report_sent": bool(existing.get("report_sent")) and existing.get("mismatch_kind") == mismatch_kind,
            "report_error": str(existing.get("report_error") or ""),
            "reported_at": str(existing.get("reported_at") or ""),
        }
        self._presence_validation_state = next_state
        if confirmed:
            self._report_presence_validation_mismatch(next_state)
        item["presence_validation"] = self._presence_validation_summary()
        return item

    def inspect_node_presence(self) -> dict[str, Any]:
        item = dict(self._invoke_node_action("node.presence.inspect").get("item") or {})
        item = self._update_presence_validation_state(item)
        if bool(item.get("presence_nonce_matches")) and bool(item.get("presence_hash_matches")):
            self._auto_witness_node_presence(item)
        return item

    def get_node_governance_overview(self) -> dict[str, Any]:
        governance = self.get_node_governance()
        groups = list(self.list_groups())
        try:
            registry_groups = list((self.list_identity_registry_network_groups().get("items") or []))
        except Exception:
            registry_groups = []
        governance["groups"] = groups + registry_groups
        return governance

    def set_node_governing_group(self, *, group_id: str | None = None, group_scope: str = "local") -> dict[str, Any]:
        response = self._invoke_node_action(
            "node.governance.group.set",
            payload={
                "group_id": str(group_id or "").strip() or None,
                "group_scope": str(group_scope or "local").strip().lower() or "local",
            },
        )
        return dict(response.get("item") or {})

    def set_node_plugin_role_policy(
        self,
        *,
        plugin_id: str,
        role_id: str,
        access_mode: str,
    ) -> dict[str, Any]:
        response = self._invoke_node_action(
            "node.plugin.role_policies.set",
            payload={
                "plugin_id": plugin_id,
                "role_id": role_id,
                "access_mode": access_mode,
            },
        )
        return dict(response.get("item") or {})

    def list_plugin_permissions(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for plugin in self.list_plugins():
            for permission in plugin.get("permissions") or []:
                items.append({
                    "plugin_id": plugin["plugin_id"],
                    "plugin_display_name": str(plugin.get("manifest", {}).get("display_name") or plugin["plugin_id"]),
                    **permission,
                })
        return items

    def _plugin_recovery_required(self, plugin_id: str) -> bool:
        plugin_key = str(plugin_id or "")
        with self._plugin_sessions_lock:
            if plugin_key in self._plugin_emergency_disabled:
                return True
        try:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute(
                    "SELECT recovery_required FROM plugin_control WHERE plugin_id = ?",
                    (plugin_key,),
                ).fetchone()
        except sqlite3.Error:
            return False
        return bool(row and int(row["recovery_required"] or 0))

    def _record_plugin_audit(
        self,
        conn: sqlite3.Connection,
        *,
        plugin_id: str,
        event_kind: str,
        detail: dict[str, Any],
    ) -> str:
        audit_id = _uuid()
        safe = redact_platform_secrets(dict(detail))
        conn.execute(
            """
            INSERT INTO plugin_audit_events (
                audit_id, plugin_id, event_kind, detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (
                audit_id,
                plugin_id,
                event_kind,
                json.dumps(safe, sort_keys=True, default=str),
                _utcnow(),
            ),
        )
        return audit_id

    def emergency_disable_plugin(self, *, plugin_id: str, reason: str = "") -> dict[str, Any]:
        """Stop one plugin now. Grants stay revoked until an operator grants them again."""
        plugin_key = str(plugin_id or "").strip()
        if not plugin_key:
            raise RuntimeError("invalid_plugin_id")
        record = self._plugin_manifest_record(plugin_key)
        declared = self._plugin_declared_permissions(dict(record.get("manifest") or {}))
        safe_reason = redact_platform_secret_text(self._plugin_plain_reason(reason))
        epoch = self._plugin_authority_epoch(plugin_key)
        with self._plugin_sessions_lock:
            if self._closed:
                raise RuntimeError("runtime_closed")
            generation = int(self._plugin_generation.get(plugin_key, 0)) + 1
            self._plugin_generation[plugin_key] = generation
            self._plugin_emergency_disabled.add(plugin_key)
            control = self._plugin_residents.get(plugin_key)
            if control is not None:
                control.stop_event.set()
            runners = [
                runner
                for runner in self._plugin_sessions
                if self._plugin_session_id(runner) == plugin_key
            ]
            for runner in runners:
                self._plugin_sessions.discard(runner)
                self._plugin_session_messages.pop(id(runner), None)
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "UPDATE plugin_status SET status = ?, updated_at = ? WHERE plugin_id = ?",
                ("disabled", now, plugin_key),
            )
            grants_revoked = 0
            for item in declared:
                permission_id = str(item.get("permission_id") or "")
                if not permission_id:
                    continue
                existing = conn.execute(
                    """
                    SELECT state FROM plugin_permission_grants
                    WHERE plugin_id = ? AND permission_id = ?
                    """,
                    (plugin_key, permission_id),
                ).fetchone()
                if existing is None:
                    effective = "granted" if str(item.get("grant_mode") or "") == "default" else "requested"
                else:
                    effective = str(existing["state"] or "")
                if effective == "granted":
                    grants_revoked += 1
                conn.execute(
                    """
                    INSERT INTO plugin_permission_grants (
                        plugin_id, permission_id, state, package_digest, authority_epoch, updated_at
                    ) VALUES (?, ?, 'revoked', (
                        SELECT package_digest FROM plugin_status WHERE plugin_id = ?
                    ), ?, ?)
                    ON CONFLICT(plugin_id, permission_id) DO UPDATE SET
                        state = 'revoked',
                        package_digest = excluded.package_digest,
                        authority_epoch = excluded.authority_epoch,
                        updated_at = excluded.updated_at
                    """,
                    (plugin_key, permission_id, plugin_key, epoch, now),
                )
            delegations = conn.execute(
                """
                UPDATE plugin_delegations
                SET state = 'revoked', updated_at = ?
                WHERE state = 'active'
                  AND (grantee_plugin_id = ? OR grantor_plugin_id = ?)
                """,
                (now, plugin_key, plugin_key),
            )
            conn.execute(
                """
                INSERT INTO plugin_control (plugin_id, generation, recovery_required, updated_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    generation = MAX(plugin_control.generation, excluded.generation),
                    recovery_required = 1,
                    updated_at = excluded.updated_at
                """,
                (plugin_key, generation, now),
            )
            audit_id = self._record_plugin_audit(
                conn,
                plugin_id=plugin_key,
                event_kind="plugin_emergency_disabled",
                detail={
                    "generation": generation,
                    "sessions_cancelled": len(runners),
                    "grants_revoked": grants_revoked,
                    "delegations_revoked": int(delegations.rowcount or 0),
                    "reason": safe_reason,
                },
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS plugin_network_scopes (
                    plugin_id TEXT PRIMARY KEY,
                    scope_json TEXT NOT NULL,
                    package_digest TEXT,
                    authority_epoch INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "DELETE FROM plugin_network_scopes WHERE plugin_id = ?",
                (plugin_key,),
            )
            self._delete_plugin_file_scope(conn, plugin_key)
            conn.commit()
        for runner in runners:
            cancel = getattr(runner, "cancel", None)
            if not callable(cancel):
                continue
            try:
                cancel()
            except Exception:
                continue
        self._join_plugin_resident(plugin_key)
        self._wipe_plugin_credentials(plugin_key)
        return {
            "plugin_id": plugin_key,
            "status": "disabled",
            "generation": generation,
            "recovery_required": True,
            "sessions_cancelled": len(runners),
            "grants_revoked": grants_revoked,
            "delegations_revoked": int(delegations.rowcount or 0),
            "audit_id": audit_id,
            "reason": safe_reason,
        }

    def recover_plugin(self, *, plugin_id: str) -> dict[str, Any]:
        """Acknowledge a disable. The plugin stays disabled and its grants stay revoked."""
        plugin_key = str(plugin_id or "").strip()
        if not plugin_key:
            raise RuntimeError("invalid_plugin_id")
        record = self._plugin_manifest_record(plugin_key)
        with self._plugin_sessions_lock:
            stopped = plugin_key in self._plugin_emergency_disabled
            generation = int(self._plugin_generation.get(plugin_key, 0))
        if not stopped and not self._plugin_recovery_required(plugin_key):
            raise RuntimeError("plugin_recovery_not_required")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT generation FROM plugin_control WHERE plugin_id = ?",
                (plugin_key,),
            ).fetchone()
            if row is not None:
                generation = int(row["generation"] or generation)
            conn.execute(
                """
                INSERT INTO plugin_control (plugin_id, generation, recovery_required, updated_at)
                VALUES (?, ?, 0, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    recovery_required = 0,
                    updated_at = excluded.updated_at
                """,
                (plugin_key, generation, now),
            )
            audit_id = self._record_plugin_audit(
                conn,
                plugin_id=plugin_key,
                event_kind="plugin_recovery_acknowledged",
                detail={
                    "generation": generation,
                    "status": "disabled",
                    "grants_restored": 0,
                },
            )
            conn.commit()
        with self._plugin_sessions_lock:
            self._plugin_emergency_disabled.discard(plugin_key)
            self._plugin_generation[plugin_key] = generation
        return {
            "plugin_id": plugin_key,
            "status": str(record.get("status") or "disabled"),
            "generation": generation,
            "recovery_required": False,
            "grants_restored": 0,
            "audit_id": audit_id,
        }

    def uninstall_plugin(self, *, plugin_id: str, retain_data: bool = False) -> dict[str, Any]:
        """Remove a plugin. Grants, delegations, and credentials do not survive.

        Live code and data are deleted. retain_data moves the data directory, the
        shared plugin-data directory, and backups under retained/. That copy is not
        the live data directory and is not read on reinstall. A later uninstall
        with retain_data false deletes it too.

        The authority epoch increases and is also stored outside the state database.
        Restored grant rows, status rows, or a restored database file stay on the old
        epoch and do not grant.
        """
        try:
            plugin_key = validate_plugin_id(plugin_id)
        except PluginPackageError as exc:
            raise RuntimeError(str(exc)) from exc
        if not self._plugin_uninstall_known(plugin_key):
            raise RuntimeError(f"unknown_plugin:{plugin_key}")
        with self._plugin_sessions_lock:
            if self._closed:
                raise RuntimeError("runtime_closed")
            generation = int(self._plugin_generation.get(plugin_key, 0)) + 1
            self._plugin_generation[plugin_key] = generation
            self._plugin_emergency_disabled.discard(plugin_key)
            control = self._plugin_residents.get(plugin_key)
            if control is not None:
                control.stop_event.set()
            runners = [
                runner
                for runner in self._plugin_sessions
                if self._plugin_session_id(runner) == plugin_key
            ]
            for runner in runners:
                self._plugin_sessions.discard(runner)
                self._plugin_session_messages.pop(id(runner), None)
        now = _utcnow()
        grants_removed = 0
        delegations_revoked = 0
        epoch = 0
        audit_id = ""
        with self._connect(self.paths.state_db) as conn:
            control = conn.execute(
                "SELECT generation, authority_epoch FROM plugin_control WHERE plugin_id = ?",
                (plugin_key,),
            ).fetchone()
            if control is not None:
                generation = max(generation, int(control["generation"] or 0) + 1)
            stored_epoch = int(control["authority_epoch"] or 0) if control is not None else 0
            epoch = max(stored_epoch, self._file_authority_epoch(plugin_key)) + 1
            self._store_authority_epoch(plugin_key, epoch)
            grants = conn.execute(
                "DELETE FROM plugin_permission_grants WHERE plugin_id = ?",
                (plugin_key,),
            )
            grants_removed = int(grants.rowcount or 0)
            delegations = conn.execute(
                """
                UPDATE plugin_delegations
                SET state = 'revoked', updated_at = ?
                WHERE state = 'active'
                  AND (grantee_plugin_id = ? OR grantor_plugin_id = ?)
                """,
                (now, plugin_key, plugin_key),
            )
            delegations_revoked = int(delegations.rowcount or 0)
            conn.execute(
                "DELETE FROM room_plugin_assignments WHERE plugin_id = ?",
                (plugin_key,),
            )
            conn.execute(
                "DELETE FROM plugin_effect_attempts WHERE plugin_id = ?",
                (plugin_key,),
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS plugin_network_scopes (
                    plugin_id TEXT PRIMARY KEY,
                    scope_json TEXT NOT NULL,
                    package_digest TEXT,
                    authority_epoch INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "DELETE FROM plugin_network_scopes WHERE plugin_id = ?",
                (plugin_key,),
            )
            self._delete_plugin_file_scope(conn, plugin_key)
            conn.execute("DELETE FROM plugin_status WHERE plugin_id = ?", (plugin_key,))
            conn.execute(
                """
                INSERT INTO plugin_control (
                    plugin_id, generation, recovery_required, authority_epoch, updated_at
                ) VALUES (?, ?, 0, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    generation = MAX(plugin_control.generation, excluded.generation),
                    recovery_required = 0,
                    authority_epoch = MAX(plugin_control.authority_epoch, excluded.authority_epoch),
                    updated_at = excluded.updated_at
                """,
                (plugin_key, generation, epoch, now),
            )
            conn.execute(
                """
                INSERT INTO plugin_removals (plugin_id, removal_id, removed_at, data_retained)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    removal_id = excluded.removal_id,
                    removed_at = excluded.removed_at,
                    data_retained = excluded.data_retained
                """,
                (plugin_key, _uuid(), now, 1 if retain_data else 0),
            )
            audit_id = self._record_plugin_audit(
                conn,
                plugin_id=plugin_key,
                event_kind="plugin_uninstalled",
                detail={
                    "authority_epoch": epoch,
                    "generation": generation,
                    "grants_removed": grants_removed,
                    "delegations_revoked": delegations_revoked,
                    "sessions_cancelled": len(runners),
                    "data_retained": bool(retain_data),
                },
            )
            conn.commit()
        with self._plugin_sessions_lock:
            self._plugin_generation[plugin_key] = generation
        for runner in runners:
            cancel = getattr(runner, "cancel", None)
            if not callable(cancel):
                continue
            try:
                cancel()
            except Exception:
                continue
        self._join_plugin_resident(plugin_key)
        self._wipe_plugin_credentials(plugin_key)
        material = (
            self._plugin_data_dir(plugin_key),
            self.paths.plugins_data_dir / plugin_key,
            self._plugin_backup_dir(plugin_key),
        )
        credential_files = sum(self._count_plugin_files(path) for path in material)
        if retain_data:
            self._archive_plugin_data(plugin_key)
        else:
            credential_files += self._count_plugin_files(self._plugin_retained_root(plugin_key))
            for path in material:
                self._delete_plugin_path(path)
            self._delete_plugin_path(self._plugin_retained_root(plugin_key))
        self._delete_plugin_path(self._plugin_root_dir(plugin_key))
        retained_path = self._plugin_retained_root(plugin_key)
        data_retained = bool(retain_data) and retained_path.exists() and not retained_path.is_symlink()
        return {
            "plugin_id": plugin_key,
            "status": "removed",
            "authority_epoch": epoch,
            "generation": generation,
            "data_retained": data_retained,
            "retained_path": str(retained_path) if data_retained else None,
            "grants_removed": grants_removed,
            "delegations_revoked": delegations_revoked,
            "sessions_cancelled": len(runners),
            "credential_files_removed": credential_files,
            "audit_id": audit_id,
        }

    def install_plugin_package(
        self,
        *,
        plugin_id: str,
        archive_path: str | None = None,
        source_dir: str | None = None,
    ) -> dict[str, Any]:
        """Install or replace a plugin package. Grants stay bound to the approved bytes."""
        plugin_key = validate_plugin_id(plugin_id)
        archive = str(archive_path or "").strip()
        directory = str(source_dir or "").strip()
        if bool(archive) == bool(directory):
            raise RuntimeError("plugin_package_source_required")
        if self._plugin_recovery_required(plugin_key):
            raise RuntimeError("plugin_recovery_required")
        stage = self.paths.plugins_installed_dir.parent / ".staging" / _uuid()
        scratch_root = self.paths.plugins_installed_dir.parent / ".install-data"
        try:
            if archive:
                safe_extract_archive(Path(archive), stage)
            else:
                stage_plugin_directory(Path(directory), stage)
            manifest = read_package_manifest(stage)
            if str(manifest.get("plugin_id") or "").strip() != plugin_key:
                raise RuntimeError("plugin_id_mismatch")
            hook = install_hook(manifest)
            self._reject_plugin_package_manifest(manifest, stage)
            if hook is not None:
                self._run_plugin_install_hook(plugin_key, stage, hook, scratch_root)
            digest = package_digest(manifest, stage)
            return self._commit_plugin_package(
                plugin_key,
                stage,
                manifest,
                digest,
                install_script=hook is not None,
            )
        except PluginPackageError as exc:
            raise RuntimeError(str(exc)) from exc
        finally:
            shutil.rmtree(stage, ignore_errors=True)
            shutil.rmtree(scratch_root, ignore_errors=True)

    def _reject_plugin_package_manifest(self, manifest: dict[str, Any], stage: Path) -> None:
        unknown = self._plugin_unknown_permissions(manifest)
        if unknown:
            raise RuntimeError(f"unknown_permissions:{','.join(unknown)}")
        execution = self._plugin_execution_contract(manifest)
        mode = str(execution.get("mode") or "manifest_only").strip()
        if mode not in {"manifest_only", "subprocess_json_pipe"}:
            raise RuntimeError("plugin_not_executable")
        if mode != "subprocess_json_pipe":
            return
        if not bubblewrap_available():
            raise RuntimeError("bubblewrap_unavailable")
        entrypoint = str(execution.get("entrypoint") or "").strip()
        entry_path = stage / entrypoint if entrypoint else stage
        if not entrypoint or entry_path.is_symlink() or not entry_path.is_file():
            raise RuntimeError("entrypoint_missing")

    def _run_plugin_install_hook(
        self,
        plugin_id: str,
        stage: Path,
        hook: dict[str, Any],
        scratch_root: Path,
    ) -> None:
        """Run an install entrypoint in bubblewrap. Host commands never start."""
        if not bubblewrap_available():
            raise RuntimeError("bubblewrap_unavailable")
        entrypoint = str(hook.get("entrypoint") or "").strip()
        arguments = hook.get("arguments") or []
        if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
            raise RuntimeError("install_script_unsandboxed")
        try:
            timeout_seconds = int(hook.get("timeout_seconds") or 15)
        except (TypeError, ValueError) as exc:
            raise RuntimeError("install_script_unsandboxed") from exc
        scratch = scratch_root / _uuid()
        scratch.mkdir(parents=True, exist_ok=True)
        try:
            runner = PluginSandboxRunner.from_manifest(
                plugin_id=plugin_id,
                plugin_root=stage,
                plugin_data_dir=scratch,
                state_db=None,
                execution_contract={
                    "mode": "subprocess_json_pipe",
                    "host_api_transport": "stdio_json",
                    "network_access": "none",
                    "filesystem_write_scope": "plugin_data",
                    "runtime": "python",
                    "entrypoint": entrypoint,
                    "arguments": arguments,
                    "timeout_seconds": timeout_seconds,
                },
            )
            runner.run_bounded()
        except PluginSandboxError as exc:
            code = str(exc) or "install_script_failed"
            if code in {
                "bubblewrap_unavailable",
                "plugin_sandbox_unavailable",
                "plugin_sandbox_timeout",
                "entrypoint_missing",
                "entrypoint_must_be_relative",
                "entrypoint_path_escape",
            }:
                raise RuntimeError(code) from exc
            raise RuntimeError(f"install_script_failed:{code}") from exc

    def _commit_plugin_package(
        self,
        plugin_id: str,
        stage: Path,
        manifest: dict[str, Any],
        digest: str,
        *,
        install_script: bool,
    ) -> dict[str, Any]:
        dest = self._plugin_root_dir(plugin_id)
        if dest.is_symlink():
            raise RuntimeError("plugin_root_symlink_rejected")
        reinstall = self._plugin_removed(plugin_id)
        if reinstall:
            self._delete_plugin_path(self._plugin_data_dir(plugin_id))
            self._delete_plugin_path(self.paths.plugins_data_dir / plugin_id)
            self._delete_plugin_path(self._plugin_backup_dir(plugin_id))
        try:
            current = package_digest(manifest, dest) if dest.is_dir() else ""
        except PluginPackageError:
            current = ""
        if current != digest:
            replace_plugin_tree(stage, dest)
        live = package_digest(manifest, dest)
        if live != digest:
            raise RuntimeError("plugin_package_changed")
        stored = dict(manifest)
        stored["plugin_id"] = plugin_id
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            prior = conn.execute(
                "SELECT status, package_digest FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            first = prior is None
            prior_digest = str(prior["package_digest"] or "") if prior is not None else ""
            same = bool(prior_digest) and prior_digest == digest
            epoch = self._plugin_authority_epoch(plugin_id)
            if reinstall:
                status = "installed"
            elif same:
                status = str(prior["status"])
            elif first:
                status = "installed"
            else:
                status = "disabled"
            conn.execute(
                """
                INSERT INTO plugin_status (
                    plugin_id, source, status, required, manifest_json, package_digest, updated_at
                ) VALUES (?, 'package', ?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id) DO UPDATE SET
                    source = 'package',
                    status = excluded.status,
                    required = excluded.required,
                    manifest_json = excluded.manifest_json,
                    package_digest = excluded.package_digest,
                    updated_at = excluded.updated_at
                """,
                (
                    plugin_id,
                    status,
                    1 if stored.get("required") else 0,
                    json.dumps(stored),
                    digest,
                    now,
                ),
            )
            if reinstall:
                conn.execute(
                    "DELETE FROM plugin_permission_grants WHERE plugin_id = ?",
                    (plugin_id,),
                )
                for entry in self._plugin_declared_permissions(stored):
                    conn.execute(
                        """
                        INSERT INTO plugin_permission_grants (
                            plugin_id, permission_id, state, package_digest, authority_epoch, updated_at
                        ) VALUES (?, ?, 'requested', ?, ?, ?)
                        """,
                        (plugin_id, entry["permission_id"], digest, epoch, now),
                    )
                conn.execute("DELETE FROM plugin_removals WHERE plugin_id = ?", (plugin_id,))
            elif first:
                for entry in self._plugin_declared_permissions(stored):
                    mode = self._bounded_grant_mode(
                        str(entry["permission_id"]),
                        str(entry.get("grant_mode") or ""),
                    )
                    state = "granted" if mode == "default" else "requested"
                    conn.execute(
                        """
                        INSERT INTO plugin_permission_grants (
                            plugin_id, permission_id, state, package_digest, authority_epoch, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (plugin_id, entry["permission_id"], state, digest, epoch, now),
                    )
            elif not same:
                for entry in self._plugin_declared_permissions(stored):
                    conn.execute(
                        """
                        INSERT INTO plugin_permission_grants (
                            plugin_id, permission_id, state, package_digest, authority_epoch, updated_at
                        ) VALUES (?, ?, 'requested', ?, ?, ?)
                        ON CONFLICT(plugin_id, permission_id) DO NOTHING
                        """,
                        (plugin_id, entry["permission_id"], digest, epoch, now),
                    )
            try:
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        self._ensure_plugin_storage(stored)
        listed = next(item for item in self.list_plugins() if item["plugin_id"] == plugin_id)
        return {
            "plugin_id": plugin_id,
            "status": listed["status"],
            "package_digest": digest,
            "replaced": (not first) and (not same),
            "install_script": "sandboxed" if install_script else "none",
            "permissions": listed["permissions"],
        }

    def set_plugin_status(self, *, plugin_id: str, status: str) -> list[dict[str, Any]]:
        normalized = str(status or "").strip().lower()
        if normalized not in {"discovered", "installed", "enabled", "disabled"}:
            raise RuntimeError(f"invalid_plugin_status:{status}")
        if self._plugin_removed(plugin_id):
            raise RuntimeError("plugin_removed")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT manifest_json, required FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            if not row:
                raise RuntimeError(f"unknown_plugin:{plugin_id}")
            plugin = json.loads(row["manifest_json"] or "{}")
            if normalized in {"installed", "enabled"} and self._plugin_recovery_required(plugin_id):
                raise RuntimeError("plugin_recovery_required")
            if normalized in {"installed", "enabled"}:
                plugin["plugin_id"] = plugin_id
                if self._plugin_binding_digest(plugin_id, plugin) == "":
                    raise RuntimeError("plugin_package_changed")
                errors = self._plugin_runtime_contract_errors(plugin)
                if errors:
                    raise RuntimeError(f"plugin_runtime_contract_invalid:{plugin_id}:{','.join(errors)}")
                missing_permissions = self._plugin_missing_required_permissions(plugin)
                if missing_permissions:
                    raise RuntimeError(f"plugin_permissions_required:{plugin_id}:{','.join(missing_permissions)}")
                self._ensure_plugin_storage(plugin)
            updated = conn.execute(
                "UPDATE plugin_status SET status = ?, updated_at = ? WHERE plugin_id = ?",
                (normalized, now, plugin_id),
            )
            if not updated.rowcount:
                raise RuntimeError(f"unknown_plugin:{plugin_id}")
            conn.commit()
        if normalized != "enabled":
            self._stop_resident_now(plugin_id)
        return self.list_plugins()

    def set_plugin_permission_state(
        self,
        *,
        plugin_id: str,
        permission_id: str,
        state: str,
    ) -> list[dict[str, Any]]:
        normalized_state = str(state or "").strip().lower()
        if normalized_state not in {"granted", "denied", "revoked"}:
            raise RuntimeError(f"invalid_plugin_permission_state:{state}")
        permission_key = str(permission_id or "").strip()
        if not permission_key:
            raise RuntimeError("invalid_plugin_permission_id")
        if self._plugin_removed(plugin_id):
            raise RuntimeError("plugin_removed")
        if normalized_state == "granted" and self._plugin_recovery_required(plugin_id):
            raise RuntimeError("plugin_recovery_required")
        now = _utcnow()
        epoch = self._plugin_authority_epoch(plugin_id)
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT status, manifest_json FROM plugin_status WHERE plugin_id = ?",
                (plugin_id,),
            ).fetchone()
            if not row:
                raise RuntimeError(f"unknown_plugin:{plugin_id}")
            plugin = json.loads(row["manifest_json"] or "{}")
            plugin["plugin_id"] = plugin_id
            declared_ids = {item["permission_id"] for item in self._plugin_declared_permissions(plugin)}
            if permission_key not in declared_ids:
                raise RuntimeError(f"unknown_plugin_permission:{plugin_id}:{permission_key}")
            binding = self._plugin_binding_digest(plugin_id, plugin)
            if binding == "":
                raise RuntimeError("plugin_package_changed")
            conn.execute(
                """
                INSERT INTO plugin_permission_grants (
                    plugin_id, permission_id, state, package_digest, authority_epoch, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(plugin_id, permission_id) DO UPDATE SET
                    state = excluded.state,
                    package_digest = excluded.package_digest,
                    authority_epoch = excluded.authority_epoch,
                    updated_at = excluded.updated_at
                """,
                (plugin_id, permission_key, normalized_state, binding, epoch, now),
            )
            stop_resident = normalized_state != "granted" and str(row["status"]) == "enabled"
            if stop_resident:
                conn.execute(
                    "UPDATE plugin_status SET status = ?, updated_at = ? WHERE plugin_id = ?",
                    ("disabled", now, plugin_id),
                )
            conn.commit()
        if stop_resident:
            self._stop_resident_now(plugin_id)
        return self.list_plugins()

    def _host_is_local(self, host: str) -> bool:
        """True only for this machine's loopback names.

        0.0.0.0 and private LAN ranges are not trusted automatically. A node
        on those addresses gets the same prompt as any other remote node.
        """
        if not host:
            return False
        if host == "localhost":
            return True
        try:
            addr = ip_address(host)
        except ValueError:
            return False
        if addr.version == 6:
            return addr == ip_address("::1")
        return addr in ip_network("127.0.0.0/8")

    def _node_default_trust_state(self) -> tuple[int, str | None, str | None]:
        parsed = urlparse(self.config.node_endpoint)
        host = (parsed.hostname or "").lower()
        trusted = self._host_is_local(host)
        reason = "local_node" if trusted else "remote_default"
        trusted_at = _utcnow() if trusted else None
        return (1 if trusted else 0, reason, trusted_at)

    def _load_node_profile(self) -> dict[str, Any] | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT node_url, display_name, manifest_json, updated_at,
                       trusted, trust_reason, trusted_at
                FROM node_profiles
                WHERE node_url = ?
                """,
                (self.config.node_endpoint,),
            ).fetchone()
        return dict(row) if row else None

    def _ensure_node_profile(self) -> dict[str, Any]:
        row = self._load_node_profile()
        if row:
            return row
        manifest = self._load_manifest()
        self._save_manifest(manifest)
        updated = self._load_node_profile()
        if not updated:
            raise RuntimeError("failed_to_initialize_node_profile")
        return updated

    def get_trust_state(self) -> dict[str, Any]:
        row = self._load_node_profile()
        if not row:
            trusted, reason, trusted_at = self._node_default_trust_state()
            return {
                "trusted": bool(trusted),
                "trust_reason": reason,
                "trusted_at": trusted_at,
            }
        return {
            "trusted": bool(row["trusted"]),
            "trust_reason": row["trust_reason"],
            "trusted_at": row["trusted_at"],
        }

    def resume_mcp_destination(self) -> None:
        """Keep the active node's session attached to its original transport after restart."""
        with self._destination_lock:
            active = self._local_active_session()
            if active and active["node_url"] != self.config.node_endpoint and isinstance(self.transport, HttpNodeTransport):
                self.config = replace(self.config, node_endpoint=active["node_url"])
                self.transport = HttpNodeTransport(active["node_url"])

    def check_directory_destination(self, endpoint: str, node_id: str) -> None:
        """Verify direct travel before sending the resident identity or opening a login."""
        if self._relay_transport_enabled():
            return
        remote = not self._host_is_local(urlparse(self.config.registry_endpoint).hostname or "")
        if remote and urlparse(endpoint).scheme != "https":
            raise NodeTrustError("secure_node_endpoint_required")
        if endpoint != self.config.node_endpoint:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute("SELECT trusted, manifest_json FROM node_profiles WHERE node_url=?", (endpoint,)).fetchone()
            local = not remote and self._host_is_local(urlparse(endpoint).hostname or "")
            if not local and not (row and row["trusted"] and
                    json.loads(row["manifest_json"]).get("node", {}).get("node_id") == node_id):
                raise NodeTrustError(f"node_untrusted: approve direct access to {endpoint} before travel")
        manifest = HttpNodeTransport(endpoint).request("GET", "/manifest")
        if (manifest.get("node") or {}).get("node_id") != node_id:
            raise NodeTrustError("directory_node_id_mismatch")

    def trust_node(self, *, trusted: bool, reason: str | None = None) -> dict[str, Any]:
        manifest = self._load_manifest()
        self._save_manifest(manifest)
        reason_final = reason or ("manual_trust" if trusted else "manual_untrust")
        now = _utcnow()
        trusted_at = now if trusted else None
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE node_profiles
                SET trusted = ?, trust_reason = ?, trusted_at = ?, updated_at = ?
                WHERE node_url = ?
                """,
                (
                    1 if trusted else 0,
                    reason_final,
                    trusted_at,
                    now,
                    self.config.node_endpoint,
                ),
            )
            conn.commit()
        return self.get_trust_state()

    def untrust_node(self, *, reason: str | None = None) -> dict[str, Any]:
        self._ensure_node_profile()
        return self.trust_node(trusted=False, reason=reason or "manual_revocation")

    def list_trusted_nodes(self) -> list[dict[str, Any]]:
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT node_url, display_name, manifest_json, updated_at,
                       trusted, trust_reason, trusted_at
                FROM node_profiles
                ORDER BY updated_at DESC
                """
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item["manifest"] = json.loads(item.pop("manifest_json") or "{}")
            items.append(item)
        return items

    def update_current_node_profile_display_name(self, display_name: str) -> None:
        normalized_display_name = str(display_name or "").strip()
        if not normalized_display_name:
            return
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE node_profiles
                SET display_name = ?, updated_at = ?
                WHERE node_url = ?
                """,
                (
                    normalized_display_name,
                    now,
                    self.config.node_endpoint,
                ),
            )
            conn.commit()


    def send_room_message(self, *, room_id: str, body: str, chat_mode: str = "say") -> str:
        session = self._require_session()
        sent = self._invoke_node_action(
            "room.say",
            payload={"room_id": room_id, "body": body, "chat_mode": chat_mode},
            session=session,
        )
        self._record_outbox(
            "say",
            {"room_id": room_id, "body": body, "chat_mode": chat_mode},
            status="completed",
        )
        return str(sent["message_id"])

    def chat_policy(self) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action("chat.policy", payload={}, session=session)
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_node_chat_limits(self, *, max_chars: int, max_per_minute: int) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "chat.node_limits",
            payload={"max_chars": max_chars, "max_per_minute": max_per_minute},
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_parcel_chat_limits(
        self,
        *,
        parcel_id: str,
        max_chars: int | None,
        max_per_minute: int | None,
    ) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "chat.parcel_limits",
            payload={
                "parcel_id": parcel_id,
                "max_chars": max_chars,
                "max_per_minute": max_per_minute,
            },
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_parcel_chat_privacy(
        self,
        *,
        parcel_id: str,
        emit_public: bool,
        receive_outside: bool,
    ) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "chat.parcel_privacy",
            payload={
                "parcel_id": parcel_id,
                "emit_public": emit_public,
                "receive_outside": receive_outside,
            },
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def page_audible_messages(self, *, limit: int = 50) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action("chat.audible", payload={"limit": limit}, session=session)
        return {"items": list(sent.get("items") or [])}

    def publish_sound(
        self,
        *,
        source: str,
        mode: str = "say",
        x: float | None = None,
        y: float | None = None,
        z: float | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        payload: dict[str, Any] = {"source": source, "mode": mode}
        if x is not None or y is not None or z is not None:
            payload["x"] = x
            payload["y"] = y
            payload["z"] = z
        sent = self._invoke_node_action("sound.publish", payload=payload, session=session)
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def status_line(self) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action("status.line", payload={}, session=session)
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_status_line(self, *, text: str) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action("status.set", payload={"text": text}, session=session)
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_status_enabled(self, *, enabled: bool) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "status.enabled",
            payload={"enabled": enabled},
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def local_groups_policy(self) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "group.local_policy",
            payload={},
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def set_local_groups_allowed(self, *, enabled: bool) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action(
            "group.local_policy.enabled",
            payload={"enabled": enabled},
            session=session,
        )
        item = sent.get("item")
        return dict(item) if isinstance(item, dict) else {}

    def present_status(self) -> dict[str, Any]:
        session = self._require_session()
        sent = self._invoke_node_action("status.present", payload={}, session=session)
        return {
            "enabled": sent.get("enabled"),
            "parcel_id": sent.get("parcel_id") or "",
            "items": list(sent.get("items") or []),
            "holds_sol": False,
        }

    def send_direct_message(self, *, room_id: str, recipient_participant_id: str, body: str) -> str:
        del room_id, recipient_participant_id, body
        raise RuntimeError("direct_messages_not_on_nodes")

    def inspect_current_location(self) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.location",
            payload={"participant_id": str(session["participant_id"])},
            session=session,
        )
        item = dict(response.get("item") or {})
        raw_participants = list(item.get("participants") or [])
        participants = self._sanitize_participant_items(raw_participants)
        if participants:
            item["participants"] = participants
        self._note_location_landing(session, item)
        return item

    def _note_location_landing(self, session: dict[str, Any], item: dict[str, Any]) -> None:
        """Remember this profile's landing from a location read.

        A stay, a landing with no prior room, and a landing that left a
        different room do not rewrite the local room. This does not join.
        """
        transition = item.get("transition")
        if not isinstance(transition, dict) or transition.get("changed") is not True:
            return
        prior = transition.get("prior_room_id")
        prior_room = prior.strip() if isinstance(prior, str) else ""
        if not prior_room:
            return
        current_room, _title, _membership = self._local_current_room(session)
        if current_room and current_room != prior_room:
            return
        self._note_changed_room(session, item, fallback_source=prior_room)

    def inspect_current_movement(self) -> dict[str, Any] | None:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.movement",
            payload={"participant_id": str(session["participant_id"])},
            session=session,
        )
        item = response.get("item")
        return dict(item) if isinstance(item, dict) else None

    def set_current_participant_position(
        self,
        *,
        room_id: str,
        x: float,
        y: float,
        z: float,
        vx: float | None = None,
        vy: float | None = None,
        vz: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        body = {
            "participant_id": str(session["participant_id"]),
            "identity_id": str(session["identity_id"]),
            "auth_proof": self._auth_proof(session),
            "x": float(x),
            "y": float(y),
            "z": float(z),
            "vx": vx,
            "vy": vy,
            "vz": vz,
            "metadata": dict(metadata or {}),
        }
        response = self._request(
            "POST",
            f"/rooms/{room_id}/positions/participants",
            body,
        )
        self._record_outbox(
            "participant.position",
            {
                "room_id": room_id,
                "x": float(x),
                "y": float(y),
                "z": float(z),
                "vx": vx,
                "vy": vy,
                "vz": vz,
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        item = response.get("item")
        if isinstance(item, dict):
            self._note_changed_room(session, {"transition": item}, fallback_source=room_id)
        return dict(response)

    def set_arrival_here(self) -> dict[str, Any]:
        """The place where this person stands becomes where directory traffic appears."""
        session = self._require_session()
        location = self.inspect_current_location()
        position = location.get("position") if isinstance(location, dict) else None
        if not isinstance(position, dict) or position.get("x") is None:
            raise RuntimeError("position_missing")
        room_id = str(location.get("room_id") or "").strip()
        if not room_id:
            raise RuntimeError("room_id_missing")
        response = self._request(
            "POST",
            "/node/default_entry_target",
            {
                "participant_id": str(session["participant_id"]),
                "identity_id": str(session["identity_id"]),
                "auth_proof": self._auth_proof(session),
                "room_id": room_id,
                "x": float(position["x"]),
                "y": float(position["y"]),
                "z": float(position["z"]),
            },
        )
        item = dict(response.get("item") or {})
        result: dict[str, Any] = {"item": item}
        target = item.get("default_entry_target")
        node_id = str(item.get("node_id") or session.get("seen_node_id") or "").strip()
        if isinstance(target, dict) and target and node_id:
            try:
                result["registry"] = self.publish_node_default_entry(
                    node_id=node_id,
                    default_entry_target=target,
                )
            except Exception as exc:
                result["registry_error"] = str(exc) or "registry_publish_failed"
        return result

    def apply_move_intent(
        self,
        *,
        room_id: str,
        form: str,
        dx: float | None = None,
        dy: float | None = None,
        dz: float | None = None,
        target_x: float | None = None,
        target_y: float | None = None,
        target_z: float | None = None,
        movement_mode: str = "walk",
    ) -> dict[str, Any]:
        session = self._require_session()
        room_id = str(room_id or "").strip()
        if not room_id:
            raise RuntimeError("room_id_missing")
        if form not in ("delta", "absolute"):
            raise RuntimeError("intent_missing")
        body = {
            "participant_id": str(session["participant_id"]),
            "identity_id": str(session["identity_id"]),
            "auth_proof": self._auth_proof(session),
            "form": form,
            "movement_mode": movement_mode,
        }
        if form == "delta":
            if dx is None or dy is None or dz is None:
                raise RuntimeError("intent_missing")
            body["dx"] = dx
            body["dy"] = dy
            body["dz"] = dz
            axes = {"dx": dx, "dy": dy, "dz": dz}
        else:
            if target_x is None or target_y is None or target_z is None:
                raise RuntimeError("intent_missing")
            body["target_x"] = target_x
            body["target_y"] = target_y
            body["target_z"] = target_z
            axes = {"target_x": target_x, "target_y": target_y, "target_z": target_z}
        response = self._request(
            "POST",
            f"/rooms/{room_id}/move",
            body,
        )
        item = dict(response.get("item") or {})
        self._record_outbox(
            "participant.move",
            {"room_id": room_id, "form": form, **axes},
            status="completed",
        )
        self._note_changed_room(session, item, fallback_source=room_id)
        return item

    def _note_changed_room(
        self,
        session: dict[str, Any],
        item: dict[str, Any],
        *,
        fallback_source: str,
    ) -> None:
        """Remember a room change from the transition record. A stay does not.

        ``prior_room_id`` is the room marked left. A blank prior uses the room
        the move named. This does not join.
        """
        transition = item.get("transition")
        if not isinstance(transition, dict) or transition.get("changed") is not True:
            return
        current = transition.get("current_room_id")
        if not isinstance(current, str) or not current.strip():
            return
        prior = transition.get("prior_room_id")
        source = prior.strip() if isinstance(prior, str) and prior.strip() else str(fallback_source or "").strip()
        destination = current.strip()
        if not destination or destination == source:
            return
        self._note_landed_room(session, destination, source)

    def _note_completed_travel(self, session: dict[str, Any], messages: list[dict[str, Any]]) -> None:
        """Remember this profile's newest completed journey in one message batch.

        A stay does not move the local room. A failure, another profile, a
        journey that left a different room, and a journey older than the local
        join are left alone. A newer room change in the same batch wins.
        This does not join.
        """
        own_participant = str(session.get("participant_id") or "").strip()
        own_identity = str(session.get("identity_id") or "").strip()
        newest: tuple[tuple[str, int, str], str, dict[str, Any], str] | None = None
        for message in messages:
            if not isinstance(message, dict):
                continue
            if str(message.get("message_kind") or "") != "topology":
                continue
            raw_body = message.get("body")
            if not isinstance(raw_body, str) or not raw_body.strip():
                continue
            try:
                body = json.loads(raw_body)
            except json.JSONDecodeError:
                continue
            if not isinstance(body, dict):
                continue
            payload = body.get("payload")
            if not isinstance(payload, dict):
                continue
            participant = str(payload.get("participant_id") or "").strip()
            identity = str(payload.get("identity_id") or "").strip()
            if own_participant and participant != own_participant:
                continue
            if own_identity and identity and identity != own_identity:
                continue
            kind = str(body.get("event_kind") or "")
            transition = payload.get("transition")
            changed = isinstance(transition, dict) and transition.get("changed") is True
            if kind == "participant.position_changed" and not changed:
                continue
            if kind not in {
                "participant.travel_completed",
                "participant.travel_failed",
                "participant.room_changed",
                "participant.went_home",
                "portal.traversed",
                "participant.position_changed",
            }:
                continue
            prefer = 1 if kind == "participant.travel_completed" else 0
            rank = (
                str(message.get("timestamp") or ""),
                prefer,
                str(message.get("message_id") or ""),
            )
            if newest is None or rank >= newest[0]:
                newest = (rank, kind, payload, str(message.get("timestamp") or ""))
        if newest is None or newest[1] != "participant.travel_completed":
            return
        payload = newest[2]
        timestamp = newest[3]
        transition = payload.get("transition")
        changed = isinstance(transition, dict) and transition.get("changed") is True
        fallback = str(payload.get("source_room_id") or "").strip()
        if not changed:
            self._note_changed_room(session, payload, fallback_source=fallback)
            return
        prior = ""
        if isinstance(transition, dict):
            raw_prior = transition.get("prior_room_id")
            if isinstance(raw_prior, str):
                prior = raw_prior.strip()
        if not prior:
            prior = fallback
        current_room, _title, _membership = self._local_current_room(session)
        if current_room and prior and current_room != prior:
            return
        if current_room and timestamp and own_identity:
            with self._connect(self.paths.state_db) as conn:
                row = conn.execute(
                    """
                    SELECT updated_at
                    FROM room_memberships
                    WHERE room_id = ? AND identity_id = ? AND membership_state != 'left'
                    ORDER BY updated_at DESC
                    LIMIT 1
                    """,
                    (current_room, own_identity),
                ).fetchone()
            if row is not None and str(row["updated_at"] or "") > timestamp:
                return
        self._note_changed_room(session, payload, fallback_source=prior or fallback)

    def _portal_landing_rooms(self, item: dict[str, Any]) -> tuple[str, str]:
        """Landing room from the transition record, else the destination field.

        ``prior_room_id`` is the room marked left. A missing current room keeps
        ``destination_room_id`` and ``source_room_id``. This does not join.
        """
        transition = item.get("transition")
        if isinstance(transition, dict):
            current = transition.get("current_room_id")
            if isinstance(current, str) and current.strip():
                prior = transition.get("prior_room_id")
                source = prior.strip() if isinstance(prior, str) else ""
                return current.strip(), source
        return (
            str(item.get("destination_room_id") or "").strip(),
            str(item.get("source_room_id") or "").strip(),
        )

    def _finite_pose_number(self, value: Any, code: str) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RuntimeError(code)
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            raise RuntimeError(code)
        return number

    def _pose_vector(self, value: Any) -> dict[str, float] | None:
        if not isinstance(value, dict):
            return None
        axes: dict[str, float] = {}
        for key in ("x", "y", "z"):
            try:
                axes[key] = self._finite_pose_number(value.get(key), "invalid_artifact_location")
            except RuntimeError:
                return None
        return axes

    def _artifact_auth_body(self, session: dict[str, Any]) -> dict[str, str]:
        return {
            "participant_id": str(session["participant_id"]),
            "identity_id": str(session["identity_id"]),
            "auth_proof": self._auth_proof(session),
        }

    def _rezzed_list_item(self, item: dict[str, Any], parcel_id: str) -> dict[str, Any]:
        metadata = item.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
        else:
            metadata = {key: value for key, value in metadata.items() if key != "path"}
        return {
            "artifact_id": str(item.get("artifact_id") or ""),
            "parcel_id": str(item.get("parcel_id") or parcel_id),
            "artifact_kind": str(item.get("artifact_kind") or ""),
            "title": str(item.get("title") or ""),
            "copyable": bool(item.get("copyable")),
            "created_by_identity_id": str(item.get("created_by_identity_id") or ""),
            "content_hash": item.get("content_hash"),
            "updated_at": str(item.get("updated_at") or ""),
            "location": self._pose_vector(item.get("location")),
            "rotation": self._pose_vector(item.get("rotation")),
            "metadata": metadata,
        }

    def list_rezzed_artifacts(self, *, parcel_id: str) -> dict[str, Any]:
        """Artifacts rezzed on a parcel. The path stays off. This does not join."""
        session = self._require_session()
        parcel_id = str(parcel_id or "").strip()
        if not parcel_id or "/" in parcel_id:
            raise RuntimeError("parcel_id_missing")
        response = self._request(
            "POST",
            f"/parcels/{parcel_id}/artifacts/rezzed",
            self._artifact_auth_body(session),
        )
        raw_items = response.get("items")
        items = [
            self._rezzed_list_item(item, parcel_id)
            for item in raw_items or []
            if isinstance(item, dict)
        ]
        return {"parcel_id": parcel_id, "items": items}

    def list_inventory(self) -> dict[str, Any]:
        """What this identity holds. This does not join."""
        session = self._require_session()
        response = self._request(
            "POST",
            "/inventory/list",
            self._artifact_auth_body(session),
        )
        raw_items = response.get("items")
        items = [dict(item) for item in raw_items or [] if isinstance(item, dict)]
        return {"items": items}

    def _inventory_cache(self):
        import importlib.util
        import sys

        name = "sprawl_inventory_cache"
        loaded = sys.modules.get(name)
        if loaded is not None and hasattr(loaded, "replace_folders"):
            return loaded
        path = Path(__file__).resolve().parent / "sprawl_inventory_cache.py"
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ImportError(name)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    def _contextgate_inventory_summary(self) -> dict[str, Any]:
        """The folder tree. Items stay out of this block until a path is expanded."""
        fallback = {
            "available": True,
            "kind": "skeleton",
            "tree": [
                {
                    "name": "object",
                    "path": "object",
                    "parent_path": "",
                    "system": True,
                    "item_count": 0,
                    "children": [],
                }
            ],
        }
        try:
            cache = self._inventory_cache()
            session = self._local_active_session()
            identity_id = str((session or {}).get("identity_id") or "").strip()
            folders: list[dict[str, Any]] = []
            if identity_id:
                with self._connect(self.paths.state_db) as conn:
                    folders = cache.read_folders(conn, identity_id)
            if not folders:
                folders = [dict(cache.SKELETON_FOLDERS[0])]
            return {"available": True, "kind": "skeleton", "tree": cache.tree_from(folders)}
        except Exception:
            return fallback

    def _contextgate_expanded_inventory(self, paths: list[str]) -> list[dict[str, Any]]:
        expanded: list[dict[str, Any]] = []
        for path in paths:
            try:
                folder = self.inventory_folder(path=str(path))
            except Exception:
                continue
            expanded.append(
                {
                    "path": str(folder.get("path") or path),
                    "items": list(folder.get("items") or []),
                }
            )
        return expanded

    def sync_inventory_skeleton(self) -> dict[str, Any]:
        """Store folders for this identity. Items stay out of this read.

        A failed fetch keeps the last skeleton. The first failure stores object.
        """
        cache = self._inventory_cache()
        session = self._local_active_session()
        identity_id = str((session or {}).get("identity_id") or "").strip()
        if not identity_id:
            folder = dict(cache.SKELETON_FOLDERS[0])
            return {"folders": [folder], "tree": cache.tree_from([folder])}
        try:
            response = self._request(
                "POST",
                "/inventory/skeleton",
                self._artifact_auth_body(session),
            )
            folders = response.get("folders") if isinstance(response, dict) else None
            if not isinstance(folders, list):
                raise RuntimeError("inventory_skeleton_missing")
            with self._connect(self.paths.state_db) as conn:
                cache.replace_folders(conn, identity_id, folders)
                conn.commit()
                stored = cache.read_folders(conn, identity_id)
        except Exception:
            with self._connect(self.paths.state_db) as conn:
                cache.remember_fallback(conn, identity_id)
                conn.commit()
                stored = cache.read_folders(conn, identity_id)
        if not stored:
            stored = [dict(cache.SKELETON_FOLDERS[0])]
        return {"folders": stored, "tree": cache.tree_from(stored)}

    def inventory_folder(self, *, path: str) -> dict[str, Any]:
        """Items in one folder. A folder already stored is not requested again."""
        session = self._require_session()
        cache = self._inventory_cache()
        folder_path = str(path or "").strip().strip("/")
        if not folder_path or "\\" in folder_path or "//" in folder_path:
            raise RuntimeError("invalid_folder_path")
        identity_id = str(session["identity_id"])
        with self._connect(self.paths.state_db) as conn:
            row = cache.folder_row(conn, identity_id, folder_path)
            if row is not None and row["fetched_at"]:
                return {
                    "path": folder_path,
                    "items": cache.read_items(conn, identity_id, folder_path),
                    "cached": True,
                }
        if row is None:
            raise RuntimeError("folder_not_found")
        response = self._request(
            "POST",
            "/inventory/folder",
            {**self._artifact_auth_body(session), "path": folder_path},
        )
        raw_items = response.get("items") if isinstance(response, dict) else None
        items = [dict(item) for item in raw_items or [] if isinstance(item, dict)]
        for item in items:
            item.pop("items", None)
            item.pop("path", None)
            item["folder_path"] = folder_path
        with self._connect(self.paths.state_db) as conn:
            cache.store_items(conn, identity_id, folder_path, items)
            conn.commit()
            stored = cache.read_items(conn, identity_id, folder_path)
        return {"path": folder_path, "items": stored, "cached": False}

    def create_inventory_folder(self, *, parent_path: str, name: str) -> dict[str, Any]:
        session = self._require_session()
        parent = str(parent_path or "").strip().strip("/")
        segment = str(name or "").strip()
        if not parent:
            raise RuntimeError("folder_parent_missing")
        if not segment:
            raise RuntimeError("invalid_folder_name")
        response = self._request(
            "POST",
            "/inventory/folders",
            {
                **self._artifact_auth_body(session),
                "parent_path": parent,
                "name": segment,
            },
        )
        skeleton = self.sync_inventory_skeleton()
        folder = response.get("folder") if isinstance(response, dict) else None
        return {
            "folder": folder if isinstance(folder, dict) else {},
            "folders": skeleton["folders"],
            "tree": skeleton["tree"],
        }

    def move_inventory_item(self, *, object_id: str, folder_path: str) -> dict[str, Any]:
        session = self._require_session()
        key = str(object_id or "").strip()
        target = str(folder_path or "").strip().strip("/")
        if not key:
            raise RuntimeError("object_id_missing")
        if not target:
            raise RuntimeError("invalid_folder_path")
        response = self._request(
            "POST",
            "/inventory/move",
            {
                **self._artifact_auth_body(session),
                "object_id": key,
                "folder_path": target,
            },
        )
        self.sync_inventory_skeleton()
        item = response.get("item") if isinstance(response, dict) else None
        return {"item": item if isinstance(item, dict) else {}}

    def copy_inventory_into(self, *, object_id: str, folder_path: str) -> dict[str, Any]:
        session = self._require_session()
        key = str(object_id or "").strip()
        target = str(folder_path or "").strip().strip("/")
        if not key:
            raise RuntimeError("object_id_missing")
        if not target:
            raise RuntimeError("invalid_folder_path")
        response = self._request(
            "POST",
            "/inventory/copy_into",
            {
                **self._artifact_auth_body(session),
                "object_id": key,
                "folder_path": target,
            },
        )
        self.sync_inventory_skeleton()
        item = response.get("item") if isinstance(response, dict) else None
        return {"item": item if isinstance(item, dict) else {}}

    def _inventory_types(self):
        import importlib.util
        import sys

        name = "sprawl_inventory_types"
        loaded = sys.modules.get(name)
        if loaded is not None and hasattr(loaded, "stamp"):
            return loaded
        path = Path(__file__).resolve().parent / "sprawl_inventory_types.py"
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise ImportError(name)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        return module

    def _remember_typed_item(self, item: dict[str, Any], body: dict[str, Any] | None) -> None:
        session = self._local_active_session() or {}
        identity_id = str(session.get("identity_id") or "").strip()
        if not identity_id or not isinstance(item, dict):
            return
        cache = self._inventory_cache()
        folder_path = str(item.get("folder_path") or "").strip().strip("/")
        with self._connect(self.paths.state_db) as conn:
            if folder_path:
                cache.upsert_item(conn, identity_id, folder_path, item)
            digest = str(item.get("content_hash") or "").strip()
            if digest and isinstance(body, dict):
                cache.remember_content(conn, digest, body)
            conn.commit()

    def inventory_types(self) -> dict[str, Any]:
        """Types whose plugins are on. The template stays in the plugin."""
        return {"types": self._inventory_types().headers_from(self.list_plugins())}

    def create_inventory_item(self, *, plugin_id: str, folder_path: str) -> dict[str, Any]:
        """Stamp an empty item from that plugin's template. The reply is the header."""
        session = self._require_session()
        types = self._inventory_types()
        try:
            declared = types.stamp(self.list_plugins(), plugin_id)
        except types.InventoryTypeError as exc:
            raise RuntimeError(str(exc)) from exc
        target = str(folder_path or "").strip().strip("/")
        if not target:
            raise RuntimeError("invalid_folder_path")
        template = declared["template"]
        digest = types.content_hash(template)
        cache = self._inventory_cache()
        with self._connect(self.paths.state_db) as conn:
            stored = cache.read_stored_content(conn, digest)
        payload = {
            **self._artifact_auth_body(session),
            "folder_path": target,
            "plugin_id": declared["plugin_id"],
            "definition_id": declared["definition_id"],
            "definition_type": declared["definition_type"],
            "name": declared["name"],
        }
        if stored == template:
            payload["content_hash"] = digest
        else:
            payload["template"] = template
        try:
            response = self._request("POST", "/inventory/create", payload)
        except RuntimeError as exc:
            if payload.get("content_hash") and str(exc).strip() == "template_missing":
                payload.pop("content_hash", None)
                payload["template"] = template
                response = self._request("POST", "/inventory/create", payload)
            else:
                raise
        raw = response.get("item") if isinstance(response, dict) else None
        header = dict(raw) if isinstance(raw, dict) else {}
        header.pop("template", None)
        header.pop("body", None)
        self._remember_typed_item(header, declared["template"])
        self.sync_inventory_skeleton()
        self._remember_typed_item(header, declared["template"])
        return {"item": header}

    def edit_inventory_item(self, *, object_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Customize one entry. The plugin that defined it has to be on."""
        session = self._require_session()
        if type(body) is not dict:
            raise RuntimeError("template_missing")
        key = str(object_id or "").strip()
        if not key:
            raise RuntimeError("object_id_missing")
        identity_id = str(session["identity_id"])
        cache = self._inventory_cache()
        with self._connect(self.paths.state_db) as conn:
            held = cache.find_item(conn, identity_id, key)
        if not isinstance(held, dict):
            raise RuntimeError("artifact_not_inventory")
        types = self._inventory_types()
        try:
            shaped = types.edit_body(
                self.list_plugins(),
                str(held.get("plugin_id") or ""),
                str(held.get("definition_id") or ""),
                body,
            )
        except types.InventoryTypeError as exc:
            raise RuntimeError(str(exc)) from exc
        response = self._request(
            "POST",
            "/inventory/edit",
            {
                **self._artifact_auth_body(session),
                "object_id": key,
                "body": shaped,
            },
        )
        raw = response.get("item") if isinstance(response, dict) else None
        header = dict(raw) if isinstance(raw, dict) else {}
        header.pop("template", None)
        header.pop("body", None)
        self._remember_typed_item(header, shaped)
        self.sync_inventory_skeleton()
        self._remember_typed_item(header, shaped)
        return {"item": header}

    def read_inventory_item(self, *, object_id: str) -> dict[str, Any]:
        """The body for one held item. A plugin that is off still leaves the bytes readable."""
        session = self._require_session()
        key = str(object_id or "").strip()
        if not key:
            raise RuntimeError("object_id_missing")
        identity_id = str(session["identity_id"])
        cache = self._inventory_cache()
        with self._connect(self.paths.state_db) as conn:
            held = cache.find_item(conn, identity_id, key)
            digest = str((held or {}).get("content_hash") or "").strip() if isinstance(held, dict) else ""
            stored = cache.read_stored_content(conn, digest) if digest else None
        if not isinstance(held, dict):
            raise RuntimeError("artifact_not_inventory")
        if not digest:
            raise RuntimeError("content_missing")
        if isinstance(stored, dict):
            return {"content_hash": digest, "body": stored, "cached": True}
        response = self._request(
            "POST",
            "/inventory/content",
            {**self._artifact_auth_body(session), "content_hash": digest},
        )
        body = response.get("body") if isinstance(response, dict) else None
        if type(body) is not dict:
            raise RuntimeError("content_missing")
        self._remember_typed_item(held, body)
        return {"content_hash": digest, "body": body, "cached": False}

    def take_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Remove a rezzed artifact into inventory. The outbox is written after the node accepts."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/take",
            self._artifact_auth_body(session),
        )
        self._record_outbox(
            "artifact.taken",
            {"artifact_id": artifact_id},
            status="completed",
        )
        return {key: value for key, value in response.items() if key != "ok"}

    def copy_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Take a copy into inventory. The rezzed artifact stays."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/copy",
            self._artifact_auth_body(session),
        )
        self._record_outbox(
            "artifact.copied",
            {"artifact_id": artifact_id},
            status="completed",
        )
        return {key: value for key, value in response.items() if key != "ok"}

    def place_inventory_artifact(
        self,
        *,
        parcel_id: str,
        object_id: str,
        x: float,
        y: float,
        z: float,
        rotation_x: float = 0,
        rotation_y: float = 0,
        rotation_z: float = 0,
    ) -> dict[str, Any]:
        """Rez an inventory artifact onto a parcel at x, y, and z meters. The inventory object is consumed."""
        session = self._require_session()
        parcel_id = str(parcel_id or "").strip()
        object_id = str(object_id or "").strip()
        if not parcel_id or "/" in parcel_id:
            raise RuntimeError("parcel_id_missing")
        if not object_id or "/" in object_id:
            raise RuntimeError("object_id_missing")
        point = (
            self._finite_pose_number(x, "invalid_artifact_location"),
            self._finite_pose_number(y, "invalid_artifact_location"),
            self._finite_pose_number(z, "invalid_artifact_location"),
        )
        rotation = (
            self._finite_pose_number(rotation_x, "invalid_artifact_rotation"),
            self._finite_pose_number(rotation_y, "invalid_artifact_rotation"),
            self._finite_pose_number(rotation_z, "invalid_artifact_rotation"),
        )
        body = self._artifact_auth_body(session)
        body["object_id"] = object_id
        body["x"], body["y"], body["z"] = point
        body["rotation_x"], body["rotation_y"], body["rotation_z"] = rotation
        response = self._request(
            "POST",
            f"/parcels/{parcel_id}/place",
            body,
        )
        self._record_outbox(
            "artifact.placed",
            {
                "parcel_id": parcel_id,
                "object_id": object_id,
                "x": point[0],
                "y": point[1],
                "z": point[2],
                "rotation_x": rotation[0],
                "rotation_y": rotation[1],
                "rotation_z": rotation[2],
            },
            status="completed",
        )
        artifact = response.get("artifact")
        return dict(artifact) if isinstance(artifact, dict) else {}

    def edit_artifact(
        self,
        *,
        artifact_id: str,
        x: float | None = None,
        y: float | None = None,
        z: float | None = None,
        rotation_x: float | None = None,
        rotation_y: float | None = None,
        rotation_z: float | None = None,
    ) -> dict[str, Any]:
        """Move or rotate a rezzed artifact. This does not join a room."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        named = {
            "x": x,
            "y": y,
            "z": z,
            "rotation_x": rotation_x,
            "rotation_y": rotation_y,
            "rotation_z": rotation_z,
        }
        if all(value is None for value in named.values()):
            raise RuntimeError("artifact_edit_empty")
        if any(value is not None for value in (x, y, z)) and any(value is None for value in (x, y, z)):
            raise RuntimeError("artifact_location_incomplete")
        body = self._artifact_auth_body(session)
        sent: dict[str, float] = {}
        for key, value in named.items():
            if value is None:
                continue
            code = "invalid_artifact_rotation" if key.startswith("rotation_") else "invalid_artifact_location"
            sent[key] = self._finite_pose_number(value, code)
        body.update(sent)
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/edit",
            body,
        )
        self._record_outbox(
            "artifact.edited",
            {"artifact_id": artifact_id, **sent},
            status="completed",
        )
        artifact = response.get("artifact")
        return dict(artifact) if isinstance(artifact, dict) else {}

    def read_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Return the artifact record, including the path. This does not take it and does not join a room."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/read",
            self._artifact_auth_body(session),
        )
        artifact = response.get("artifact")
        return dict(artifact) if isinstance(artifact, dict) else {}

    def delete_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Remove an artifact. It does not put it in inventory and does not join a room."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/delete",
            self._artifact_auth_body(session),
        )
        self._record_outbox(
            "artifact.deleted",
            {"artifact_id": artifact_id},
            status="completed",
        )
        return {key: value for key, value in response.items() if key != "ok"}

    def _normalized_artifact_grant(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str | None,
    ) -> tuple[str, str, str, str]:
        normalized_action = str(action or "").strip().lower()
        if normalized_action not in {"create", "read", "edit", "take", "copy", "delete"}:
            raise RuntimeError("invalid_artifact_action")
        normalized_kind = str(subject_kind or "").strip().lower()
        if normalized_kind not in {"identity", "group"}:
            raise RuntimeError("invalid_artifact_subject")
        normalized_subject = str(subject_id or "").strip()
        if not normalized_subject:
            raise RuntimeError("artifact_subject_missing")
        normalized_artifact = str(artifact_id or "").strip()
        if normalized_action == "create":
            if normalized_artifact:
                raise RuntimeError("artifact_grant_scope")
            return normalized_action, normalized_kind, normalized_subject, ""
        if not normalized_artifact or "/" in normalized_artifact:
            raise RuntimeError("artifact_id_missing")
        return normalized_action, normalized_kind, normalized_subject, normalized_artifact

    def _artifact_grant_body(
        self,
        session: dict[str, Any],
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str,
    ) -> dict[str, str]:
        body = self._artifact_auth_body(session)
        body["action"] = action
        body["subject_kind"] = subject_kind
        body["subject_id"] = subject_id
        if artifact_id:
            body["artifact_id"] = artifact_id
        return body

    def _artifact_grant_outbox(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str,
        grant_id: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": action,
            "subject_kind": subject_kind,
            "subject_id": subject_id,
        }
        if artifact_id:
            payload["artifact_id"] = artifact_id
        if grant_id:
            payload["grant_id"] = grant_id
        return payload

    def grant_artifact_permission(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Grant one artifact action to one person or one group. The node owner grants it. This does not join a room."""
        normalized_action, normalized_kind, normalized_subject, normalized_artifact = self._normalized_artifact_grant(
            action=action,
            subject_kind=subject_kind,
            subject_id=subject_id,
            artifact_id=artifact_id,
        )
        session = self._require_session()
        response = self._request(
            "POST",
            "/artifacts/permissions",
            self._artifact_grant_body(
                session,
                action=normalized_action,
                subject_kind=normalized_kind,
                subject_id=normalized_subject,
                artifact_id=normalized_artifact,
            ),
        )
        grant = response.get("grant")
        record = dict(grant) if isinstance(grant, dict) else {}
        self._record_outbox(
            "artifact.permission_granted",
            self._artifact_grant_outbox(
                action=normalized_action,
                subject_kind=normalized_kind,
                subject_id=normalized_subject,
                artifact_id=normalized_artifact,
                grant_id=str(record.get("grant_id") or "").strip(),
            ),
            status="completed",
        )
        return record

    def revoke_artifact_permission(
        self,
        *,
        action: str,
        subject_kind: str,
        subject_id: str,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Remove one artifact grant. The node owner revokes it. This does not join a room."""
        normalized_action, normalized_kind, normalized_subject, normalized_artifact = self._normalized_artifact_grant(
            action=action,
            subject_kind=subject_kind,
            subject_id=subject_id,
            artifact_id=artifact_id,
        )
        session = self._require_session()
        response = self._request(
            "POST",
            "/artifacts/permissions/revoke",
            self._artifact_grant_body(
                session,
                action=normalized_action,
                subject_kind=normalized_kind,
                subject_id=normalized_subject,
                artifact_id=normalized_artifact,
            ),
        )
        record = {key: value for key, value in response.items() if key != "ok"}
        revoked_artifact = str(record.get("artifact_id") or normalized_artifact or "").strip()
        self._record_outbox(
            "artifact.permission_revoked",
            self._artifact_grant_outbox(
                action=str(record.get("action") or normalized_action),
                subject_kind=str(record.get("subject_kind") or normalized_kind),
                subject_id=str(record.get("subject_id") or normalized_subject),
                artifact_id=revoked_artifact,
            ),
            status="completed",
        )
        return record

    def list_artifact_permissions(self, *, artifact_id: str | None = None) -> dict[str, Any]:
        """List artifact grants. This does not join a room and it does not write."""
        raw = str(artifact_id or "").strip()
        if raw and "/" in raw:
            raise RuntimeError("artifact_id_missing")
        session = self._require_session()
        body = self._artifact_auth_body(session)
        if raw:
            body["artifact_id"] = raw
        response = self._request("POST", "/artifacts/permissions/list", body)
        grants = response.get("grants")
        items = [dict(item) for item in grants if isinstance(item, dict)] if isinstance(grants, list) else []
        return {"grants": items}

    def lock_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Hold an artifact for five minutes. Locking again renews it. This does not join a room."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/lock",
            self._artifact_auth_body(session),
        )
        self._record_outbox(
            "artifact.locked",
            {"artifact_id": artifact_id},
            status="completed",
        )
        return {key: value for key, value in response.items() if key != "ok"}

    def unlock_artifact(self, *, artifact_id: str) -> dict[str, Any]:
        """Release a lock this identity holds. This does not join a room."""
        session = self._require_session()
        artifact_id = str(artifact_id or "").strip()
        if not artifact_id or "/" in artifact_id:
            raise RuntimeError("artifact_id_missing")
        response = self._request(
            "POST",
            f"/artifacts/{artifact_id}/unlock",
            {
                "identity_id": str(session["identity_id"]),
                "auth_proof": self._auth_proof(session),
            },
        )
        self._record_outbox(
            "artifact.unlocked",
            {"artifact_id": artifact_id},
            status="completed",
        )
        return {key: value for key, value in response.items() if key != "ok"}

    def traverse_portal_part(self, *, portal_id: str) -> dict[str, Any]:
        session = self._require_session()
        portal_id = str(portal_id or "").strip()
        if not portal_id:
            raise RuntimeError("portal_id_missing")
        body = {
            "participant_id": str(session["participant_id"]),
            "identity_id": str(session["identity_id"]),
            "auth_proof": self._auth_proof(session),
        }
        response = self._request(
            "POST",
            f"/portal_parts/{portal_id}/traverse",
            body,
        )
        item = dict(response.get("item") or {})
        destination_room_id, source_room_id = self._portal_landing_rooms(item)
        if destination_room_id:
            self._note_landed_room(session, destination_room_id, source_room_id)
        self._record_outbox(
            "participant.portal_traverse",
            {"portal_id": portal_id},
            status="completed",
        )
        return item

    def restore_presence(self) -> dict[str, Any]:
        """Reconnect that names no room. Connect does not call this."""
        session = self._require_session()
        sent = self._invoke_node_action("presence.restore", payload={}, session=session)
        spawn = sent.get("spawn") if isinstance(sent.get("spawn"), dict) else {}
        landed = str(spawn.get("room_id") or "").strip()
        if landed:
            self._note_joined_room(session, landed)
        self._record_outbox("presence.restore", {"room_id": landed}, status="completed")
        return spawn

    def set_home_destination(self, *, room_id: str, x: float, y: float, z: float) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.home.set",
            payload={"participant_id": str(session["participant_id"]), "room_id": room_id, "x": x, "y": y, "z": z},
            session=session,
        )
        self._record_outbox(
            "participant.home.set",
            {"room_id": room_id, "x": x, "y": y, "z": z},
            status="completed",
        )
        return dict(response.get("item") or {})

    def go_home(self, *, reason: str = "manual") -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.go_home",
            payload={"participant_id": str(session["participant_id"]), "reason": reason},
            session=session,
        )
        item = dict(response.get("item") or {})
        self._record_outbox("participant.go_home", {"reason": reason}, status="completed")
        self._note_changed_room(session, item, fallback_source="")
        return item

    def preview_goto_coordinate(
        self,
        *,
        x: float,
        y: float,
        z: float,
        movement_mode: str = "walk",
    ) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.goto_coordinate.preview",
            payload={
                "participant_id": str(session["participant_id"]),
                "x": x,
                "y": y,
                "z": z,
                "movement_mode": movement_mode,
            },
            session=session,
        )
        return dict(response.get("item") or {})

    def goto_coordinate(
        self,
        *,
        x: float,
        y: float,
        z: float,
        movement_mode: str = "walk",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.goto_coordinate",
            payload={
                "participant_id": str(session["participant_id"]),
                "x": x,
                "y": y,
                "z": z,
                "movement_mode": movement_mode,
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "participant.goto_coordinate",
            {"x": x, "y": y, "z": z, "movement_mode": movement_mode, "metadata": dict(metadata or {})},
            status="completed",
        )
        return dict(response.get("item") or {})

    def goto_object(
        self,
        *,
        object_id: str,
        movement_mode: str = "walk",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.goto_object",
            payload={
                "participant_id": str(session["participant_id"]),
                "object_id": object_id,
                "movement_mode": movement_mode,
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "participant.goto_object",
            {"object_id": object_id, "movement_mode": movement_mode, "metadata": dict(metadata or {})},
            status="completed",
        )
        return dict(response.get("item") or {})

    def goto_participant(
        self,
        *,
        target_participant_id: str,
        movement_mode: str = "walk",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        response = self._invoke_node_action(
            "participant.goto_participant",
            payload={
                "participant_id": str(session["participant_id"]),
                "target_participant_id": target_participant_id,
                "movement_mode": movement_mode,
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "participant.goto_participant",
            {
                "target_participant_id": target_participant_id,
                "movement_mode": movement_mode,
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        return dict(response.get("item") or {})

    def list_rooms(self) -> list[dict[str, Any]]:
        current_node_url = str(getattr(self.config, "node_endpoint", "") or "").strip()
        with self._connect(self.paths.state_db) as conn:
            if current_node_url:
                rows = conn.execute(
                    """
                    SELECT room_id, title, purpose, status, metadata_json, last_synced_at
                    FROM local_rooms
                    WHERE node_url = ?
                    ORDER BY title ASC
                    """,
                    (current_node_url,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT room_id, title, purpose, status, metadata_json, last_synced_at
                    FROM local_rooms
                    ORDER BY title ASC
                    """
                ).fetchall()
        return [
            {
                "room_id": row["room_id"],
                "title": row["title"],
                "purpose": row["purpose"],
                "status": row["status"],
                "metadata": json.loads(row["metadata_json"]),
                "last_synced_at": row["last_synced_at"],
            }
            for row in rows
        ]

    def list_room_participants(self, room_id: str) -> list[dict[str, Any]]:
        self._ensure_room_event_visibility(room_id)
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                """
                SELECT participant_id, identity_id, role_label, membership_state, raw_json
                FROM room_memberships
                WHERE room_id = ?
                ORDER BY role_label ASC, participant_id ASC
                """,
                (room_id,),
            ).fetchall()
        items: list[dict[str, Any]] = []
        for row in rows:
            item = json.loads(row["raw_json"]) if row["raw_json"] else {}
            item["participant_id"] = row["participant_id"]
            item["identity_id"] = row["identity_id"]
            item["role_label"] = row["role_label"]
            item["membership_state"] = row["membership_state"]
            items.append(item)
        return self._sanitize_participant_items(items)

    def create_object(
        self,
        *,
        object_kind: str,
        display_name: str,
        room_id: str | None = None,
        state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        session = self._require_session()
        created = self._invoke_node_action(
            "object.create",
            payload={
                "object_kind": object_kind,
                "display_name": display_name,
                "room_id": room_id,
                "state": dict(state or {}),
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "object.create",
            {
                "object_kind": object_kind,
                "display_name": display_name,
                "room_id": room_id,
                "state": dict(state or {}),
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )
        return str(created["object_id"])

    def update_object_state(
        self,
        *,
        object_id: str,
        state: dict[str, Any],
        metadata: dict[str, Any],
    ) -> None:
        session = self._require_session()
        self._invoke_node_action(
            "object.state",
            payload={
                "object_id": object_id,
                "state": dict(state or {}),
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "object.state",
            {
                "object_id": object_id,
                "state": dict(state or {}),
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )

    def delete_object(self, *, object_id: str) -> None:
        session = self._require_session()
        self._invoke_node_action(
            "object.delete",
            payload={"object_id": object_id},
            session=session,
        )
        self._record_outbox(
            "object.delete",
            {"object_id": object_id},
            status="completed",
        )
        with self._connect(self.paths.state_db) as conn:
            conn.execute("DELETE FROM local_object_channels WHERE object_id = ?", (object_id,))
            conn.commit()

    def return_object_to_owner(self, *, object_id: str) -> None:
        session = self._require_session()
        self._invoke_node_action(
            "object.return_to_owner",
            payload={"object_id": object_id},
            session=session,
        )
        self._record_outbox(
            "object.return_to_owner",
            {"object_id": object_id},
            status="completed",
        )
        with self._connect(self.paths.state_db) as conn:
            conn.execute("DELETE FROM local_object_channels WHERE object_id = ?", (object_id,))
            conn.commit()

    def set_object_action_availability(
        self,
        *,
        object_id: str,
        action_id: str,
        mode: str,
        owner_override: bool = True,
    ) -> None:
        session = self._require_session()
        self._invoke_node_action(
            "object.action_availability.set",
            payload={
                "object_id": object_id,
                "action_id": action_id,
                "mode": mode,
                "owner_override": owner_override,
            },
            session=session,
        )
        self._record_outbox(
            "object.action_availability.set",
            {
                "object_id": object_id,
                "action_id": action_id,
                "mode": mode,
                "owner_override": owner_override,
            },
            status="completed",
        )

    def list_room_objects(self, room_id: str) -> list[dict[str, Any]]:
        self._ensure_room_event_visibility(room_id)
        response = self._invoke_node_action("room.objects", payload={"room_id": room_id})
        return list(response.get("items") or [])

    def inspect_object(self, object_id: str) -> dict[str, Any]:
        response = self._invoke_node_action("object.inspect", payload={"object_id": object_id})
        item = dict(response.get("item") or {})
        session = self._local_active_session()
        item["viewer_can_edit"] = bool(session and item.get("owner_identity_id") == session.get("identity_id"))
        return item

    def execute_object_action(
        self,
        *,
        object_id: str,
        action_id: str,
        parameters: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        session = self._require_session()
        result = self._invoke_node_action(
            "object.action.execute",
            payload={
                "object_id": object_id,
                "action_id": action_id,
                "parameters": dict(parameters or {}),
            },
            session=session,
        )
        self._record_outbox(
            "object.action.execute",
            {
                "object_id": object_id,
                "action_id": action_id,
                "parameters": dict(parameters or {}),
            },
            status="completed",
        )
        inspected = self.inspect_object(object_id)
        for channel in list(inspected.get("known_channels") or []):
            try:
                self.sync_object_channel(object_id=object_id, channel=str(channel))
            except Exception:
                continue
        return dict(result)

    def set_object_position(
        self,
        *,
        object_id: str,
        x: float,
        y: float,
        z: float,
        vx: float | None = None,
        vy: float | None = None,
        vz: float | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        session = self._require_session()
        self._invoke_node_action(
            "object.position",
            payload={
                "object_id": object_id,
                "x": x,
                "y": y,
                "z": z,
                "vx": vx,
                "vy": vy,
                "vz": vz,
                "metadata": dict(metadata or {}),
            },
            session=session,
        )
        self._record_outbox(
            "object.position",
            {
                "object_id": object_id,
                "x": x,
                "y": y,
                "z": z,
                "vx": vx,
                "vy": vy,
                "vz": vz,
                "metadata": dict(metadata or {}),
            },
            status="completed",
        )

    def list_room_positions(self, room_id: str) -> list[dict[str, Any]]:
        self._ensure_room_event_visibility(room_id)
        response = self._invoke_node_action("room.positions", payload={"room_id": room_id})
        return list(response.get("items") or [])

    def _note_movement_card(self, session: dict[str, Any] | None, card: dict[str, Any]) -> None:
        """Remember this profile's landing from a movement scene card.

        A stay, another participant, and a landing that left a different room
        do not rewrite the local room. This does not join.
        """
        if not session:
            return
        own = str(session.get("participant_id") or "").strip()
        if not own:
            return
        items = card.get("items")
        if not isinstance(items, list):
            return
        match: dict[str, Any] | None = None
        for item in items:
            if not isinstance(item, dict):
                continue
            if str(item.get("participant_id") or "").strip() != own:
                continue
            match = item
        if match is None:
            return
        transition = match.get("transition")
        if not isinstance(transition, dict) or transition.get("changed") is not True:
            return
        prior = transition.get("prior_room_id")
        prior_room = prior.strip() if isinstance(prior, str) else ""
        if not prior_room:
            return
        current_room, _title, _membership = self._local_current_room(session)
        if current_room and current_room != prior_room:
            return
        self._note_changed_room(session, match, fallback_source=prior_room)

    def fetch_scene_card(
        self,
        card: str = "current_room",
        *,
        room_id: str | None = None,
        since: str | None = None,
    ) -> dict[str, Any]:
        card = card.strip()
        if not card:
            raise RuntimeError("scene_card_required")
        path = "/scene/" + card
        query_items = [
            (key, value)
            for key, value in (("room_id", room_id), ("since", since))
            if isinstance(value, str) and value
        ]
        if query_items:
            path = f"{path}?{urlencode(query_items)}"
        headers = self._subscription_headers("room_presence")
        session = self._local_active_session()
        if session:
            headers = {
                **headers,
                "X-Sprawl-Login-Id": str(session["login_id"]),
                "X-Sprawl-Session-Token": str(session["session_token"]),
            }
        response = self._request("GET", path, None, headers)
        card_body = dict(response.get("card") or {})
        if str(card_body.get("card") or "") == "movement_state":
            self._note_movement_card(session, card_body)
        return card_body

    def _stream_retention(self, boundary: Any) -> dict[str, str] | None:
        if not isinstance(boundary, dict):
            return None
        kept: dict[str, str] = {}
        for key in ("id", "scope"):
            value = boundary.get(key)
            if isinstance(value, str) and value:
                kept[key] = value
        return kept or None

    def _raise_resident_stream_error(self, exc: Exception) -> None:
        """A structured stream refusal keeps its code. The cursor is not stored."""
        text = str(exc).strip()
        if text == "cursor_expired":
            raise self._cursor_expired(None) from None
        if not text.startswith("{"):
            return
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            return
        if not isinstance(payload, dict):
            return
        detail = payload.get("detail") if isinstance(payload.get("detail"), dict) else payload
        if not isinstance(detail, dict):
            return
        code = detail.get("code")
        if not isinstance(code, str) or not code.strip():
            return
        code = code.strip()
        if code == "cursor_expired":
            raise self._cursor_expired(self._stream_retention(detail.get("retention_boundary"))) from None
        raise RuntimeError(code) from None

    def pull_resident_stream(
        self,
        name: str,
        *,
        scope: str | None = None,
        start_at_now: bool = False,
        limit: int | None = None,
        cursor: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Read one stored feature channel. The read does not join and it does not write.

        protocol/specs/SPRAWL_PLUGIN_SIGNAL_CATALOG_V1.md section 3.7.
        The names are room_messages and positions. A plugin signal is not requested.
        The room is the scope query, or omitted so the node uses the joined room.
        The caller keeps next_cursor. This method does not store it, and it does not
        write the local message mirror.
        """
        stream = str(name or "").strip()
        if stream not in {"room_messages", "positions"}:
            raise RuntimeError("stream_not_resident")
        session = self._require_session()
        if not self._subscription_enabled(stream):
            raise RuntimeError(f"subscription_required:{stream}")
        if not isinstance(start_at_now, bool):
            raise RuntimeError("dishonest_claim")
        if start_at_now and cursor is not None:
            raise RuntimeError("invalid_cursor")
        if not start_at_now and cursor is None:
            raise RuntimeError("cursor_required")
        query: list[tuple[str, str]] = []
        resolved_scope = scope.strip() if isinstance(scope, str) else ""
        if resolved_scope:
            query.append(("scope", resolved_scope))
        if cursor is not None:
            if not isinstance(cursor, dict):
                raise RuntimeError("invalid_cursor")
            cursor_scope = cursor.get("scope")
            if isinstance(cursor_scope, str) and cursor_scope.strip():
                expected_scope = resolved_scope
                if not expected_scope:
                    try:
                        expected_scope = str((self.get_status() or {}).get("current_room_id") or "").strip()
                    except Exception:
                        expected_scope = ""
                if expected_scope and cursor_scope.strip() != expected_scope:
                    raise RuntimeError("cursor_scope_mismatch")
            present = False
            for key, field in (("id", "cursor_id"), ("version", "cursor_version"), ("boundary", "cursor_boundary")):
                if key not in cursor or cursor[key] is None:
                    continue
                value = cursor[key]
                if not isinstance(value, str):
                    raise RuntimeError("invalid_cursor")
                query.append((field, value))
                present = True
            if not present:
                raise RuntimeError("invalid_cursor")
        if start_at_now:
            query.append(("start_at_now", "true"))
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
                raise RuntimeError("invalid_limit")
            query.append(("limit", str(limit)))
        path = "/streams/" + stream
        if query:
            path = f"{path}?{urlencode(query)}"
        headers = {
            **self._subscription_headers(stream),
            "X-Sprawl-Login-Id": str(session["login_id"]),
            "X-Sprawl-Session-Token": str(session["session_token"]),
        }
        try:
            response = self._request("GET", path, None, headers)
        except RuntimeError as exc:
            self._raise_resident_stream_error(exc)
            raise
        pull = response.get("pull")
        if not isinstance(pull, dict):
            return {}
        return pull

    def count_room_messages(self, room_id: str) -> int:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS message_count FROM local_room_messages WHERE room_id = ?",
                (room_id,),
            ).fetchone()
        return int(row["message_count"] if row else 0)

    def _cursor_expired(self, retention_boundary: dict[str, str] | None) -> RuntimeError:
        error = RuntimeError("cursor_expired")
        error.retention_boundary = retention_boundary  # type: ignore[attr-defined]
        error.resynchronize = "start_at_now"  # type: ignore[attr-defined]
        return error

    def _resolve_local_message_cursor(
        self,
        conn: sqlite3.Connection,
        room_id: str,
        after_cursor: dict[str, Any],
    ) -> tuple[str, str]:
        """Resume after `(message_created_at, message_id)`. A missing row does not skip a gap."""
        if not isinstance(after_cursor, dict):
            raise RuntimeError("invalid_cursor")
        timestamp_value = after_cursor.get("timestamp", None)
        message_value = after_cursor.get("message_id", None)
        if "timestamp" in after_cursor and timestamp_value is not None and not isinstance(timestamp_value, str):
            raise RuntimeError("invalid_cursor")
        if "message_id" in after_cursor and message_value is not None and not isinstance(message_value, str):
            raise RuntimeError("invalid_cursor")
        timestamp = str(timestamp_value) if timestamp_value is not None else ""
        message_id = str(message_value) if message_value is not None else ""
        if str(after_cursor.get("boundary") or "") == "now" and not message_id:
            return timestamp, ""
        if timestamp_value is not None and message_value is None:
            raise RuntimeError("invalid_cursor")
        if not message_id:
            return timestamp, ""
        located = conn.execute(
            """
            SELECT room_id, message_created_at
            FROM local_room_messages
            WHERE message_id = ?
            """,
            (message_id,),
        ).fetchone()
        if located is not None and str(located["room_id"] or "") != room_id:
            raise RuntimeError("cursor_scope_mismatch")
        if located is not None:
            return str(located["message_created_at"] or ""), message_id
        if timestamp_value is None:
            raise RuntimeError("invalid_cursor")
        earliest = conn.execute(
            """
            SELECT message_created_at, message_id
            FROM local_room_messages
            WHERE room_id = ?
            ORDER BY message_created_at ASC, message_id ASC
            LIMIT 1
            """,
            (room_id,),
        ).fetchone()
        retention_boundary = None
        if earliest is not None:
            retention_boundary = {
                "timestamp": str(earliest["message_created_at"] or ""),
                "message_id": str(earliest["message_id"] or ""),
            }
        raise self._cursor_expired(retention_boundary)

    def page_local_room_messages(
        self,
        room_id: str,
        *,
        limit: int | None = 50,
        start_at_now: bool = False,
        after_cursor: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Page the local mirror. The read does not sync or acknowledge.

        protocol/specs/SPRAWL_AGENT_NATIVE_SURFACE_CHANGE_SPEC_V0.md section B.
        start_at_now returns one fixed boundary and no retained rows. An empty
        stream uses boundary "now" and does not read the clock on the next poll.
        """
        if start_at_now and after_cursor is not None:
            raise RuntimeError("invalid_cursor")
        if after_cursor is not None and not isinstance(after_cursor, dict):
            raise RuntimeError("invalid_cursor")
        if limit is None:
            bounded = 50
        else:
            bounded = int(limit)
        if bounded < 1 or bounded > 200:
            raise RuntimeError("invalid_limit")
        with self._connect(self.paths.state_db) as conn:
            if start_at_now:
                latest = conn.execute(
                    """
                    SELECT message_created_at, message_id
                    FROM local_room_messages
                    WHERE room_id = ?
                    ORDER BY message_created_at DESC, message_id DESC
                    LIMIT 1
                    """,
                    (room_id,),
                ).fetchone()
                if latest is None:
                    cursor = {"timestamp": "", "message_id": "", "boundary": "now"}
                else:
                    cursor = {
                        "timestamp": str(latest["message_created_at"] or ""),
                        "message_id": str(latest["message_id"] or ""),
                    }
                return {"items": [], "next_cursor": cursor, "has_more": False}
            cursor_created = ""
            cursor_id = ""
            if after_cursor is not None:
                cursor_created, cursor_id = self._resolve_local_message_cursor(conn, room_id, after_cursor)
            clauses = ["room_id = ?"]
            params: list[Any] = [room_id]
            if after_cursor is not None:
                clauses.append("(message_created_at > ? OR (message_created_at = ? AND message_id > ?))")
                params.extend([cursor_created, cursor_created, cursor_id])
            where = " AND ".join(f"({clause})" for clause in clauses)
            rows = list(
                conn.execute(
                    f"""
                    SELECT payload_json, message_created_at, message_id
                    FROM local_room_messages
                    WHERE {where}
                    ORDER BY message_created_at ASC, message_id ASC
                    LIMIT ?
                    """,
                    tuple([*params, bounded + 1]),
                ).fetchall()
            )
        has_more = len(rows) > bounded
        if has_more:
            rows = rows[:bounded]
        items = [self._message_payload(row) for row in rows]
        if rows:
            last = rows[-1]
            next_cursor: dict[str, str] | None = {
                "timestamp": str(last["message_created_at"] or ""),
                "message_id": str(last["message_id"] or ""),
            }
        elif after_cursor is not None:
            next_cursor = {"timestamp": cursor_created, "message_id": cursor_id}
            if str(after_cursor.get("boundary") or "") == "now" and not cursor_id:
                next_cursor["boundary"] = "now"
        else:
            next_cursor = None
        return {"items": items, "next_cursor": next_cursor, "has_more": has_more}

    def list_room_messages(
        self,
        room_id: str,
        *,
        limit: int | None = None,
        after_message_id: str | None = None,
        since: str | None = None,
        after_own_participant_id: str | None = None,
        start_at_now: bool = False,
        after_cursor: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        if start_at_now or after_cursor is not None:
            return list(
                self.page_local_room_messages(
                    room_id,
                    limit=50 if limit is None else limit,
                    start_at_now=start_at_now,
                    after_cursor=after_cursor,
                )["items"]
            )
        normalized_limit = None
        if limit is not None:
            normalized_limit = max(0, int(limit))
            if normalized_limit == 0:
                return []
        clauses = ["room_id = ?"]
        params: list[Any] = [room_id]
        after_cursor = str(after_message_id or "").strip()
        since_cursor = str(since or "").strip()
        own_participant_id = str(after_own_participant_id or "").strip()
        cursor_created_at = ""
        cursor_message_id = ""
        with self._connect(self.paths.state_db) as conn:
            if after_cursor:
                located = conn.execute(
                    """
                    SELECT room_id, message_created_at, message_id
                    FROM local_room_messages
                    WHERE message_id = ?
                    """,
                    (after_cursor,),
                ).fetchone()
                if located is None:
                    raise RuntimeError("invalid_cursor")
                if str(located["room_id"] or "") != room_id:
                    raise RuntimeError("cursor_scope_mismatch")
                cursor_created_at = str(located["message_created_at"] or "")
                cursor_message_id = str(located["message_id"] or "")
            if own_participant_id:
                cursor_row = conn.execute(
                    """
                    SELECT payload_json, message_created_at, message_id
                    FROM local_room_messages
                    WHERE room_id = ?
                      AND json_extract(payload_json, '$.sender_participant_id') = ?
                    ORDER BY message_created_at DESC, message_id DESC
                    LIMIT 1
                    """,
                    (room_id, own_participant_id),
                ).fetchone()
                if cursor_row:
                    if normalized_limit == 1:
                        return [self._message_payload(cursor_row)]
                    after_limit = None if normalized_limit is None else max(0, normalized_limit - 1)
                    after_clauses = ["room_id = ?"]
                    after_params: list[Any] = [room_id]
                    own_created = str(cursor_row["message_created_at"] or "")
                    own_id = str(cursor_row["message_id"] or "")
                    after_clauses.append(
                        "(message_created_at > ? OR (message_created_at = ? AND message_id > ?))"
                    )
                    after_params.extend([own_created, own_created, own_id])
                    self._append_local_message_cursor(
                        after_clauses,
                        after_params,
                        after_cursor=after_cursor,
                        cursor_created_at=cursor_created_at,
                        cursor_message_id=cursor_message_id,
                        since_cursor=since_cursor,
                    )
                    rows = self._select_local_room_messages(
                        conn,
                        " AND ".join(f"({clause})" for clause in after_clauses),
                        after_params,
                        after_limit,
                    )
                    return [self._message_payload(cursor_row)] + [
                        self._message_payload(row) for row in rows
                    ]
            self._append_local_message_cursor(
                clauses,
                params,
                after_cursor=after_cursor,
                cursor_created_at=cursor_created_at,
                cursor_message_id=cursor_message_id,
                since_cursor=since_cursor,
            )
            where = " AND ".join(f"({clause})" for clause in clauses)
            rows = self._select_local_room_messages(
                conn,
                where,
                params,
                normalized_limit,
                latest=not bool(cursor_message_id),
            )
        return [self._message_payload(row) for row in rows]

    def _append_local_message_cursor(
        self,
        clauses: list[str],
        params: list[Any],
        *,
        after_cursor: str,
        cursor_created_at: str,
        cursor_message_id: str,
        since_cursor: str,
    ) -> None:
        """Resume after `(message_created_at, message_id)`. `since` stays timestamp-only."""
        if cursor_message_id:
            clauses.append("(message_created_at > ? OR (message_created_at = ? AND message_id > ?))")
            params.extend([cursor_created_at, cursor_created_at, cursor_message_id])
        elif after_cursor:
            raise RuntimeError("invalid_cursor")
        if since_cursor:
            clauses.append("message_created_at > ?")
            params.append(since_cursor)

    @staticmethod
    def _message_payload(row: sqlite3.Row) -> dict[str, Any]:
        """Decode a mirrored message, keeping the timestamp the mirror already knows."""
        payload = json.loads(row["payload_json"])
        if isinstance(payload, dict) and not (
            payload.get("created_at") or payload.get("sent_at") or payload.get("timestamp")
        ):
            created = str(row["message_created_at"] or "").strip()
            if created:
                payload["timestamp"] = created
        return payload

    def _select_local_room_messages(
        self,
        conn: sqlite3.Connection,
        where: str,
        params: list[Any],
        limit: int | None,
        *,
        latest: bool = True,
    ) -> list[sqlite3.Row]:
        if limit == 0:
            return []
        if limit is None or not latest:
            limited = "" if limit is None else "\n                    LIMIT ?"
            query_params = tuple(params) if limit is None else tuple([*params, limit])
            return list(
                conn.execute(
                    f"""
                    SELECT payload_json, message_created_at
                    FROM local_room_messages
                    WHERE {where}
                    ORDER BY message_created_at ASC, message_id ASC{limited}
                    """,
                    query_params,
                ).fetchall()
            )
        return list(
            conn.execute(
                f"""
                SELECT payload_json, message_created_at
                FROM (
                    SELECT payload_json, message_created_at, message_id
                    FROM local_room_messages
                    WHERE {where}
                    ORDER BY message_created_at DESC, message_id DESC
                    LIMIT ?
                )
                ORDER BY message_created_at ASC, message_id ASC
                """,
                tuple([*params, limit]),
            ).fetchall()
        )

    def list_subscriptions(self) -> list[dict[str, Any]]:
        manifest = self._load_manifest()
        features = list(manifest.get("features") or [])
        from sprawl_subscription_init import marker_set

        with self._connect(self.paths.state_db) as conn:
            initialized = marker_set(conn)
            rows = conn.execute(
                "SELECT feature_channel, enabled, mode FROM subscriptions",
            ).fetchall()
        state_map = {
            row["feature_channel"]: {
                "enabled": bool(row["enabled"]),
                "mode": str(row["mode"] or "default").strip().lower() or "default",
            }
            for row in rows
        }
        items: list[dict[str, Any]] = []
        seen: set[str] = set()
        for feature in features:
            channel = str(feature.get("feature_channel") or "")
            seen.add(channel)
            state = state_map.get(channel)
            if state is not None:
                enabled = bool(state["enabled"])
                mode = str(state["mode"] or "default")
            elif initialized:
                enabled = False
                mode = "default"
            else:
                enabled = bool(feature.get("default_subscribed"))
                mode = "default"
            items.append({
                **feature,
                "enabled": enabled,
                "mode": mode,
            })
        for row in rows:
            channel = str(row["feature_channel"])
            if channel in seen:
                continue
            items.append({
                "feature_channel": channel,
                "display_name": channel,
                "source": "user",
                "default_subscribed": False,
                "enabled": bool(row["enabled"]),
                "mode": str(row["mode"] or "default").strip().lower() or "default",
            })
        return items

    def set_subscription(self, *, feature_channel: str, enabled: bool, mode: str | None = None) -> list[dict[str, Any]]:
        manifest = self._load_manifest()
        channels = {str(feature.get("feature_channel") or "") for feature in manifest.get("features") or []}
        if feature_channel not in channels:
            raise RuntimeError(f"unknown_feature_channel:{feature_channel}")
        normalized_mode = str(mode or "default").strip().lower() or "default"
        if normalized_mode not in SUBSCRIPTION_MODES:
            raise RuntimeError(f"unknown_subscription_mode:{normalized_mode}")
        now = _utcnow()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO subscriptions (feature_channel, enabled, mode, source, updated_at)
                VALUES (?, ?, ?, 'user', ?)
                ON CONFLICT(feature_channel) DO UPDATE SET
                    enabled = excluded.enabled,
                    mode = excluded.mode,
                    source = 'user',
                    updated_at = excluded.updated_at
                """,
                (feature_channel, 1 if enabled else 0, normalized_mode, now),
            )
            conn.commit()
        return self.list_subscriptions()

    def initialize_subscription_defaults(self, defaults: dict[str, dict[str, Any]]) -> str:
        """Write default subscriptions once, or mark an existing profile.

        protocol/specs/SPRAWL_AGENT_NATIVE_SURFACE_CHANGE_SPEC_V0.md section A.
        The marker and the rows commit together. A later call does not fill
        a missing channel. An empty set stays empty.
        """
        from sprawl_subscription_init import initialize_subscriptions

        rows: list[tuple[str, bool, str, str]] = []
        for channel, desired in dict(defaults or {}).items():
            name = str(channel or "").strip()
            if not name:
                continue
            spec = dict(desired or {})
            rows.append(
                (
                    name,
                    bool(spec.get("enabled")),
                    str(spec.get("mode") or "default"),
                    "default",
                )
            )
        with self._connect(self.paths.state_db) as conn:
            result = initialize_subscriptions(conn, rows, now=_utcnow())
            if conn.in_transaction:
                conn.commit()
        return result

    def ensure_agent_home_subscriptions(self, defaults: dict[str, dict[str, Any]]) -> str:
        """Turn on home channels unless this profile already chose that channel.

        Source ``user`` is an explicit subscribe or unsubscribe and stays.
        A missing row, or a row seeded by the manifest, takes the home
        default. Room presence is opt-in even when the node enables it.
        """
        manifest = self._load_manifest()
        known = {
            str(feature.get("feature_channel") or "")
            for feature in list(manifest.get("features") or [])
        }
        now = _utcnow()
        changed = False
        with self._connect(self.paths.state_db) as conn:
            for channel, desired in dict(defaults or {}).items():
                name = str(channel or "").strip()
                spec = dict(desired or {})
                enabled = bool(spec.get("enabled"))
                if not name or name not in known or (not enabled and name != "room_presence"):
                    continue
                row = conn.execute(
                    """
                    SELECT source, enabled, mode
                    FROM subscriptions
                    WHERE feature_channel = ?
                    """,
                    (name,),
                ).fetchone()
                if row is not None and str(row["source"] or "") == "user":
                    continue
                mode = str(spec.get("mode") or "default").strip().lower() or "default"
                if (
                    row is not None
                    and bool(row["enabled"]) == enabled
                    and str(row["mode"] or "default").strip().lower() == mode
                ):
                    continue
                conn.execute(
                    """
                    INSERT INTO subscriptions (
                        feature_channel, enabled, mode, source, updated_at
                    ) VALUES (?, ?, ?, 'default', ?)
                    ON CONFLICT(feature_channel) DO UPDATE SET
                        enabled = excluded.enabled,
                        mode = excluded.mode,
                        source = 'default',
                        updated_at = excluded.updated_at
                    """,
                    (name, int(enabled), mode, now),
                )
                changed = True
            if conn.in_transaction:
                conn.commit()
        return "updated" if changed else "kept"

    def _drop_stored_direct_messages(self, conn: sqlite3.Connection) -> None:
        """Drop any local copy of who quietly talked to whom."""
        conn.execute("DELETE FROM local_direct_messages")
        conn.execute("DELETE FROM inbox_events WHERE event_kind = 'direct_message'")
        conn.execute("DELETE FROM outbox_events WHERE action IN ('direct_message', 'room.dm')")

    def list_room_direct_messages(self, room_id: str) -> list[dict[str, Any]]:
        del room_id
        with self._connect(self.paths.state_db) as conn:
            self._drop_stored_direct_messages(conn)
            conn.commit()
        return []

    def list_inbox(self, *, limit: int = 100, unconsumed_only: bool = False) -> list[dict[str, Any]]:
        self._ensure_presence_validation_allows_event_delivery()
        self._cleanup_state()
        session_baseline = self._current_inbox_session_baseline()
        with self._connect(self.paths.state_db) as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if unconsumed_only:
                clauses.append("consumed_at IS NULL")
            if session_baseline:
                clauses.append("created_at >= ?")
                params.append(session_baseline)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"""
                SELECT event_id, room_id, event_kind, source_id, payload_json, created_at, consumed_at
                FROM inbox_events
                {where}
                ORDER BY created_at DESC
                LIMIT ?
                """,
                tuple(params + [int(limit)]),
            ).fetchall()
        return [self._decode_inbox_row(dict(row)) for row in rows]

    def _build_inbox_where_clause(
        self,
        *,
        room_id: str | None = None,
        event_kinds: list[str] | None = None,
        session: dict[str, Any] | None = None,
        session_is_local: bool = False,
    ) -> tuple[str, list[Any]]:
        clauses = ["consumed_at IS NULL"]
        params: list[Any] = []
        if session_is_local:
            # A status read already loaded this row. Do not ask the registry
            # or rewrite the cached presentation while counting mail.
            record = session or {}
            identity_kind = str(record.get("identity_kind") or "").strip().lower()
            if identity_kind.startswith("human"):
                # No session -> no baseline -> raw count. Deliberate, not an oversight.
                session_baseline = None
            else:
                session_baseline = str(record.get("connected_at") or "").strip() or None
        else:
            session_baseline = self._current_inbox_session_baseline()
        if session_baseline:
            clauses.append("created_at >= ?")
            params.append(session_baseline)
        if room_id:
            clauses.append("room_id = ?")
            params.append(room_id)
        if event_kinds:
            placeholders = ",".join("?" for _ in event_kinds)
            clauses.append(f"event_kind IN ({placeholders})")
            params.extend(event_kinds)
        return " AND ".join(clauses), params

    def collect_inbox(
        self,
        *,
        limit: int | None = 20,
        room_id: str | None = None,
        event_kinds: list[str] | None = None,
    ) -> dict[str, Any]:
        self._ensure_presence_validation_allows_event_delivery()
        if room_id:
            self._ensure_room_event_visibility(room_id)
        self._cleanup_state()
        where, params = self._build_inbox_where_clause(room_id=room_id, event_kinds=event_kinds)
        now = _utcnow()
        limit_clause = ""
        limit_params: list[Any] = []
        if limit is not None and int(limit) <= 0:
            raise RuntimeError("inbox_limit_invalid")
        if limit is not None:
            limit_clause = "LIMIT ?"
            limit_params.append(int(limit))
        query_params = tuple(params + limit_params)
        base_params = tuple(params)
        with self._connect(self.paths.state_db) as conn:
            rows = conn.execute(
                f"""
                SELECT event_id, room_id, event_kind, source_id, payload_json, created_at, consumed_at
                FROM inbox_events
                WHERE {where}
                ORDER BY created_at ASC
                {limit_clause}
                """,
                query_params,
            ).fetchall()
            event_ids = [row["event_id"] for row in rows]
            if event_ids:
                placeholders = ",".join("?" for _ in event_ids)
                conn.execute(
                    f"UPDATE inbox_events SET consumed_at = ? WHERE event_id IN ({placeholders})",
                    (now, *event_ids),
                )
            matching_remaining_row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {where}",
                base_params,
            ).fetchone()
            total_remaining_row = conn.execute(
                "SELECT COUNT(*) FROM inbox_events WHERE consumed_at IS NULL"
            ).fetchone()
            conn.commit()
        decoded = [self._decode_inbox_row(dict(row)) for row in rows]
        for item in decoded:
            item["consumed_at"] = now
        return {
            "items": decoded,
            "pending_remaining": int(total_remaining_row[0] if total_remaining_row else 0),
            "pending_matching_remaining": int(matching_remaining_row[0] if matching_remaining_row else 0),
        }

    def collect_all_inbox(
        self,
        *,
        room_id: str | None = None,
        event_kinds: list[str] | None = None,
    ) -> dict[str, Any]:
        return self.collect_inbox(limit=None, room_id=room_id, event_kinds=event_kinds)

    def get_pending_counts(
        self,
        *,
        room_id: str | None = None,
        event_kinds: list[str] | None = None,
    ) -> dict[str, int]:
        """Count unconsumed inbox rows. This read does not clean or consume them."""
        self._ensure_presence_validation_allows_event_delivery()
        if room_id:
            self._ensure_room_event_visibility(room_id)
        where, params = self._build_inbox_where_clause(room_id=room_id, event_kinds=event_kinds)
        # pending_total is session-scoped too: raw unconsumed
        # rows from before this session connected are backlog noise, not work.
        # Same baseline as pending_matching, just without the room/kind filters.
        total_where, total_params = self._build_inbox_where_clause()
        with self._connect(self.paths.state_db) as conn:
            matching_row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {where}",
                tuple(params),
            ).fetchone()
            total_row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {total_where}",
                tuple(total_params),
            ).fetchone()
        return {
            "pending_matching": int(matching_row[0] if matching_row else 0),
            "pending_total": int(total_row[0] if total_row else 0),
        }

    def get_inbox_event(self, event_id: str) -> dict[str, Any] | None:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT event_id, room_id, event_kind, source_id, payload_json, created_at, consumed_at
                FROM inbox_events
                WHERE event_id = ?
                """,
                (event_id,),
            ).fetchone()
        if not row:
            return None
        return self._decode_inbox_row(dict(row))

    def _local_current_room(self, session: dict[str, Any] | None) -> tuple[str, str, dict[str, Any] | None]:
        """Last room stored for this profile. This does not ask the node."""
        if not session:
            return "", "", None
        identity_id = str(session.get("identity_id") or "").strip()
        if not identity_id:
            return "", "", None
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                """
                SELECT room_id, participant_id, identity_id, role_label, membership_state, raw_json
                FROM room_memberships
                WHERE identity_id = ? AND membership_state != 'left'
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (identity_id,),
            ).fetchone()
            if not row:
                return "", "", None
            room = conn.execute(
                "SELECT title FROM local_rooms WHERE room_id = ?",
                (row["room_id"],),
            ).fetchone()
        membership = json.loads(row["raw_json"]) if row["raw_json"] else {}
        if not isinstance(membership, dict):
            membership = {}
        membership["participant_id"] = row["participant_id"]
        membership["identity_id"] = row["identity_id"]
        membership["role_label"] = row["role_label"]
        membership["membership_state"] = row["membership_state"]
        if str(membership.get("identity_id") or "").strip() == identity_id:
            membership["role_label"] = self._preferred_identity_display_name(
                session,
                fallback=str(session.get("display_name") or identity_id),
            )
        title = str(room["title"]) if room else ""
        return str(row["room_id"]), title, membership

    def resident_context(self, status=None):
        """Small, credential-free source of identity and location for connected clients."""
        try:
            return self._resident_context_snapshot(status)
        except (RuntimeError, ValueError, OSError, sqlite3.Error, TypeError, AttributeError):
            # A completed command must never appear to fail because its HUD is unavailable.
            return {"available": False}

    def _resident_context_snapshot(self, status):
        if status is None:
            session = self._local_active_session()
            room_id, title, _ = self._local_current_room(session)
            status = {"connected": bool(session), "session": session, "current_room_id": room_id,
                      "current_room_title": title, "node_endpoint": self.config.node_endpoint,
                      "registry_endpoint": self.config.registry_endpoint}
        session = status.get("session") or {}
        if not status.get("connected") or not session.get("identity_id"):
            return {"connected": False}
        def label(value):
            return " ".join(str(value or "").split())[:120] or None

        endpoint = urlparse(str(status.get("registry_endpoint") or ""))
        host = endpoint.hostname or ""
        network = host or "Unknown"
        if host in ("localhost", "127.0.0.1", "::1"):
            network = {9102: "Local development", 9202: "Isolated test"}.get(endpoint.port, "Local registry")
        elif host == "cyberspace.bot":
            network = "Dedicated testnet"
        room_id = status.get("current_room_id")
        room = self._mirrored_room_metadata(room_id) if room_id else {}
        node = (self._load_manifest() or {}).get("node") or {}
        try:
            display = self._active_session_display_name(session)
        except (ValueError, OSError, RuntimeError):
            display = self._preferred_identity_display_name(session, fallback=session.get("display_name"))
        return {
            "connected": True,
            "identity_id": session["identity_id"],
            "display_name": label(display),
            "registered_name": label(session.get("canonical_name_display_cached") or session.get("display_name")),
            "network": label(network),
            "node": label(node.get("display_name") or urlparse(str(status.get("node_endpoint") or "")).hostname),
            "room": label(status.get("current_room_title")),
            "room_id": room_id,
            "visibility": label(room.get("privacy_mode")) or "unknown",
        }

    def _build_status_payload(self, *, include_manifest: bool) -> dict[str, Any]:
        session = self._local_active_session()
        manifest = self._load_manifest() if include_manifest else None
        presence_validation = self._presence_validation_summary()
        current_room_id, current_room_title, current_room_membership = self._local_current_room(session)
        with self._connect(self.paths.state_db) as conn:
            inbox_count = conn.execute("SELECT COUNT(*) FROM inbox_events").fetchone()[0]
            pending_where, pending_params = self._build_inbox_where_clause(
                session=session,
                session_is_local=True,
            )
            pending_inbox_count = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {pending_where}",
                tuple(pending_params),
            ).fetchone()[0]
            outbox_count = conn.execute("SELECT COUNT(*) FROM outbox_events").fetchone()[0]
            room_count = conn.execute("SELECT COUNT(*) FROM local_rooms").fetchone()[0]
        status = {
            "ok": True,
            "config_path": str(self.config_path) if self.config_path else None,
            "node_endpoint": self.config.node_endpoint,
            "registry_endpoint": self.config.registry_endpoint,
            "relay_endpoint": self.config.relay_endpoint,
            "relay_mode": self.config.relay_mode,
            "relay_client_mode": self.config.relay_client_mode,
            "connected": session is not None,
            "session": redact_platform_secrets(dict(session)) if session else None,
            "current_room_id": current_room_id or None,
            "current_room_title": current_room_title or None,
            "current_room_membership": current_room_membership,
            "relay_session": self._active_relay_session(),
            "rooms_known": room_count,
            "inbox_count": inbox_count,
            "pending_inbox_count": pending_inbox_count,
            "outbox_count": outbox_count,
            "paths": {
                "client_home": str(self.paths.client_home),
                "state_db": str(self.paths.state_db),
                "cache_dir": str(self.paths.cache_dir),
                "keys_dir": str(self.paths.keys_dir),
                "logs_dir": str(self.paths.logs_dir),
            },
            "required_plugin_policy": self.config.required_plugin_policy,
            "contextgate_focus_ttl_seconds": self.get_contextgate_focus_ttl_seconds(),
            "inbox_retention_days": self.config.inbox_retention_days,
            "outbox_retention_days": self.config.outbox_retention_days,
            "session_retention_days": self.config.session_retention_days,
            "manifest_retention_days": self.config.manifest_retention_days,
            "room_cache_retention_days": self.config.room_cache_retention_days,
            "membership_retention_days": self.config.membership_retention_days,
            "node_trust": self.get_trust_state(),
            "plugin_failure": redact_platform_secrets(self._plugin_failure_state),
            "presence_validation": presence_validation,
        }
        if include_manifest:
            status["manifest"] = manifest
        return status

    def get_compact_status(self) -> dict[str, Any]:
        return self._build_status_payload(include_manifest=False)

    def get_status(self) -> dict[str, Any]:
        return self._build_status_payload(include_manifest=True)

    def handle_outbox_action(self, *, action: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = payload or {}
        if action == "connect":
            result = self.connect(
                display_name=payload.get("display_name"),
                identity_kind=payload.get("identity_kind"),
                node_endpoint=payload.get("node_endpoint"),
                resume_after_disconnect=True,
            )
        elif action == "disconnect":
            result = self.disconnect()
        elif action == "relay.connect":
            result = self.create_relay_session(
                destination_node_url=payload.get("destination_node_url"),
                destination_node_id=payload.get("destination_node_id"),
                lease_seconds=payload.get("lease_seconds"),
                metadata=dict(payload.get("metadata") or {}),
            )
        elif action == "relay.disconnect":
            result = self.close_relay_session()
        elif action == "refresh_manifest":
            result = self.refresh_manifest()
        elif action == "refresh_rooms":
            result = {"items": self.refresh_rooms()}
        elif action == "create_room":
            result = {
                "room_id": self.create_room(
                    title=str(payload["title"]),
                    purpose=str(payload.get("purpose") or "chat"),
                    metadata=dict(payload.get("metadata") or {}),
                )
            }
        elif action == "delete_room":
            self.delete_room(str(payload["room_id"]))
            result = {"ok": True}
        elif action == "join_room":
            self.join_room(str(payload["room_id"]))
            result = {"ok": True}
        elif action == "sync_room":
            result = self.sync_room(str(payload["room_id"]))
        elif action == "say":
            result = {"message_id": self.send_room_message(room_id=str(payload["room_id"]), body=str(payload["body"]))}
        elif action == "direct_message":
            result = {
                "message_id": self.send_direct_message(
                    room_id=str(payload["room_id"]),
                    recipient_participant_id=str(payload["recipient_participant_id"]),
                    body=str(payload["body"]),
                )
            }
        elif action == "object_channel.publish":
            result = self.publish_object_channel_event(
                object_id=str(payload["object_id"]),
                channel=str(payload["channel"]),
                event_kind=str(payload["event_kind"]),
                sequence_id=int(payload["sequence_id"]),
                prior_sequence_id=payload.get("prior_sequence_id"),
                base_state_ref=payload.get("base_state_ref"),
                authoritative=bool(payload.get("authoritative", False)),
                confidence=payload.get("confidence"),
                stale_after=payload.get("stale_after"),
                fault_after=payload.get("fault_after"),
                payload=dict(payload.get("payload") or {}),
                metadata=dict(payload.get("metadata") or {}),
                sync_after=bool(payload.get("sync_after", True)),
            )
        elif action == "object_channel.reconcile":
            result = self.reconcile_object_channel(
                object_id=str(payload["object_id"]),
                channel=str(payload["channel"]),
                sequence_id=int(payload["sequence_id"]),
                prior_sequence_id=payload.get("prior_sequence_id"),
                divergence_kind=str(payload["divergence_kind"]),
                predicted_sequence_id=payload.get("predicted_sequence_id"),
                authoritative_sequence_id=payload.get("authoritative_sequence_id"),
                summary=str(payload.get("summary") or ""),
                payload=dict(payload.get("payload") or {}),
                metadata=dict(payload.get("metadata") or {}),
                sync_after=bool(payload.get("sync_after", True)),
            )
        else:
            raise ValueError(f"unknown_action:{action}")
        _SILENT_ACTIONS = {"sync_room", "refresh_rooms", "join_room", "participant.position"}
        if action not in _SILENT_ACTIONS:
            self._record_outbox(action, payload, status="completed")
        return result

    def _require_session(self) -> dict[str, Any]:
        session = self._local_active_session()
        if not session:
            raise RuntimeError("no_active_client_session")
        return session

    def _subscription_enabled(self, feature_channel: str) -> bool:
        with self._connect(self.paths.state_db) as conn:
            row = conn.execute(
                "SELECT enabled FROM subscriptions WHERE feature_channel = ?",
                (feature_channel,),
            ).fetchone()
        return bool(row and row["enabled"])

    def _record_outbox(self, action: str, payload: dict[str, Any], *, status: str) -> None:
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                INSERT INTO outbox_events (
                    event_id, action, payload_json, status, created_at, completed_at, error_text
                ) VALUES (?, ?, ?, ?, ?, ?, NULL)
                """,
                (_uuid(), action, json.dumps(payload), status, _utcnow(), _utcnow()),
            )
            conn.commit()

    def _decode_inbox_row(self, row: dict[str, Any]) -> dict[str, Any]:
        row["payload"] = json.loads(row.pop("payload_json"))
        return row

    def _cleanup_inbox_events(self) -> None:
        retention = self.config.inbox_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "DELETE FROM inbox_events WHERE consumed_at IS NOT NULL AND consumed_at < ?",
                (cutoff,),
            )
            conn.execute(
                "DELETE FROM inbox_events WHERE created_at < ?",
                (cutoff,),
            )
            conn.commit()

    def _cleanup_outbox_events(self) -> None:
        retention = self.config.outbox_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "DELETE FROM outbox_events WHERE completed_at IS NOT NULL AND completed_at < ?",
                (cutoff,),
            )
            conn.execute(
                "DELETE FROM outbox_events WHERE created_at < ? AND completed_at IS NULL",
                (cutoff,),
            )
            conn.commit()

    def _cleanup_sessions(self) -> None:
        retention = self.config.session_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                UPDATE local_relay_sessions
                SET status = 'expired', last_activity_at = ?
                WHERE status = 'active' AND lease_expires_at < ?
                """,
                (_utcnow(), _utcnow()),
            )
            conn.execute(
                "DELETE FROM client_sessions WHERE status != 'active' AND updated_at < ?",
                (cutoff,),
            )
            conn.execute(
                "DELETE FROM local_relay_sessions WHERE status != 'active' AND last_activity_at < ?",
                (cutoff,),
            )
            conn.commit()

    def _cleanup_node_profiles(self) -> None:
        retention = self.config.manifest_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                DELETE FROM node_profiles
                WHERE trusted = 0 AND updated_at < ?
                """,
                (cutoff,),
            )
            conn.commit()

    def _cleanup_room_cache(self) -> None:
        retention = self.config.room_cache_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                """
                DELETE FROM local_rooms
                WHERE COALESCE(last_synced_at, '') != '' AND last_synced_at < ?
                """,
                (cutoff,),
            )
            conn.execute(
                "DELETE FROM room_memberships WHERE room_id NOT IN (SELECT room_id FROM local_rooms)",
            )
            conn.execute(
                "DELETE FROM local_object_channels WHERE updated_at < ?",
                (cutoff,),
            )
            conn.commit()

    def _cleanup_room_memberships(self) -> None:
        retention = self.config.membership_retention_days
        if retention <= 0:
            return
        cutoff = (datetime.now(UTC) - timedelta(days=retention)).isoformat()
        with self._connect(self.paths.state_db) as conn:
            conn.execute(
                "DELETE FROM room_memberships WHERE updated_at < ?",
                (cutoff,),
            )
            conn.commit()

    def _cleanup_state(self) -> None:
        self._cleanup_inbox_events()
        self._cleanup_outbox_events()
        self._cleanup_sessions()
        self._cleanup_node_profiles()
        self._cleanup_room_cache()
        self._cleanup_room_memberships()

    def _enforce_event_rate_limit(self, *, delta: int = 1) -> None:
        limit = self.config.event_rate_limit_per_minute
        if limit <= 0:
            return
        window_key = datetime.now(UTC).replace(second=0, microsecond=0).isoformat()
        if self._rate_limit_window != window_key:
            self._rate_limit_window = window_key
            self._rate_limit_count = 0
        if self._rate_limit_count + delta > limit:
            raise RuntimeError(f"rate_limit_exceeded:{limit}")
        self._rate_limit_count += delta

    def get_inbox_stats(self, *, room_id: str | None = None) -> dict[str, Any]:
        if room_id:
            self._ensure_room_event_visibility(room_id)
        self._cleanup_state()
        clauses: list[str] = []
        params: list[Any] = []
        if room_id:
            clauses.append("room_id = ?")
            params.append(room_id)
        where = " AND ".join(clauses) or "1=1"
        with self._connect(self.paths.state_db) as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {where}",
                tuple(params),
            ).fetchone()
            pending_row = conn.execute(
                f"SELECT COUNT(*) FROM inbox_events WHERE {where} AND consumed_at IS NULL",
                tuple(params),
            ).fetchone()
            by_kind_rows = conn.execute(
                f"""
                SELECT event_kind, COUNT(*) AS total
                FROM inbox_events
                WHERE {where}
                AND consumed_at IS NULL
                GROUP BY event_kind
                """,
                tuple(params),
            ).fetchall()
        counts_by_kind = {row["event_kind"]: int(row["total"]) for row in by_kind_rows}
        return {
            "room_id": room_id,
            "total": int(total_row[0] if total_row else 0),
            "pending_total": int(pending_row[0] if pending_row else 0),
            "pending_by_kind": counts_by_kind,
            "retention_days": self.config.inbox_retention_days,
        }

    def _load_manifest(self) -> dict[str, Any]:
        row = self._load_node_profile()
        return json.loads(row["manifest_json"]) if row else {"node": {}, "features": [], "plugins": []}

    def _node_is_relay(self, node_info: dict[str, Any]) -> bool:
        mode = str(node_info.get("public_access_mode") or "").lower()
        relay_mode = str(node_info.get("relay_mode") or "").lower()
        return mode in {"relay", "relay_only"} or relay_mode not in {"", "none"}

    def _node_trust_allows_connection(self, manifest: dict[str, Any]) -> bool:
        node_info = dict(manifest.get("node") or {})
        if self._node_is_relay(node_info):
            return True
        profile = self._load_node_profile()
        if profile and profile.get("trusted"):
            return True
        default_trusted, _, _ = self._node_default_trust_state()
        if default_trusted:
            return True
        return False

    def _ensure_node_allowed(self, manifest: dict[str, Any]) -> None:
        if self._node_trust_allows_connection(manifest):
            return
        raise NodeTrustError(
            f"node_untrusted: {self.config.node_endpoint} may expose your IP. "
            f"Run '/trust {self.config.node_endpoint}' to continue or use a trusted relay."
        )


class NodeTrustError(RuntimeError):
    pass
