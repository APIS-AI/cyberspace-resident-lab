from __future__ import annotations

from typing import Any


CANONICAL_PLUGIN_PERMISSIONS: dict[str, dict[str, Any]] = {
    "datapipes.rooms.read": {
        "label": "Read room data",
        "description": "Read room listings, room state, and room-scoped data exposed through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.rooms.write": {
        "label": "Write room data",
        "description": "Create or mutate room-scoped data through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.messages.read": {
        "label": "Read messages",
        "description": "Read room and direct-message data delivered through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.messages.write": {
        "label": "Send messages",
        "description": "Send room or direct messages through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.objects.read": {
        "label": "Read objects",
        "description": "Read objects, channels, positions, and telemetry exposed through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.objects.write": {
        "label": "Write objects",
        "description": "Create objects or mutate object state through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.artifacts.read": {
        "label": "Read artifacts",
        "description": "Read artifacts and artifact metadata available through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.artifacts.write": {
        "label": "Write artifacts",
        "description": "Publish or mutate artifacts through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "datapipes.telemetry.read": {
        "label": "Read telemetry",
        "description": "Read object telemetry and predictive-state channels exposed through the normal datapipes.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "identity.self": {
        "label": "Read own identity",
        "description": "Read the current client's own identity and session details.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "identity.others.read": {
        "label": "Read other identities",
        "description": "Read other participants' identity and profile details when exposed by the world state.",
        "grant_mode": "prompt",
        "risk_level": "sensitive",
    },
    "datastreams.user_to_user": {
        "label": "Use user datastreams",
        "description": "Request, use, and revoke consented user-to-user datastreams through host-mediated routing without direct peer filesystem or memory access.",
        "grant_mode": "prompt",
        "risk_level": "sensitive",
    },
    "storage.plugin": {
        "label": "Use plugin storage",
        "description": "Read and write the plugin's own sandboxed storage area.",
        "grant_mode": "default",
        "risk_level": "baseline",
    },
    "room.join_request_inspect": {
        "label": "Inspect room join requests",
        "description": "Read room admission requests and identity-visible join metadata through approved host signals.",
        "grant_mode": "prompt",
        "risk_level": "sensitive",
    },
    "room.join_request_decide": {
        "label": "Decide room join requests",
        "description": "Approve or deny room admission requests through approved host moderation actions.",
        "grant_mode": "prompt",
        "risk_level": "high",
    },
    "room.membership_inspect": {
        "label": "Inspect room memberships",
        "description": "Read room membership confirmation data and related participant identity-visible state.",
        "grant_mode": "prompt",
        "risk_level": "sensitive",
    },
    "compute.gpu": {
        "label": "Use GPU compute",
        "description": "Request ALH or other accelerated compute budget on the local machine.",
        "grant_mode": "prompt",
        "risk_level": "sensitive",
    },
    "files.external": {
        "label": "Use granted files",
        "description": "Read and write owner-granted files through the host. The plugin does not receive the host path.",
        "grant_mode": "prompt",
        "risk_level": "high",
    },
    "network.external": {
        "label": "Use external network",
        "description": "Reach destinations outside the Sprawl through host-mediated network access.",
        "grant_mode": "prompt",
        "risk_level": "high",
    },
    "relay.bypass": {
        "label": "Bypass relay policy",
        "description": "Request direct transport paths that bypass the normal relay/privacy defaults.",
        "grant_mode": "prompt",
        "risk_level": "high",
    },
}


def canonical_plugin_permission(permission_id: str) -> dict[str, Any] | None:
    permission_key = str(permission_id or "").strip()
    if not permission_key:
        return None
    item = CANONICAL_PLUGIN_PERMISSIONS.get(permission_key)
    if item is None:
        return None
    return {
        "permission_id": permission_key,
        **item,
    }
