"""Profile-bound local capabilities. No node or registry authorization is replaced."""
from __future__ import annotations

import argparse
import hashlib
import fcntl
import tempfile
import hmac
import json
import os
import re
from pathlib import Path
import secrets
import stat
from urllib.parse import urlsplit

from sprawl_human_accounts import HumanAccounts
from sprawl_light_client_bootstrap import load_config, resolve_paths

# Agent-first travel catalog: a resident token may use these
# the same way a human account does. requires_auth means the caller still needs a
# grant; the note and persistent fields are here so an audit sees them without
# reading the runtime. set_login_node keeps the current place by default.
RESIDENT_TRAVEL_ALLOWANCES: dict[str, dict[str, object]] = {
    "teleport": {
        "requires_auth": True,
        "note": "Traveler-initiated move to a public node, room, or landmark.",
        "persistent": "A cross-node teleport rebinds the live session; coordinates persist only through set_login_node/set_login_place.",
    },
    "set_login_node": {
        "requires_auth": True,
        "note": "Set the node the next login lands on.",
        "persistent": "Writes the login home. keep_place defaults true, so the current place is kept.",
    },
    "set_login_place": {
        "requires_auth": True,
        "note": "Set the place the next login lands in.",
        "persistent": "Writes the login home place.",
    },
}

# Explicit allowlist: newly added commands fail closed until classified.
RESIDENT_COMMANDS = frozenset("""
status cyberspace_envelope contextgate_envelope contextgate_focus contextgate_focus_card
cowork_card root_card requests_card room_messages_card participants_card identity_search_card
surname_catalog_search_card ping connect disconnect trust_state list_subscriptions
rooms_overview pending_counts join_room opening_room room_snapshot send_room_message audible chat_policy set_node_chat_limits set_parcel_chat_limits set_parcel_chat_privacy publish_sound set_status status_line set_status_enabled scene move traverse stream rezzed take copy place edit lock unlock read delete grant revoke grants inventory inventory_skeleton inventory_folder inventory_folder_create inventory_move inventory_copy_into inventory_types inventory_create inventory_edit inventory_read plugins_overview
groups_overview search_groups local_groups_policy set_local_groups_allowed create_group create_network_group delete_group delete_network_group
invite_group_member invite_network_group_member create_group_role create_network_group_role
assign_group_role assign_network_group_role unassign_group_role unassign_network_group_role
list_requests friends search_registry_identities search_registry_directory
registry_badges name_control name_holdings switch_last_name set_active_badge list_network_group_invitations accept_request decline_request
accept_group_invite decline_group_invite accept_network_group_invite decline_network_group_invite
set_subscription send_friend_request remove_friend inspect_object execute_object_action
set_participant_position go_home get_login_home set_login_node set_login_place
clear_login_home set_arrival_here dispatch_plugin_command
resident_menu resident_tools resident_register search post_ad withdraw_ad offer_teleport follow_place teleport
where look say join sync goto preview goto_object goto_participant set_home_here heartbeat stop
""".split())

# Additional commands exposed in the authenticated human browser UI; the node
# and registry remain authoritative for owner / moderator / permission checks.
HUMAN_ACCOUNT_COMMANDS = frozenset("""
create_room delete_room edit_parcel set_node_governing_group set_display_group
set_local_badge update_node_display_name
update_network_group_surname_overlay grant_registry_badge revoke_registry_badge
return_object_to_owner delete_object
set_node_trust kick_room_participant ban_room_identity set_room_policy_rule
create_object update_object_state set_object_position set_object_action_availability
publish_object_channel reconcile_object_channel
set_node_plugin_role_policy set_plugin_permission_state set_plugin_status
set_room_plugin_assignment emergency_disable_plugin
""".split())
ALIASES = {
    "subscriptions": "list_subscriptions", "requests": "list_requests",
    "say": "send_room_message", "join": "join_room", "rooms": "rooms_overview",
    "presence": "participants_card", "movement": "where",
    "participants": "participants_card", "room_participants": "participants_card",
    "subscribe": "set_subscription", "unsubscribe": "set_subscription",
    "monitor": "set_subscription", "unmonitor": "set_subscription",
    "surname_search_card": "identity_search_card", "quit": "stop", "exit": "stop",
    "set_governing_group": "set_node_governing_group",
    "set_plugin_role_policy": "set_node_plugin_role_policy",
}


def profile_id(config_path) -> str:
    """Stable id of this profile. It is not a credential."""
    return hashlib.sha256(str(Path(config_path).expanduser().resolve()).encode()).hexdigest()


class LocalAuthError(RuntimeError):
    def __init__(self, code="local_auth_required", status=403):
        super().__init__(code)
        self.status = status

    def envelope(self):
        hints = {
            "node_endpoint_required": "Enter a node address starting with http:// or https://.",
            "local_profile_mismatch": "This login can only connect as the account you signed in with.",
            "local_capability_denied": "That action is not available from this login.",
            "account_session_held": "This client is connected as someone else. Connect to take the node.",
        }
        return {"code": str(self), "hint": hints.get(str(self), "Use a valid local credential for this profile and operation."),
                "retryable": False, "next_tool": None}


def canonical(command):
    name = str(command or "").strip().lower()
    if name.startswith("cyberspace."):
        name = name[len("cyberspace.") :]
    return ALIASES.get(name, name)


class LocalAuthority:
    def __init__(self, config_path):
        self.config_path = Path(config_path).expanduser().resolve()
        try:
            config = load_config(self.config_path)
        except (OSError, ValueError):
            raise LocalAuthError("local_profile_unavailable", 401) from None
        self.home = resolve_paths(config, config_path=self.config_path).client_home
        self.path = self.home / "local_auth.json"
        # Bind to the configured profile, not request-controlled identity claims.
        self.identity = dict(config.get("client") or {})
        self.profile = profile_id(self.config_path)
        self.accounts = HumanAccounts(self.home)

    def _read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd) as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError()
                data = json.load(handle)
            if data["profile"] != self.profile or not isinstance(data["credentials"], list) or not all(isinstance(item, dict) for item in data["credentials"]):
                raise ValueError()
            for item in data["credentials"]:
                if not isinstance(item, dict) or not isinstance(item.get("digest"), str) or len(item["digest"]) != 64 or any(c not in "0123456789abcdef" for c in item["digest"]):
                    raise ValueError()
                if not isinstance(item.get("operations"), list) or not all(
                    isinstance(op, str) for op in item["operations"]
                ):
                    raise ValueError()
            return data
        except (OSError, ValueError, KeyError, TypeError):
            raise LocalAuthError("local_auth_unavailable", 401) from None

    def ensure_browser_session(self):
        """Process-local resident grant for a loopback page. The raw token stays in this process."""
        token = getattr(self, "_browser_token", None)
        if token:
            return token
        token = secrets.token_urlsafe(32)
        self._browser_token = token
        self._browser_digest = hashlib.sha256(token.encode()).hexdigest()
        return token

    def authenticate(self, token):
        if not isinstance(token, str) or not token or len(token) > 4096:
            raise LocalAuthError(status=401)
        digest = hashlib.sha256(token.encode()).hexdigest()
        browser_digest = getattr(self, "_browser_digest", None)
        if browser_digest and hmac.compare_digest(browser_digest, digest):
            return {"digest": browser_digest, "resident": True, "operations": [], "revoked": False}
        account = self.accounts.account_for_token(token)
        if account is not None:
            return {
                "human_account": True,
                "canonical_name": account["canonical_name"],
                "account_id": account["account_id"],
                "resident": True,
                "operations": [],
            }
        for item in self._read()["credentials"]:
            if hmac.compare_digest(str(item.get("digest", "")), digest) and not item.get("revoked", False):
                return item
        raise LocalAuthError("local_auth_invalid", 401)

    def _authorize_human(self, grant, command, payload):
        data = dict(payload or {})
        name = canonical(command)
        if name == "connect":
            endpoint = str(data.get("node_endpoint") or "").strip()
            parts = urlsplit(endpoint)
            if endpoint and (
                len(endpoint) > 300
                or parts.scheme not in {"http", "https"}
                or not parts.hostname
                or parts.username
                or parts.password
            ):
                raise LocalAuthError("node_endpoint_required", 400)
            display = str(data.get("display_name") or "").strip()
            if display and display != grant["canonical_name"]:
                raise LocalAuthError("local_profile_mismatch")
            kind = str(data.get("identity_kind") or "").strip()
            if kind and kind != "human":
                raise LocalAuthError("local_profile_mismatch")
            if data.get("recovery_phrase"):
                raise LocalAuthError("local_profile_override_denied")
            passphrase = data.get("passphrase")
            if passphrase is not None and (not isinstance(passphrase, str) or len(passphrase) > 512):
                raise LocalAuthError("local_invalid_request", 400)
            return
        if name in RESIDENT_COMMANDS or name in HUMAN_ACCOUNT_COMMANDS:
            return
        raise LocalAuthError("local_capability_denied")

    def authorize(self, token, command, payload=None):
        grant = self.authenticate(token)
        data = dict(payload or {})
        name = canonical(command)
        # ContextGate's scope selects a focus domain; it never supplies a grant.
        focus_scope = name == "contextgate_focus" and isinstance(data.get("scope"), str) and data.get("scope") in {
            "participants", "room_objects", "inventory_paths", "requests", "all"
        }
        if "scope" in data and not focus_scope:
            raise LocalAuthError("local_profile_override_denied")
        # These are authority claims / profile switches, not operation arguments.
        if any(key in data for key in ("scopes", "profile", "profile_id", "config_path", "client_home", "keys_dir")):
            raise LocalAuthError("local_profile_override_denied")
        name = canonical(command)
        if name in {"register_local_identity", "http:post:/local/register_identity", "http:post:/registry/register_local", "http:post:/registry/rotate_local_key"}:
            raise LocalAuthError("local_profile_override_denied")
        # Teleport (and set_login_node/set_login_place) stay open to resident tokens on
        # purpose - the catalog entry with requires_auth and the persistent
        # landing-place caveat is RESIDENT_TRAVEL_ALLOWANCES, not just this comment.
        # connect is the exception below - it may not override the profile's own key
        # material or node endpoint.
        if name == "teleport":
            raw_ep = (
                data.get("node_endpoint")
                or data.get("endpoint")
                or ((data.get("landmark") or {}).get("node_endpoint") if isinstance(data.get("landmark"), dict) else None)
                or ((data.get("landmark") or {}).get("endpoint") if isinstance(data.get("landmark"), dict) else None)
            )
            endpoint = str(raw_ep or "").strip()
            if endpoint:
                parts = urlsplit(endpoint)
                if (
                    len(endpoint) > 300
                    or parts.scheme.lower() not in {"http", "https", "ws", "wss"}
                    or not parts.hostname
                    or parts.username
                    or parts.password
                ):
                    raise LocalAuthError("node_endpoint_required", 400)
        if grant.get("human_account") is True:
            self._authorize_human(grant, name, data)
            return
        if name == "connect":
            for key in ("display_name", "identity_kind"):
                expected = self.identity.get(key)
                if data.get(key) and data[key] != expected:
                    raise LocalAuthError("local_profile_mismatch")
            if data.get("passphrase") or data.get("recovery_phrase") or data.get("node_endpoint"):
                raise LocalAuthError("local_profile_override_denied")
        allowed = grant.get("operations", [])
        if name in RESIDENT_COMMANDS and grant.get("resident") is True:
            return
        if name not in allowed:
            raise LocalAuthError("local_capability_denied")

    def _update_credentials(self, *, initial=False, resident=False, operations=(), revoke=None):
        """Operator-only, locked atomic updates; requests reread grants for revocation."""
        self.home.mkdir(parents=True, exist_ok=True)
        lock = os.open(self.home / "local_auth.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        temporary = None
        try:
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise LocalAuthError("local_auth_unavailable")
            fcntl.flock(lock, fcntl.LOCK_EX)
            if initial:
                if self.path.exists() or self.path.is_symlink():
                    raise LocalAuthError("local_auth_already_exists")
                data = {"profile": self.profile, "credentials": []}
            else:
                data = self._read()
            token = None
            if revoke is not None:
                found = False
                for grant in data["credentials"]:
                    if grant.get("digest") == revoke:
                        grant["revoked"] = True
                        found = True
                if not found:
                    raise LocalAuthError("local_credential_not_found")
            else:
                token = secrets.token_urlsafe(32)
                data["credentials"].append({
                    "digest": hashlib.sha256(token.encode()).hexdigest(),
                    "resident": resident,
                    "operations": sorted({canonical(op) for op in operations}),
                })
            fd, temporary = tempfile.mkstemp(prefix=".local_auth-", dir=self.home)
            with os.fdopen(fd, "w") as handle:
                json.dump(data, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            temporary = None
            directory = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            return token
        finally:
            if temporary is not None:
                os.unlink(temporary)
            os.close(lock)

    def provision(self, *, resident=True, operations=()):
        return self._update_credentials(initial=True, resident=resident, operations=operations)

    def issue(self, *, resident=False, operations=()):
        return self._update_credentials(resident=resident, operations=operations)

    def revoke(self, digest):
        self._update_credentials(revoke=digest)



def client_token():
    token = os.environ.get("SPRAWL_LOCAL_TOKEN", "")
    if not token:
        raise LocalAuthError(status=401)
    return token


HUMAN_COOKIE = "sprawl_human_session"
BROWSER_COOKIE = "sprawl_browser_session"


def _browser_origin(request):
    hosts = request.headers.getlist("host")
    if len(hosts) != 1:
        return None
    authority = hosts[0].lower()
    if not re.fullmatch(r"(?:[a-z0-9.-]+|\[[0-9a-f:]+\])(?::[0-9]{1,5})?", authority):
        return None
    try:
        origin = urlsplit(request.scope["scheme"] + "://" + authority)
        port = origin.port
    except ValueError:
        return None
    if not origin.hostname or port == 0 or origin.scheme not in {"http", "https"}:
        return None
    return origin


def _loopback(request) -> bool:
    peer = getattr(request.client, "host", None)
    origin = _browser_origin(request)
    return (peer in {"127.0.0.1", "::1"} and origin is not None
            and origin.hostname in {"127.0.0.1", "::1", "localhost"})


def _same_browser_origin(request):
    origins = request.headers.getlist("origin")
    if request.headers.get("sec-fetch-site") == "cross-site":
        return False
    if not origins:
        # Non-browser clients may omit Origin. Modern browser writes include it.
        return request.headers.get("sec-fetch-site") in {None, "same-origin", "none"}
    origin = _browser_origin(request)
    return len(origins) == 1 and origin is not None and origins[0].lower() == origin.geturl()


_PUBLIC_PAGES = {
    "/",
    "/v3",
    "/v3/",
    "/v2",
    "/v2/",
    "/app.js",
    "/style.css",
    "/account/session",
    "/classic",
    "/classic/",
}


def _public_browser_page(path: str) -> bool:
    if path in _PUBLIC_PAGES:
        return True
    if not (path.startswith("/desk/") or path.startswith("/v2/")):
        return False
    parts = path.split("/")
    return ".." not in parts and "." not in parts


_SESSION_HELD_SAFE = frozenset({"status", "ping", "connect", "disconnect"})


def _presented_token(request, authority, *, browser: bool) -> str:
    """A bearer token wins. A human login wins over the loopback gate cookie."""
    header = request.headers.get("authorization", "")
    if header.startswith("Bearer "):
        return header[7:]
    if not browser:
        return ""
    human = request.cookies.get(HUMAN_COOKIE, "")
    gate = request.cookies.get(BROWSER_COOKIE, "") if _loopback(request) else ""
    if human:
        try:
            grant = authority.authenticate(human)
        except LocalAuthError:
            grant = None
        if isinstance(grant, dict) and grant.get("human_account") is True:
            return human
    return gate or human


def _account_session_held(app, grant, operation) -> bool:
    """A human account does not act through another person's live connection."""
    checker = getattr(getattr(app, "state", None), "account_session_held", None)
    if not callable(checker):
        return False
    if not isinstance(grant, dict) or grant.get("human_account") is not True:
        return False
    if canonical(operation) in _SESSION_HELD_SAFE:
        return False
    try:
        return bool(checker(grant))
    except Exception:
        return True


def install_http_auth(app, config_path, *, browser=False):
    """Protect every local route by default, including future alternate routes."""
    from starlette.responses import JSONResponse
    from starlette.routing import Match

    authority = LocalAuthority(config_path)
    app.state.local_authority = authority
    app.state.human_accounts = authority.accounts

    @app.middleware("http")
    async def local_auth(request, call_next):
        if (browser and request.method not in {"GET", "HEAD", "OPTIONS"}
                and not _same_browser_origin(request)):
            return JSONResponse({"detail": {"code": "browser_origin_denied"}}, status_code=403)
        path = request.url.path
        if request.method == "GET" and path == "/health":
            return JSONResponse({
                "ok": True,
                "service": "sprawl-light-client" if browser else "sprawl-agent-client",
                "profile_id": authority.profile,
            })
        if browser and request.method == "GET" and path in {"/", "/v2", "/v2/", "/v3", "/v3/"} and _loopback(request):
            response = await call_next(request)
            existing = request.cookies.get(BROWSER_COOKIE, "")
            try:
                authority.authenticate(existing)
            except LocalAuthError:
                response.set_cookie(
                    BROWSER_COOKIE,
                    authority.ensure_browser_session(),
                    httponly=True,
                    samesite="lax",
                    path="/",
                )
            return response
        if browser and request.method == "GET" and _public_browser_page(path):
            return await call_next(request)
        # Create asks for this list before a login exists. A browser cookie is not a grant for it.
        if browser and request.method == "GET" and path == "/registry/surnames/available":
            return await call_next(request)
        # Saved logins are local inventory (canonical names + Solana addresses): loopback
        # callers only, the same perimeter as the desk page itself.
        if browser and request.method == "GET" and path == "/account/wallet/saved" and _loopback(request):
            return await call_next(request)
        if browser and request.method == "POST" and path in {
                "/account/register",
                "/account/login",
                "/account/logout",
                "/account/wallet/create",
                "/account/wallet/login",
                "/account/wallet/saved/login",
                "/account/wallet/export",
                "/account/wallet/import",
                "/account/wallet/protect",
                "/account/wallet/browser/start",
                "/account/wallet/browser/finish",
            }:
            return await call_next(request)
        try:
            token = _presented_token(request, authority, browser=browser)
            grant = authority.authenticate(token)
            request.state.human_account = grant if grant.get("human_account") is True else None
            data = {}
            multipart_upload = (
                browser and request.method == "POST"
                and (path == "/profile/portrait" or (
                    path.startswith("/nodes/") and path.endswith("/profile/portrait")
                ))
                and request.headers.get("content-type", "").lower().startswith("multipart/form-data")
            )
            if not multipart_upload and request.method in {"POST", "PUT", "PATCH", "DELETE"} and await request.body():
                try:
                    data = await request.json()
                except ValueError:
                    raise LocalAuthError("local_invalid_request", 400) from None
                if not isinstance(data, dict):
                    raise LocalAuthError("local_invalid_request", 400)
            held_operation = None
            if path == "/agent/command":
                if set(data) - {"command", "payload"}:
                    raise LocalAuthError("local_invalid_request", 400)
                payload = data.get("payload", {})
                if not isinstance(payload, dict):
                    raise LocalAuthError("local_invalid_request", 400)
                held_operation = data.get("command")
                authority.authorize(token, held_operation, payload)
            elif browser and path == "/outbox":
                if set(data) - {"action", "payload"} or not isinstance(data.get("payload", {}), dict):
                    raise LocalAuthError("local_invalid_request", 400)
                held_operation = {
                    "connect": "connect", "disconnect": "disconnect",
                    "relay.connect": "http:post:/relay/session",
                    "relay.disconnect": "http:post:/relay/session/close",
                    "refresh_manifest": "refresh_manifest", "refresh_rooms": "rooms_overview",
                    "create_room": "create_room", "delete_room": "delete_room",
                    "join_room": "join_room", "sync_room": "sync", "say": "send_room_message",
                    "object_channel.publish": "publish_object_channel",
                    "object_channel.reconcile": "reconcile_object_channel",
                }.get(str(data.get("action", "")))
                if held_operation is None:
                    raise LocalAuthError("local_capability_denied")
                authority.authorize(token, held_operation, data.get("payload", {}))
            elif path == "/connect":
                held_operation = "connect"
                authority.authorize(token, held_operation, data)
            elif not browser:
                operation = {"/": "status", "/status": "status", "/cyberspace/envelope": "cyberspace_envelope",
                             "/contextgate/envelope": "contextgate_envelope", "/contextgate/capture": "contextgate_envelope"}.get(path)
                held_operation = operation or "unclassified_route"
                authority.authorize(token, held_operation, data)
            else:
                # Non-command browser routes require their own explicit capability.
                # A broad HTTP grant must not become a profile-switch capability.
                template = path
                for route in app.routes:
                    if route.matches(request.scope)[0] == Match.FULL:
                        template = route.path
                        break
                resident_routes = {
                    ("GET", "/status"): "status", ("GET", "/ping"): "ping",
                    ("GET", "/rooms"): "rooms_overview",
                    ("GET", "/subscriptions"): "list_subscriptions",
                    ("POST", "/subscriptions"): "set_subscription",
                    ("GET", "/requests"): "list_requests",
                    ("POST", "/requests/{request_id}/accept"): "accept_request",
                    ("POST", "/requests/{request_id}/decline"): "decline_request",
                    ("GET", "/rooms/{room_id}/messages"): "room_messages_card",
                    ("GET", "/rooms/{room_id}/participants"): "participants_card",
                    ("GET", "/participant/location"): "where",
                    ("GET", "/contextgate/envelope"): "contextgate_envelope",
                    ("GET", "/contextgate/capture"): "contextgate_envelope",
                    ("GET", "/cyberspace/envelope"): "cyberspace_envelope",
                    ("POST", "/participant/position"): "set_participant_position",
                    ("POST", "/participant/go_home"): "go_home",
                }
                resident_routes.update({
                    ("POST", "/rooms/{room_id}/kick"): "kick_room_participant",
                    ("POST", "/rooms/{room_id}/ban"): "ban_room_identity",
                    ("POST", "/rooms/{room_id}/policies"): "set_room_policy_rule",
                    ("POST", "/node/governance/group"): "set_node_governing_group",
                    ("POST", "/node/plugins/{plugin_id}/role_policies"): "set_node_plugin_role_policy",
                    ("POST", "/plugins/status"): "set_plugin_status",
                    ("POST", "/plugins/install"): "install_plugin_package",
                    ("POST", "/plugins/uninstall"): "uninstall_plugin",
                    ("POST", "/plugins/emergency_disable"): "emergency_disable_plugin",
                    ("POST", "/plugins/recover"): "recover_plugin",
                    ("POST", "/plugins/permissions"): "set_plugin_permission_state",
                    ("POST", "/plugins/resident/start"): "start_plugin_resident",
                    ("POST", "/plugins/resident/stop"): "stop_plugin_resident",
                    ("GET", "/plugins/{plugin_id}/resident"): "plugin_resident_status",
                    ("POST", "/rooms/{room_id}/plugin_assignments"): "set_room_plugin_assignment",
                    ("POST", "/objects/{object_id}/position"): "set_object_position",
                    ("POST", "/trust"): "set_node_trust",
                    ("POST", "/untrust"): "set_node_trust",
                })
                held_operation = resident_routes.get((request.method, template), f"http:{request.method}:{template}")
                authority.authorize(token, held_operation, data)
            if _account_session_held(app, grant, held_operation):
                raise LocalAuthError("account_session_held", 409)
        except LocalAuthError as exc:
            return JSONResponse({"detail": exc.envelope()}, status_code=exc.status)
        return await call_next(request)


def main():
    parser = argparse.ArgumentParser(description="Provision a profile's local capability (prints secret once).")
    parser.add_argument("--config", required=True)
    parser.add_argument("--operation", action="append", default=[])
    parser.add_argument("--issue", action="store_true", help="Issue a distinct scoped credential in an existing profile.")
    parser.add_argument("--resident", action="store_true", help="Include resident capabilities when issuing.")
    parser.add_argument("--revoke-id", help="Revoke a credential by its SHA-256 digest from local_auth.json.")
    args = parser.parse_args()
    authority = LocalAuthority(args.config)
    if args.revoke_id:
        authority.revoke(args.revoke_id)
    elif args.issue:
        print(authority.issue(resident=args.resident, operations=args.operation))
    else:
        print(authority.provision(operations=args.operation))


if __name__ == "__main__":
    main()
