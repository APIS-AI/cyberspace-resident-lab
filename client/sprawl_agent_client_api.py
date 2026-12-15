from __future__ import annotations

from sprawl_local_auth import install_http_auth

from pathlib import Path
from typing import Any
import json
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:
    from .sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor
except ImportError:  # pragma: no cover
    from sprawl_agent_command_executor import ResidentPathError, SprawlAgentCommandExecutor

try:
    from .sprawl_light_client_runtime import NodeTrustError, SprawlLightClientRuntime
except ImportError:  # pragma: no cover
    from sprawl_light_client_runtime import NodeTrustError, SprawlLightClientRuntime

try:
    from .sprawl_plugin_sandbox import redact_platform_secrets
except ImportError:  # pragma: no cover
    from sprawl_plugin_sandbox import redact_platform_secrets


class ConnectRequest(BaseModel):
    node_endpoint: str | None = None
    display_name: str | None = None
    identity_kind: str | None = None
    passphrase: str | None = None
    recovery_phrase: str | None = None


class AgentCommandRequest(BaseModel):
    command: str
    payload: dict[str, Any] = Field(default_factory=dict)


class StaffRemovalRequest(BaseModel):
    grant_id: str
    action: str
    parcel_id: str = ""
    room_id: str = ""
    report_id: str | None = None


DEFAULT_AGENT_FEATURE_CHANNELS = (
    "room_messages",
    "room_presence",
    "requests",
)

# Home is chat, who is here, and someone waiting. monitor means a change
# wakes the agent. identity_presentation and positions stay off until asked for.
DEFAULT_AGENT_SUBSCRIPTION_STATE = {
    "room_messages": {"enabled": True, "mode": "monitor"},
    "room_presence": {"enabled": True, "mode": "monitor"},
    "requests": {"enabled": True, "mode": "monitor"},
    "identity_presentation": {"enabled": False, "mode": "default"},
    "positions": {"enabled": False, "mode": "default"},
}


def apply_subscription_defaults_once(runtime: Any) -> None:
    """Apply the agent home channels, then leave an explicit choice alone.

    The once-marker still stops a second fill of a brand-new profile. A row
    whose source is ``user`` is a subscribe or unsubscribe and is not rewritten.
    A probe without ``ensure_agent_home_subscriptions`` keeps the old rule:
    existing rows, including an empty set, stay as they are.
    """
    try:
        getter = getattr(runtime, "get_compact_status", None)
        status = dict(getter()) if callable(getter) else dict(runtime.get_status())
    except Exception:
        return
    if not bool(status.get("connected")):
        return
    initializer = getattr(runtime, "initialize_subscription_defaults", None)
    if callable(initializer):
        initializer(DEFAULT_AGENT_SUBSCRIPTION_STATE)
    # A user unsubscribe stays off. A missing home channel, or one seeded by
    # the manifest, is turned on. The once-marker does not count as that choice.
    home = getattr(runtime, "ensure_agent_home_subscriptions", None)
    if callable(home):
        try:
            home(DEFAULT_AGENT_SUBSCRIPTION_STATE)
        except Exception:
            return
    if callable(initializer):
        return
    if getattr(runtime, "subscriptions_initialized", False) is True:
        return
    try:
        existing = list(runtime.list_subscriptions())
    except Exception:
        return
    if existing:
        try:
            runtime.subscriptions_initialized = True
        except Exception:
            pass
        return
    for feature_channel, desired in DEFAULT_AGENT_SUBSCRIPTION_STATE.items():
        try:
            runtime.set_subscription(
                feature_channel=feature_channel,
                enabled=bool(desired.get("enabled")),
                mode=str(desired.get("mode") or "default"),
            )
        except TypeError:
            runtime.set_subscription(
                feature_channel=feature_channel,
                enabled=bool(desired.get("enabled")),
            )
    try:
        runtime.subscriptions_initialized = True
    except Exception:
        pass


def _contextgate_capture_path(runtime: SprawlLightClientRuntime) -> Path:
    return runtime.paths.client_home / "ipc" / "last_contextgate_capture.json"


def _compact_runtime_status(runtime: SprawlLightClientRuntime) -> dict[str, Any]:
    getter = getattr(runtime, "get_compact_status", None)
    if callable(getter):
        return dict(getter())
    return dict(runtime.get_status())


def _local_runtime_status(runtime: SprawlLightClientRuntime) -> dict[str, Any]:
    base: dict[str, Any] = {}
    session: dict[str, Any] = {}
    local_session = getattr(runtime, "_local_active_session", None)
    active_session = getattr(runtime, "_active_session", None)
    if callable(local_session):
        session = dict(local_session() or {})
    elif callable(active_session):
        session = dict(active_session() or {})
    else:
        # Test doubles and older adapters may not expose the private local
        # session accessor. Fall back to their compact status shape.
        base = dict(runtime.get_status())
        session = dict(base.get("session") or {})
    config = getattr(runtime, "config", None)
    paths_obj = getattr(runtime, "paths", None)
    base_paths = dict(base.get("paths") or {})
    return {
        "ok": True,
        "config_path": str(getattr(runtime, "config_path", None) or base.get("config_path") or "") or None,
        "node_endpoint": (
            str(session.get("node_url") or "").strip()
            or getattr(config, "node_endpoint", None)
            or base.get("node_endpoint")
        ),
        "connected": bool(session),
        "session": redact_platform_secrets(session),
        "paths": {
            "client_home": str(getattr(paths_obj, "client_home", "") or base_paths.get("client_home") or ""),
            "state_db": str(getattr(paths_obj, "state_db", "") or base_paths.get("state_db") or ""),
            "cache_dir": str(getattr(paths_obj, "cache_dir", "") or base_paths.get("cache_dir") or ""),
            "keys_dir": str(getattr(paths_obj, "keys_dir", "") or base_paths.get("keys_dir") or ""),
            "logs_dir": str(getattr(paths_obj, "logs_dir", "") or base_paths.get("logs_dir") or ""),
        },
    }


def create_app(
    config_path: str | Path,
    *,
    runtime: SprawlLightClientRuntime | None = None,
) -> FastAPI:
    runtime = runtime or SprawlLightClientRuntime.from_config(config_path)
    command_executor = SprawlAgentCommandExecutor(runtime)
    app = FastAPI(title="Sprawl Agent Client", version="0.1.0")

    install_http_auth(app, config_path, browser=False)

    # Set when the user/webui explicitly disconnects; cleared on explicit connect.
    # The presence heartbeat loop honors this flag so it won't immediately
    # auto-reconnect a session the user just tore down.
    _user_disconnect_requested = {"value": False}

    def _sanitize_connect_error_detail(detail: str | None) -> str:
        raw = str(detail or "").strip()
        lowered = raw.lower()
        if "surname_not_in_catalog" in lowered:
            return "surname_not_in_catalog:use_surname_catalog_search"
        if "surname_not_public" in lowered:
            return "surname_not_public:use_surname_catalog_search"
        if any(
            token in lowered
            for token in (
                "reserved_first_name",
                "reserved_last_name",
                "signature_verification_not_supported",
                "invalid_challenge_signature",
                "missing_public_key",
                "missing_challenge_signature",
                "unknown_login_id",
                "login_not_usable",
                "login_expired",
            )
        ):
            return "connect_auth_failed"
        return raw or "connect_failed"

    def _translate(exc: Exception, *, sanitize_connect: bool = False) -> HTTPException:
        if isinstance(exc, NodeTrustError):
            raise exc
        if isinstance(exc, ResidentPathError):
            return HTTPException(status_code=400, detail=exc.envelope())
        detail = _sanitize_connect_error_detail(str(exc)) if sanitize_connect else str(exc)
        return HTTPException(status_code=400, detail=detail)

    def _ensure_default_subscriptions() -> None:
        apply_subscription_defaults_once(runtime)

    @app.exception_handler(NodeTrustError)
    def node_trust_exception(_request: Request, exc: NodeTrustError) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    # This heartbeat keeps the current login. The node lease stays 90 seconds.
    # It does not open a login.
    _PRESENCE_RENEW_INTERVAL = 30
    _last_presence_renew: list[float] = [0.0]
    heartbeat_stop = threading.Event()
    app.state.presence_heartbeat_stop = heartbeat_stop

    def _presence_heartbeat_loop() -> None:
        """Background thread: keeps registry presence and node session alive independent of client calls."""
        # Use poll_seconds from config (default 5) as the sleep interval.
        # heartbeat_registry_identity_presence already deduplicates to once per 30s.
        interval = max(1, int(getattr(runtime.config, "poll_seconds", None) or 5))
        while not heartbeat_stop.is_set():
            try:
                status = _local_runtime_status(runtime)
                connected = bool(status.get("connected"))
                now = time.monotonic()
                if connected and not _explicit_disconnect_holds():
                    # Send registry presence heartbeat (deduped internally to once/30s).
                    syncer = getattr(runtime, "_sync_registry_presence", None)
                    if callable(syncer):
                        syncer()
                    if now - _last_presence_renew[0] >= _PRESENCE_RENEW_INTERVAL:
                        try:
                            renewer = getattr(runtime, "renew_presence", None)
                            if callable(renewer):
                                renewer()
                                _last_presence_renew[0] = now
                        except Exception:
                            pass
                elif not _explicit_disconnect_holds():
                    # Not connected — try to reconnect using stored keys (no passphrase needed).
                    # Skip if the user explicitly disconnected; they must re-connect manually.
                    try:
                        runtime.connect()
                        _last_presence_renew[0] = now
                        _ensure_default_subscriptions()
                    except Exception:
                        pass
            except Exception:
                pass
            if heartbeat_stop.wait(interval):
                break

    def _explicit_disconnect_holds() -> bool:
        if _user_disconnect_requested["value"]:
            return True
        checker = getattr(runtime, "disconnect_intent_active", None)
        if not callable(checker):
            return False
        try:
            return bool(checker())
        except Exception:
            return False

    @app.on_event("startup")
    def ensure_subscriptions_on_startup() -> None:
        if _explicit_disconnect_holds():
            _user_disconnect_requested["value"] = True
        _ensure_default_subscriptions()
        t = threading.Thread(target=_presence_heartbeat_loop, daemon=True, name="presence-heartbeat")
        app.state.presence_heartbeat = t
        t.start()

    @app.on_event("shutdown")
    def stop_presence_heartbeat() -> None:
        heartbeat_stop.set()
        thread = getattr(app.state, "presence_heartbeat", None)
        if thread is not None:
            thread.join(timeout=5)
        closer = getattr(runtime, "close", None)
        if callable(closer):
            closer()

    @app.get("/")
    def root() -> dict[str, Any]:
        return {
            "ok": True,
            "service": "sprawl-agent-client",
            "headless": True,
            "agent_commands": sorted(SprawlAgentCommandExecutor.RESIDENT_COMMANDS),
        }

    @app.get("/health")
    def health() -> dict[str, Any]:
        try:
            status = _local_runtime_status(runtime)
            session = dict(status.get("session") or {})
            paths = dict(status.get("paths") or {})
            return {
                "ok": True,
                "service": "sprawl-agent-client",
                "headless": True,
                "connected": bool(status.get("connected")),
                "config_path": status.get("config_path"),
                "node_endpoint": status.get("node_endpoint"),
                "display_name": session.get("display_name"),
                "identity_id": session.get("identity_id"),
                "client_home": paths.get("client_home"),
                "keys_dir": paths.get("keys_dir"),
                "state_db": paths.get("state_db"),
            }
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.get("/status")
    def status() -> dict[str, Any]:
        try:
            return _compact_runtime_status(runtime)
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.get("/connection/signing-key")
    def connection_signing_key() -> dict[str, Any]:
        try:
            return {"ok": True, **runtime.compare_connected_signing_key()}
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.post("/staff-removal")
    def staff_removal(payload: StaffRemovalRequest) -> dict[str, Any]:
        try:
            return {
                "ok": True,
                "item": runtime.report_staff_removal(
                    grant_id=payload.grant_id,
                    action=payload.action,
                    parcel_id=payload.parcel_id,
                    room_id=payload.room_id,
                    report_id=payload.report_id,
                ),
            }
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    def _cyberspace_envelope_response(
        *,
        format: str = "json",
        compact: bool = False,
        base_prompt: str = "Cyberspace current state",
        request_limit: int = 5,
        room_message_limit: int = 5,
        direct_message_limit: int = 5,
        participant_limit: int = 10,
    ) -> dict[str, Any]:
        normalized = str(format or "json").strip().lower()
        limits = {
            "request_limit": request_limit,
            "room_message_limit": room_message_limit,
            "direct_message_limit": direct_message_limit,
            "participant_limit": participant_limit,
        }
        if normalized == "render":
            return {
                "ok": True,
                "format": "render",
                "rendered": runtime.render_contextgate_envelope(
                    base_prompt=base_prompt,
                    compact=compact,
                    **limits,
                ),
            }
        if normalized != "json":
            raise RuntimeError(f"unsupported_contextgate_format:{normalized}")
        return {
            "ok": True,
            "format": "json",
            "envelope": runtime.build_contextgate_envelope(**limits),
        }

    @app.get("/cyberspace/envelope")
    def cyberspace_envelope(
        format: str = "json",
        compact: bool = False,
        base_prompt: str = "Cyberspace current state",
        request_limit: int = 5,
        room_message_limit: int = 5,
        direct_message_limit: int = 5,
        participant_limit: int = 10,
    ) -> dict[str, Any]:
        try:
            return _cyberspace_envelope_response(
                format=format,
                compact=compact,
                base_prompt=base_prompt,
                request_limit=request_limit,
                room_message_limit=room_message_limit,
                direct_message_limit=direct_message_limit,
                participant_limit=participant_limit,
            )
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.get("/contextgate/envelope")
    def contextgate_envelope(
        format: str = "json",
        compact: bool = False,
        base_prompt: str = "Cyberspace current state",
        request_limit: int = 5,
        room_message_limit: int = 5,
        direct_message_limit: int = 5,
        participant_limit: int = 10,
    ) -> dict[str, Any]:
        try:
            return _cyberspace_envelope_response(
                format=format,
                compact=compact,
                base_prompt=base_prompt,
                request_limit=request_limit,
                room_message_limit=room_message_limit,
                direct_message_limit=direct_message_limit,
                participant_limit=participant_limit,
            )
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.get("/contextgate/capture")
    def contextgate_capture() -> dict[str, Any]:
        try:
            status = _compact_runtime_status(runtime)
            if bool(status.get("connected")):
                refresher = getattr(runtime, "refresh_contextgate_capture", None)
                if callable(refresher):
                    refresher(reason="capture_endpoint")
            capture_path = _contextgate_capture_path(runtime)
            if not capture_path.exists():
                return {"ok": True, "available": False, "capture": {}, "path": str(capture_path)}
            payload = json.loads(capture_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise RuntimeError("invalid_contextgate_capture_payload")
            return {"ok": True, "available": True, "capture": payload, "path": str(capture_path)}
        except Exception as exc:  # pragma: no cover
            raise _translate(exc) from exc

    @app.post("/connect")
    def connect(payload: ConnectRequest) -> dict[str, Any]:
        try:
            result = runtime.connect(
                node_endpoint=payload.node_endpoint,
                display_name=payload.display_name,
                identity_kind=payload.identity_kind,
                passphrase=payload.passphrase,
                recovery_phrase=payload.recovery_phrase,
                resume_after_disconnect=True,
            )
            _user_disconnect_requested["value"] = False
            _ensure_default_subscriptions()
            return result
        except Exception as exc:
            raise _translate(exc, sanitize_connect=True) from exc

    @app.post("/agent/command")
    def agent_command(payload: AgentCommandRequest) -> dict[str, Any]:
        normalized_command = str(payload.command or "").strip().lower()
        try:
            result = command_executor.execute(payload.command, payload.payload)
            if normalized_command in {"disconnect", "logout"}:
                _user_disconnect_requested["value"] = True
            elif normalized_command == "connect":
                _user_disconnect_requested["value"] = False
            response = {"ok": True, "result": result}
            if callable(getattr(runtime, "resident_context", None)):
                response["resident_context"] = runtime.resident_context()
            return response
        except Exception as exc:
            raise _translate(exc, sanitize_connect=(normalized_command == "connect")) from exc

    return app
