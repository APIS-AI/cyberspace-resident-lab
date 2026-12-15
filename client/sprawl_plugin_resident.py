"""Owner-started resident plugin process.

The process stays inside the existing sandbox. The owner sets the lifetime and
the signals. The plugin cannot start itself, extend that lifetime, or choose
an event id. A crash replays the same unacked event.
"""

from __future__ import annotations

import json
import os
import selectors
import subprocess
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from typing import Any


RESIDENT_SIGNALS = ("room.on_join_request", "resident.wake")
RESIDENT_CONTROL_FIELDS = frozenset(
    {
        "lifetime_seconds",
        "queue_limit",
        "max_attempts",
        "backoff_seconds",
        "event_id",
        "plugin_id",
    }
)
MAX_RESIDENT_QUEUE = 8
MAX_RESIDENT_ATTEMPTS = 3
MAX_RESIDENT_RESTARTS = 8
MIN_RESIDENT_LIFETIME_SECONDS = 60
MAX_RESIDENT_LIFETIME_SECONDS = 24 * 60 * 60
RESIDENT_READY_TIMEOUT_SECONDS = 5
RESIDENT_BACKOFF_SECONDS = (1, 2, 4)
_READY_PARAMS = frozenset({"status"})


class ResidentDenied(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = str(code or "resident_denied")


class ResidentEvent:
    def __init__(self, *, event_id: str, signal: str, scope: dict[str, str], body: dict[str, Any]) -> None:
        self.event_id = str(event_id)
        self.signal = str(signal)
        self.scope = dict(scope)
        self.body = dict(body)


class ResidentState:
    def __init__(
        self,
        *,
        plugin_id: str,
        lifetime_seconds: int,
        signals: tuple[str, ...],
        room_id: str,
        deadline: float,
        backoff: tuple[int, ...] = RESIDENT_BACKOFF_SECONDS,
    ) -> None:
        self.plugin_id = plugin_id
        self.lifetime_seconds = int(lifetime_seconds)
        self.signals = signals
        self.room_id = room_id
        self.deadline = float(deadline)
        self.backoff = backoff
        self.phase = "starting"
        self.subscriptions: dict[str, tuple[str, dict[str, str]]] = {}
        self.queue: list[ResidentEvent] = []
        self.inflight: ResidentEvent | None = None
        self.pending_write = False
        self.delivery_attempts = 0
        self.process_crashes = 0
        self.total_restarts = 0
        self.acked_count = 0
        self.audits: list[tuple[str, dict[str, Any]]] = []
        self.audit_cursor = 0
        self.failure = ""

    @classmethod
    def start(
        cls,
        *,
        plugin_id: str,
        lifetime_seconds: int,
        signals: tuple[str, ...],
        room_id: str,
        now: float,
        backoff: tuple[int, ...] = RESIDENT_BACKOFF_SECONDS,
    ) -> "ResidentState":
        if isinstance(lifetime_seconds, bool) or not isinstance(lifetime_seconds, int):
            raise ResidentDenied("resident_lifetime_invalid")
        if lifetime_seconds < MIN_RESIDENT_LIFETIME_SECONDS or lifetime_seconds > MAX_RESIDENT_LIFETIME_SECONDS:
            raise ResidentDenied("resident_lifetime_invalid")
        if not signals or any(item not in RESIDENT_SIGNALS for item in signals):
            raise ResidentDenied("resident_signal_rejected")
        if len(signals) != len(set(signals)):
            raise ResidentDenied("resident_signal_rejected")
        if "room.on_join_request" in signals and not room_id:
            raise ResidentDenied("resident_scope_rejected")
        state = cls(
            plugin_id=plugin_id,
            lifetime_seconds=lifetime_seconds,
            signals=signals,
            room_id=room_id,
            deadline=now + lifetime_seconds,
            backoff=backoff,
        )
        state._audit(
            "resident.started",
            {"lifetime_seconds": lifetime_seconds, "signals": list(signals)},
        )
        return state

    def expired(self, now: float) -> bool:
        return float(now) >= self.deadline

    def accept_ready(self, params: dict[str, Any]) -> None:
        if self.phase != "starting":
            raise ResidentDenied("resident_not_starting")
        if not isinstance(params, dict):
            raise ResidentDenied("request_rejected")
        if set(params) - _READY_PARAMS or RESIDENT_CONTROL_FIELDS.intersection(params):
            raise ResidentDenied("request_rejected")
        if "status" in params and params.get("status") != "ready":
            raise ResidentDenied("request_rejected")
        self.phase = "ready"
        self.process_crashes = 0
        self._audit("resident.ready", {})

    def subscribe(self, signal: str, scope: dict[str, Any]) -> str:
        if self.phase != "ready":
            raise ResidentDenied("resident_not_ready")
        normalized = _scope(scope)
        if signal not in self.signals:
            raise ResidentDenied("resident_signal_rejected")
        _require_signal_scope(signal, normalized, self.room_id)
        for subscription_id, (existing_signal, existing_scope) in self.subscriptions.items():
            if existing_signal == signal and existing_scope == normalized:
                return subscription_id
        subscription_id = f"sub-{uuid.uuid4()}"
        self.subscriptions[subscription_id] = (signal, normalized)
        self._audit("resident.subscribed", {"subscription_id": subscription_id, "signal": signal})
        return subscription_id

    def unsubscribe(self, subscription_id: str) -> None:
        if subscription_id not in self.subscriptions:
            raise ResidentDenied("unknown_subscription")
        signal = self.subscriptions.pop(subscription_id)[0]
        self._audit("resident.unsubscribed", {"subscription_id": subscription_id, "signal": signal})

    def drop_signal(self, signal: str, *, reason: str) -> None:
        removed = [key for key, (name, _scope) in self.subscriptions.items() if name == signal]
        for key in removed:
            self.subscriptions.pop(key, None)
            self._audit(
                "resident.unsubscribed",
                {"subscription_id": key, "signal": signal, "reason": reason},
            )

    def enqueue(self, event: ResidentEvent) -> tuple[str, bool]:
        """Queue one event. A join request already waiting keeps its first id."""
        if self.phase in {"stopped", "failed"}:
            raise ResidentDenied("resident_not_running")
        if event.signal not in self.signals:
            raise ResidentDenied("resident_signal_rejected")
        _require_signal_scope(event.signal, event.scope, self.room_id)
        open_event = self._matching_open(event)
        if open_event is not None:
            return open_event.event_id, False
        held = len(self.queue) + (1 if self.inflight is not None else 0)
        if held >= MAX_RESIDENT_QUEUE:
            raise ResidentDenied("resident_queue_full")
        self.queue.append(event)
        self._audit("resident.queued", {"event_id": event.event_id, "signal": event.signal})
        return event.event_id, True

    def discard_signal(self, signal: str, *, reason: str) -> None:
        """Drop a signal and the events waiting on it. They are not delivered."""
        self.drop_signal(signal, reason=reason)
        if self.inflight is not None and self.inflight.signal == signal:
            event_id = self.inflight.event_id
            self.inflight = None
            self.pending_write = False
            self.delivery_attempts = 0
            self._audit(
                "resident.dropped",
                {"event_id": event_id, "signal": signal, "reason": reason},
            )
        kept: list[ResidentEvent] = []
        for event in self.queue:
            if event.signal != signal:
                kept.append(event)
                continue
            self._audit(
                "resident.dropped",
                {"event_id": event.event_id, "signal": signal, "reason": reason},
            )
        self.queue = kept

    def take_pending_delivery(self) -> ResidentEvent | None:
        """Hand the process one event. The same id stays in flight until ack."""
        if self.phase != "ready":
            return None
        if self.inflight is None:
            if not self.queue or not self._subscribed(self.queue[0]):
                return None
            self.inflight = self.queue.pop(0)
            self.pending_write = True
            self.delivery_attempts = 1
        if not self.pending_write or self.inflight is None:
            return None
        if not self._subscribed(self.inflight):
            return None
        self.pending_write = False
        self._audit(
            "resident.delivered",
            {"event_id": self.inflight.event_id, "attempt": self.delivery_attempts},
        )
        return self.inflight

    def ack(self, event_id: str) -> None:
        if (
            self.inflight is None
            or self.pending_write
            or self.inflight.event_id != str(event_id or "")
        ):
            raise ResidentDenied("unknown_event")
        acked = self.inflight.event_id
        self.inflight = None
        self.pending_write = False
        self.delivery_attempts = 0
        self.acked_count += 1
        self._audit("resident.acked", {"event_id": acked})

    def note_process_started(self) -> None:
        self._audit("resident.process_started", {})

    def note_crash(self) -> float | None:
        """Clear subscriptions and keep an unacked event id. None means stop."""
        event_id = self.inflight.event_id if self.inflight is not None else ""
        self.subscriptions.clear()
        self.phase = "starting"
        self.total_restarts += 1
        if self.inflight is not None:
            attempt = self.delivery_attempts
            if attempt >= MAX_RESIDENT_ATTEMPTS or self.total_restarts >= MAX_RESIDENT_RESTARTS:
                reason = "delivery_failed" if attempt >= MAX_RESIDENT_ATTEMPTS else "restart_failed"
                self._fail(reason, event_id)
                return None
            self.delivery_attempts += 1
            self.pending_write = True
        else:
            self.process_crashes += 1
            attempt = self.process_crashes
            if attempt >= MAX_RESIDENT_ATTEMPTS or self.total_restarts >= MAX_RESIDENT_RESTARTS:
                self._fail("restart_failed", event_id)
                return None
        self._audit("resident.crashed", {"event_id": event_id, "attempt": attempt})
        return float(self._backoff_seconds(attempt))

    def mark_stopped(self) -> None:
        if self.phase in {"stopped", "failed"}:
            return
        event_id = self.inflight.event_id if self.inflight is not None else ""
        self.phase = "stopped"
        self.subscriptions.clear()
        self.pending_write = False
        self._audit("resident.stopped", {"event_id": event_id})

    def mark_expired(self) -> None:
        if self.phase in {"stopped", "failed"}:
            return
        event_id = self.inflight.event_id if self.inflight is not None else ""
        self.phase = "stopped"
        self.subscriptions.clear()
        self.pending_write = False
        self.failure = "expired"
        self._audit("resident.expired", {"event_id": event_id})

    def fail(self, reason: str) -> None:
        event_id = self.inflight.event_id if self.inflight is not None else ""
        self._fail(reason, event_id)

    def view(self) -> dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "phase": self.phase,
            "queue_depth": len(self.queue) + (1 if self.inflight is not None else 0),
            "inflight_event_id": self.inflight.event_id if self.inflight is not None else "",
            "pending_write": self.pending_write,
            "delivery_attempts": self.delivery_attempts,
            "subscriptions": [
                {"subscription_id": key, "signal": signal, "scope": dict(scope)}
                for key, (signal, scope) in self.subscriptions.items()
            ],
            "acked_count": self.acked_count,
            "failure": self.failure,
        }

    def _matching_open(self, event: ResidentEvent) -> ResidentEvent | None:
        if event.signal != "room.on_join_request":
            return None
        key = str(event.body.get("join_request_id") or "")
        if not key:
            return None
        candidates = list(self.queue)
        if self.inflight is not None:
            candidates.append(self.inflight)
        for item in candidates:
            if item.signal == event.signal and str(item.body.get("join_request_id") or "") == key:
                return item
        return None

    def _subscribed(self, event: ResidentEvent) -> bool:
        for signal, scope in self.subscriptions.values():
            if signal == event.signal and scope == event.scope:
                return True
        return False

    def _backoff_seconds(self, attempt: int) -> int:
        if not self.backoff:
            return 0
        index = min(max(int(attempt), 1), len(self.backoff)) - 1
        return int(self.backoff[index])

    def _fail(self, reason: str, event_id: str) -> None:
        self.phase = "failed"
        self.failure = reason
        self.subscriptions.clear()
        self.pending_write = False
        self.inflight = None
        self.queue.clear()
        self._audit("resident.failed", {"reason": reason, "event_id": event_id})

    def _audit(self, kind: str, detail: dict[str, Any]) -> None:
        self.audits.append((kind, dict(detail)))


class ResidentControl:
    def __init__(self, state: ResidentState) -> None:
        self.state = state
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.outbound: deque[dict[str, Any]] = deque()
        self.outbound_lock = threading.Lock()
        self.runner: Any = None
        self.thread: threading.Thread | None = None

    def push(self, message: dict[str, Any]) -> None:
        with self.outbound_lock:
            self.outbound.append(dict(message))

    def pull(self) -> dict[str, Any] | None:
        with self.outbound_lock:
            if not self.outbound:
                return None
            return self.outbound.popleft()

    def clear_outbound(self) -> None:
        with self.outbound_lock:
            self.outbound.clear()


def resident_event_envelope(
    event: ResidentEvent,
    *,
    timestamp: str,
    subscription_id: str = "",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "signal": event.signal,
        "scope": dict(event.scope),
        "event": dict(event.body),
    }
    if subscription_id:
        payload["subscription_id"] = subscription_id
    return {
        "type": "event",
        "event_id": event.event_id,
        "event_kind": "signal.event",
        "timestamp": timestamp,
        "payload": payload,
    }


def serve_resident_process(
    proc: subprocess.Popen[bytes],
    *,
    handler: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]],
    write_message: Callable[[dict[str, Any]], None],
    terminate: Callable[[], None],
    stop_check: Callable[[], bool],
    alive_check: Callable[[], bool] | None = None,
    pull_outbound: Callable[[], dict[str, Any] | None],
    deadline: float,
    ready_deadline: float,
    line_limit: int = 16 * 1024,
    stderr_limit: int = 32 * 1024,
    cancel_fd: int | None = None,
) -> str:
    """Speak the stdio protocol until the process exits, stops, or misses ready.

    Returns stopped, expired, ready_timeout, protocol_error, sandbox_unavailable,
    or exited. The caller decides whether a crash may restart.
    """
    if proc.stdout is None or proc.stderr is None or proc.stdin is None:
        terminate()
        return "protocol_error"
    os.set_blocking(proc.stdout.fileno(), False)
    os.set_blocking(proc.stderr.fileno(), False)
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    ready = False
    selector = selectors.DefaultSelector()
    try:
        selector.register(proc.stdout, selectors.EVENT_READ)
        selector.register(proc.stderr, selectors.EVENT_READ)
        if cancel_fd is not None:
            selector.register(cancel_fd, selectors.EVENT_READ)
        while True:
            if stop_check():
                terminate()
                return "stopped"
            if alive_check is not None and not alive_check():
                terminate()
                return "stopped"
            now = time.monotonic()
            if now >= deadline:
                terminate()
                return "expired"
            if not ready and now >= ready_deadline:
                terminate()
                return "ready_timeout"
            if proc.poll() is not None and not stdout_buf:
                if _sandbox_refused(bytes(stderr_buf)):
                    return "sandbox_unavailable"
                return "exited"
            remaining = (ready_deadline if not ready else deadline) - now
            events = selector.select(min(0.2, max(0.0, remaining)))
            for key, _mask in events:
                if cancel_fd is not None and key.fileobj == cancel_fd:
                    _drain_fd(cancel_fd)
                    terminate()
                    return "stopped"
                if key.fileobj is proc.stderr:
                    if _read_into(proc.stderr, stderr_buf) and len(stderr_buf) > stderr_limit:
                        terminate()
                        return "protocol_error"
                    continue
                _read_into(proc.stdout, stdout_buf)
            if len(stdout_buf) > line_limit and b"\n" not in stdout_buf:
                terminate()
                return "protocol_error"
            handled = 0
            while b"\n" in stdout_buf and handled < 16:
                raw, _, rest = stdout_buf.partition(b"\n")
                stdout_buf = bytearray(rest)
                handled += 1
                if len(raw) > line_limit:
                    terminate()
                    return "protocol_error"
                text = raw.decode("utf-8", "replace").strip()
                if not text:
                    continue
                try:
                    message = json.loads(text)
                except json.JSONDecodeError:
                    terminate()
                    return "protocol_error"
                if not isinstance(message, dict) or str(message.get("type") or "") != "request":
                    terminate()
                    return "protocol_error"
                response, extras = handler(message)
                write_message(response)
                for item in extras:
                    write_message(item)
                if (
                    str(message.get("op") or "") == "host.ready"
                    and isinstance(response, dict)
                    and response.get("ok") is True
                ):
                    ready = True
            item = pull_outbound()
            while item is not None:
                write_message(item)
                item = pull_outbound()
            if proc.poll() is not None and not stdout_buf:
                if _sandbox_refused(bytes(stderr_buf)):
                    return "sandbox_unavailable"
                return "exited"
    finally:
        selector.close()


def _scope(value: dict[str, Any] | None) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict) or set(value) - {"room_id"}:
        raise ResidentDenied("resident_scope_rejected")
    if "room_id" not in value:
        return {}
    room_id = value.get("room_id")
    if not isinstance(room_id, str) or not room_id.strip():
        raise ResidentDenied("resident_scope_rejected")
    return {"room_id": room_id.strip()}


def _require_signal_scope(signal: str, scope: dict[str, str], room_id: str) -> None:
    if signal == "room.on_join_request":
        if scope.get("room_id") != room_id or not room_id:
            raise ResidentDenied("resident_scope_rejected")
        return
    if signal == "resident.wake":
        if scope:
            raise ResidentDenied("resident_scope_rejected")
        return
    raise ResidentDenied("resident_signal_rejected")


def _read_into(handle: Any, buf: bytearray) -> bool:
    grew = False
    while True:
        try:
            chunk = os.read(handle.fileno(), 65536)
        except BlockingIOError:
            return grew
        if not chunk:
            return grew
        buf.extend(chunk)
        grew = True
        if len(chunk) < 65536:
            return grew


def _drain_fd(fd: int) -> None:
    while True:
        try:
            chunk = os.read(fd, 64)
        except BlockingIOError:
            return
        if not chunk:
            return


def _sandbox_refused(stderr: bytes) -> bool:
    text = stderr.decode("utf-8", "replace").lower()
    return "bwrap:" in text and (
        "creating new namespace failed" in text
        or "no permissions to create new namespace" in text
        or "user namespaces are not enabled" in text
    )
