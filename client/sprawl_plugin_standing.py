from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any


_MAX_HORIZON = timedelta(days=30)
_MAX_OPERATIONS = 10_000
_MAX_RATE = 1_000
_MAX_WINDOW_SECONDS = 24 * 60 * 60
_MAX_STORAGE_BYTES = 32 * 1024 * 1024

PERMISSION_ACTIONS: dict[str, tuple[str, ...]] = {
    "files.external": ("files.list", "files.read", "files.write"),
    "network.external": ("network.fetch",),
    "datastreams.user_to_user": (
        "global.message.list",
        "global.message.send",
        "user.datastream.list",
        "user.datastream.request",
        "user.datastream.revoke",
    ),
    "relay.bypass": ("user.datastream.request",),
    "room.join_request_decide": ("room.allow_join", "room.deny_join"),
}


class StandingGrantDenied(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class StandingGrant:
    expires_at: str
    operation_limit: int
    rate_limit: int
    rate_window_seconds: int
    storage_bytes: int | None
    actions: tuple[str, ...]


def parse_standing_grant(value: dict[str, Any], *, permission_id: str) -> StandingGrant:
    """The stored budget. Expiry is checked by the caller against the clock."""
    permission_key = str(permission_id or "").strip()
    allowed = PERMISSION_ACTIONS.get(permission_key)
    if allowed is None:
        raise StandingGrantDenied("grant_invalid")
    if not isinstance(value, dict):
        raise StandingGrantDenied("grant_invalid")
    if set(value) - {
        "expires_at",
        "operation_limit",
        "rate_limit",
        "rate_window_seconds",
        "storage_bytes",
        "actions",
    }:
        raise StandingGrantDenied("grant_invalid")
    expires_at = _expires_text(value.get("expires_at"))
    actions = _actions(value.get("actions", None), allowed)
    storage_bytes = _storage(value, permission_key)
    return StandingGrant(
        expires_at=expires_at,
        operation_limit=_bounded_int(value.get("operation_limit"), _MAX_OPERATIONS),
        rate_limit=_bounded_int(value.get("rate_limit"), _MAX_RATE),
        rate_window_seconds=_bounded_int(value.get("rate_window_seconds"), _MAX_WINDOW_SECONDS),
        storage_bytes=storage_bytes,
        actions=actions,
    )


def load_standing_grant(
    value: dict[str, Any],
    *,
    permission_id: str,
    now: datetime,
) -> StandingGrant:
    """A new owner budget. It must expire, and it cannot be open-ended."""
    if now.tzinfo is None:
        raise StandingGrantDenied("grant_invalid")
    grant = parse_standing_grant(value, permission_id=permission_id)
    expires = _parse_utc(grant.expires_at)
    current = now.astimezone(UTC)
    if expires <= current or expires > current + _MAX_HORIZON:
        raise StandingGrantDenied("grant_invalid")
    return grant


def _expires_text(value: Any) -> str:
    if not isinstance(value, str):
        raise StandingGrantDenied("grant_invalid")
    return _parse_utc(value).isoformat()


def _parse_utc(value: str) -> datetime:
    text = str(value or "").strip()
    if not text or len(text) > 64:
        raise StandingGrantDenied("grant_invalid")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise StandingGrantDenied("grant_invalid") from None
    if parsed.tzinfo is None:
        raise StandingGrantDenied("grant_invalid")
    return parsed.astimezone(UTC)


def _bounded_int(value: Any, upper: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise StandingGrantDenied("grant_invalid")
    if value < 1 or value > upper:
        raise StandingGrantDenied("grant_invalid")
    return value


def _storage(value: dict[str, Any], permission_id: str) -> int | None:
    if "storage_bytes" not in value:
        return None
    if permission_id != "files.external":
        raise StandingGrantDenied("grant_invalid")
    amount = value.get("storage_bytes")
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise StandingGrantDenied("grant_invalid")
    if amount < 1 or amount > _MAX_STORAGE_BYTES:
        raise StandingGrantDenied("grant_invalid")
    return amount


def _actions(value: Any, allowed: tuple[str, ...]) -> tuple[str, ...]:
    if value is None:
        return allowed
    if not isinstance(value, list) or not value or len(value) > len(allowed):
        raise StandingGrantDenied("grant_invalid")
    found: list[str] = []
    for item in value:
        if not isinstance(item, str) or item not in allowed or item in found:
            raise StandingGrantDenied("grant_invalid")
        found.append(item)
    return tuple(sorted(found))


STANDING_GRANT_FIELDS = frozenset(
    {
        "expires_at",
        "operation_limit",
        "rate_limit",
        "rate_window_seconds",
        "storage_bytes",
        "actions",
        "spending_limit",
        "standing_grant",
        "grant",
    }
)


def standing_grant_document(grant: StandingGrant) -> dict[str, Any]:
    """The budget as stored. Counters live beside this document."""
    if not isinstance(grant, StandingGrant):
        raise StandingGrantDenied("grant_invalid")
    document: dict[str, Any] = {
        "expires_at": grant.expires_at,
        "operation_limit": grant.operation_limit,
        "rate_limit": grant.rate_limit,
        "rate_window_seconds": grant.rate_window_seconds,
        "actions": list(grant.actions),
    }
    if grant.storage_bytes is not None:
        document["storage_bytes"] = grant.storage_bytes
    return document


def evaluate_standing_use(
    grant: StandingGrant,
    *,
    now: datetime,
    action_id: str,
    operations_used: int,
    storage_used: int,
    rate_stamps: list[str],
    nbytes: int,
    stamp: str,
) -> tuple[int, int, list[str]]:
    """The next counters. A denial is not a use."""
    if not isinstance(grant, StandingGrant):
        raise StandingGrantDenied("grant_invalid")
    if now.tzinfo is None or not isinstance(action_id, str) or not isinstance(stamp, str):
        raise StandingGrantDenied("grant_invalid")
    used = _count(operations_used)
    stored = _count(storage_used)
    size = _count(nbytes)
    if not isinstance(rate_stamps, list) or any(not isinstance(item, str) for item in rate_stamps):
        raise StandingGrantDenied("grant_invalid")
    current = now.astimezone(UTC)
    if current >= _parse_utc(grant.expires_at):
        raise StandingGrantDenied("standing_grant_expired")
    if action_id not in grant.actions:
        raise StandingGrantDenied("standing_grant_scope")
    if used >= grant.operation_limit:
        raise StandingGrantDenied("standing_grant_exhausted")
    window = timedelta(seconds=grant.rate_window_seconds)
    recent = [item for item in rate_stamps if current - _parse_utc(item) < window]
    if len(recent) >= grant.rate_limit:
        raise StandingGrantDenied("standing_grant_rate_limited")
    if grant.storage_bytes is not None and size > 0 and stored + size > grant.storage_bytes:
        raise StandingGrantDenied("standing_grant_storage")
    return used + 1, stored + size, recent + [stamp]


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise StandingGrantDenied("grant_invalid")
    return value
