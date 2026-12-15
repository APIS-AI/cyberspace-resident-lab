"""Durable one-time subscription initialization.

protocol/specs/SPRAWL_AGENT_NATIVE_SURFACE_CHANGE_SPEC_V0.md section A.
Defaults are written once, in the same transaction as the marker. An empty
subscription set is a persisted choice. A profile that already has a session,
an identity key, or any subscription row is marked initialized and is not
filled in. This module does not open a socket, call Solana, or return a balance.
"""

from __future__ import annotations

import sqlite3

_PROFILE_TABLES = ("subscriptions", "client_sessions", "local_identity_keys")


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _has_row(conn: sqlite3.Connection, name: str) -> bool:
    if not _table_exists(conn, name):
        return False
    row = conn.execute(f"SELECT 1 FROM {name} LIMIT 1").fetchone()
    return row is not None


def ensure_marker_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS subscription_initialization (
            profile_id TEXT PRIMARY KEY,
            initialized INTEGER NOT NULL,
            initialized_at TEXT NOT NULL
        )
        """
    )


def marker_set(conn: sqlite3.Connection) -> bool:
    """Read the marker. A missing table is not initialized and is not created."""
    if not _table_exists(conn, "subscription_initialization"):
        return False
    row = conn.execute(
        """
        SELECT initialized
        FROM subscription_initialization
        WHERE profile_id = 'local'
        """
    ).fetchone()
    if row is None:
        return False
    return bool(int(row[0]))


def profile_already_exists(conn: sqlite3.Connection) -> bool:
    """A session, a key, or any subscription row means this profile is not new."""
    return any(_has_row(conn, name) for name in _PROFILE_TABLES)


def _write_marker(conn: sqlite3.Connection, now: str) -> None:
    conn.execute(
        """
        INSERT INTO subscription_initialization (
            profile_id, initialized, initialized_at
        ) VALUES ('local', 1, ?)
        ON CONFLICT(profile_id) DO NOTHING
        """,
        (now,),
    )


def initialize_subscriptions(
    conn: sqlite3.Connection,
    defaults: list[tuple[str, bool, str, str]],
    *,
    now: str,
) -> str:
    """Apply defaults once, or mark an existing profile without rewriting it.

    Returns ``already``, ``migrated``, ``applied``, or ``waiting``.
    ``waiting`` leaves a new profile unmarked when there is nothing to write.
    A caller that already opened a transaction keeps it. Otherwise this
    function commits the marker and the rows together.
    """
    own_transaction = not conn.in_transaction
    if own_transaction:
        conn.execute("BEGIN IMMEDIATE")
    try:
        ensure_marker_table(conn)
        if marker_set(conn):
            result = "already"
        elif profile_already_exists(conn):
            _write_marker(conn, now)
            result = "migrated"
        elif not defaults:
            result = "waiting"
        else:
            for channel, enabled, mode, source in defaults:
                conn.execute(
                    """
                    INSERT INTO subscriptions (
                        feature_channel, enabled, mode, source, updated_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(feature_channel) DO NOTHING
                    """,
                    (
                        channel,
                        1 if enabled else 0,
                        mode or "default",
                        source or "default",
                        now,
                    ),
                )
            _write_marker(conn, now)
            result = "applied"
        if own_transaction:
            conn.commit()
        return result
    except Exception:
        if own_transaction:
            conn.rollback()
        raise
