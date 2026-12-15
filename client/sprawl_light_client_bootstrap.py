from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class SprawlClientPaths:
    client_home: Path
    state_db: Path
    cache_dir: Path
    keys_dir: Path
    artifacts_dir: Path
    plugins_installed_dir: Path
    plugins_manifests_dir: Path
    plugins_data_dir: Path
    logs_dir: Path


def _repo_dir() -> Path:
    return Path(__file__).resolve().parent


def load_config(config_path: str | Path) -> dict:
    path = Path(config_path).expanduser().resolve()
    with path.open("rb") as handle:
        return tomllib.load(handle)


def resolve_paths(config: dict, *, config_path: str | Path | None = None) -> SprawlClientPaths:
    storage = dict(config.get("storage") or {})
    config_dir = Path(config_path).expanduser().resolve().parent if config_path else Path.cwd()
    client_home_raw = str(storage.get("client_home") or "").strip()
    if client_home_raw:
        client_home = Path(client_home_raw).expanduser()
        if not client_home.is_absolute():
            client_home = (config_dir / client_home).resolve()
        else:
            client_home = client_home.resolve()
    else:
        client_home = config_dir

    def _resolve_under_home(key: str, default: str) -> Path:
        raw = str(storage.get(key) or default).strip()
        path = Path(raw)
        if path.is_absolute():
            return path
        return client_home / path

    cache_dir = _resolve_under_home("cache_dir", "cache")
    return SprawlClientPaths(
        client_home=client_home,
        state_db=_resolve_under_home("state_db", "state/client.sqlite"),
        cache_dir=cache_dir,
        keys_dir=_resolve_under_home("keys_dir", "keys"),
        artifacts_dir=cache_dir / "artifacts",
        plugins_installed_dir=client_home / "plugins" / "installed",
        plugins_manifests_dir=client_home / "plugins" / "manifests",
        plugins_data_dir=client_home / "plugins" / "data",
        logs_dir=_resolve_under_home("logs_dir", "logs"),
    )


def ensure_home(paths: SprawlClientPaths) -> None:
    paths.client_home.mkdir(parents=True, exist_ok=True)
    paths.state_db.parent.mkdir(parents=True, exist_ok=True)
    paths.cache_dir.mkdir(parents=True, exist_ok=True)
    paths.keys_dir.mkdir(parents=True, exist_ok=True)
    paths.artifacts_dir.mkdir(parents=True, exist_ok=True)
    paths.plugins_installed_dir.mkdir(parents=True, exist_ok=True)
    paths.plugins_manifests_dir.mkdir(parents=True, exist_ok=True)
    paths.plugins_data_dir.mkdir(parents=True, exist_ok=True)
    paths.logs_dir.mkdir(parents=True, exist_ok=True)


def schema_sql() -> str:
    return (_repo_dir() / "sprawl_light_client_schema_v1.sql").read_text(encoding="utf-8")


def initialize_from_config(config_path: str | Path) -> SprawlClientPaths:
    config = load_config(config_path)
    paths = resolve_paths(config, config_path=config_path)
    ensure_home(paths)
    with sqlite3.connect(paths.state_db) as conn:
        conn.executescript(schema_sql())
        columns = {row[1] for row in conn.execute("PRAGMA table_info(client_sessions)").fetchall()}
        subscription_columns = {row[1] for row in conn.execute("PRAGMA table_info(subscriptions)").fetchall()}
        if "local_display_badge_key" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN local_display_badge_key TEXT")
        if "canonical_name_display_cached" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN canonical_name_display_cached TEXT")
        if "public_display_name_cached" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN public_display_name_cached TEXT")
        if "authoritative_display_name_cached" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN authoritative_display_name_cached TEXT")
        if "display_badge_glyph_cached" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN display_badge_glyph_cached TEXT")
        if "seen_node_id" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN seen_node_id TEXT")
        if "seen_signing_public_key" not in columns:
            conn.execute("ALTER TABLE client_sessions ADD COLUMN seen_signing_public_key TEXT")
        if "mode" not in subscription_columns:
            conn.execute("ALTER TABLE subscriptions ADD COLUMN mode TEXT NOT NULL DEFAULT 'default'")
        plugin_columns = {row[1] for row in conn.execute("PRAGMA table_info(plugin_status)").fetchall()}
        if "package_digest" not in plugin_columns:
            conn.execute("ALTER TABLE plugin_status ADD COLUMN package_digest TEXT")
        grant_columns = {row[1] for row in conn.execute("PRAGMA table_info(plugin_permission_grants)").fetchall()}
        if "package_digest" not in grant_columns:
            conn.execute("ALTER TABLE plugin_permission_grants ADD COLUMN package_digest TEXT")
        if "authority_epoch" not in grant_columns:
            conn.execute(
                "ALTER TABLE plugin_permission_grants ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0"
            )
        delegation_columns = {row[1] for row in conn.execute("PRAGMA table_info(plugin_delegations)").fetchall()}
        if "grantor_epoch" not in delegation_columns:
            conn.execute("ALTER TABLE plugin_delegations ADD COLUMN grantor_epoch INTEGER NOT NULL DEFAULT 0")
        if "grantee_epoch" not in delegation_columns:
            conn.execute("ALTER TABLE plugin_delegations ADD COLUMN grantee_epoch INTEGER NOT NULL DEFAULT 0")
        control_columns = {row[1] for row in conn.execute("PRAGMA table_info(plugin_control)").fetchall()}
        if "authority_epoch" not in control_columns:
            conn.execute(
                "ALTER TABLE plugin_control ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0"
            )
        conn.execute(
            """
            INSERT INTO local_room_messages (
                room_id, message_id, message_created_at, payload_json, synced_at
            )
            SELECT
                inbox_events.room_id,
                inbox_events.source_id,
                COALESCE(json_extract(inbox_events.payload_json, '$.timestamp'), inbox_events.created_at),
                inbox_events.payload_json,
                inbox_events.created_at
            FROM inbox_events
            WHERE inbox_events.event_kind = 'room_message'
              AND COALESCE(inbox_events.room_id, '') != ''
            ON CONFLICT(message_id) DO NOTHING
            """
        )
        conn.execute("DELETE FROM local_direct_messages")
        conn.execute("DELETE FROM inbox_events WHERE event_kind = 'direct_message'")
        conn.commit()
    return paths
