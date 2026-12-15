from __future__ import annotations

import os
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from sprawl_plugin_network import (
    PluginDial,
    PluginHostCredential,
    PluginHttpResponse,
    PluginHttpResult,
    PluginNetworkDenied,
    PluginNetworkGrant,
    load_plugin_network_grant,
    plugin_network_exchange,
    plugin_url_destination,
)


_PLUGIN_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CREDENTIAL_ID = re.compile(r"^cred_[0-9a-f]{32}$")
_SECRET = re.compile(r"^[A-Za-z0-9._\-+/=]{16,512}$")
_MAX_ACTIVE = 32
_MAX_AUDIT = 200


class PluginCredentialDenied(PluginNetworkDenied):
    """A credential was not used. The message is a code, never the secret."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plugin_id(value: Any) -> str:
    text = str(value or "")
    if _PLUGIN_ID.fullmatch(text) is None:
        raise PluginCredentialDenied("plugin_invalid")
    return text


def _credential_id(value: Any) -> str:
    text = str(value or "")
    if _CREDENTIAL_ID.fullmatch(text) is None:
        raise PluginCredentialDenied("credential_denied")
    return text


def _secret(value: Any) -> str:
    if not isinstance(value, str) or _SECRET.fullmatch(value) is None:
        raise PluginCredentialDenied("credential_rejected")
    if value.endswith(".pem") or "PRIVATE" in value:
        raise PluginCredentialDenied("credential_rejected")
    return value


def _label(value: Any, secret: str) -> str:
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise PluginCredentialDenied("credential_rejected")
    text = "".join(ch for ch in value if ch >= " " and ch != "\x7f").strip()
    if len(text) > 64 or (secret and secret in text):
        raise PluginCredentialDenied("credential_rejected")
    return text


def _destination(raw: Any) -> tuple[str, int]:
    """An external https host. An address, a private name, or a wildcard is not a credential."""
    if not isinstance(raw, str):
        raise PluginCredentialDenied("credential_rejected")
    try:
        grant = load_plugin_network_grant({"external_hosts": [raw], "internal_targets": []})
    except PluginNetworkDenied:
        raise PluginCredentialDenied("credential_rejected") from None
    host, port = grant.external[0]
    return host, 443 if port is None else port


def _destination_text(host: str, port: int) -> str:
    if port == 443:
        return f"https://{host}"
    return f"https://{host}:{port}"


def _scrub(value: str, secret: str) -> str:
    if secret and secret in value:
        return value.replace(secret, "[redacted]")
    return value


def _redact_bytes(payload: bytes, secret: str) -> bytes:
    if not secret:
        return payload
    token = secret.encode("ascii")
    return payload.replace(token, b"[redacted]").replace(b"Bearer " + token, b"Bearer [redacted]")


class PluginCredentialStore:
    """Service secrets for plugins. The file is the host's. A plugin receives an id."""

    def __init__(self, path: str | Path, *, plugin_roots: tuple[Path, ...] | list[Path] = ()) -> None:
        target = Path(path)
        if target.is_symlink():
            raise PluginCredentialDenied("store_path_rejected")
        resolved = target.resolve()
        for root in plugin_roots:
            base = Path(root).resolve()
            if resolved == base or base in resolved.parents:
                raise PluginCredentialDenied("store_path_rejected")
        parent = resolved.parent
        if not parent.is_dir() or parent.is_symlink():
            raise PluginCredentialDenied("store_path_rejected")
        self.path = resolved
        self._lock = threading.Lock()
        self._create_file()
        self._write(self._create_schema)

    def issue(
        self,
        plugin_id: str,
        destination: str,
        secret: str,
        *,
        label: str = "",
        epoch: int = 0,
    ) -> dict[str, Any]:
        plugin = _plugin_id(plugin_id)
        token = _secret(secret)
        host, port = _destination(destination)
        name = _label(label, token)
        authority_epoch = _epoch(epoch)
        credential_id = "cred_" + secrets.token_hex(16)
        now = _now()

        def write(conn: sqlite3.Connection) -> Any:
            count = conn.execute(
                """
                SELECT COUNT(*) FROM service_credentials
                WHERE plugin_id = ? AND state = 'active'
                """,
                (plugin,),
            ).fetchone()[0]
            if count >= _MAX_ACTIVE:
                self._insert_audit(conn, plugin, "", "denied", "", "credential_limit", token)
                return "credential_limit"
            conn.execute(
                """
                INSERT INTO service_credentials (
                    credential_id, plugin_id, host, port, scheme, label, secret,
                    state, generation, authority_epoch, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'https', ?, ?, 'active', 1, ?, ?, ?)
                """,
                (credential_id, plugin, host, port, name, token, authority_epoch, now, now),
            )
            self._insert_audit(
                conn,
                plugin,
                credential_id,
                "issued",
                _destination_text(host, port),
                "active",
                token,
            )
            return _public(credential_id, plugin, host, port, name, "active", 1)

        return self._finish(self._write(write))

    def rotate(self, plugin_id: str, credential_id: str, secret: str) -> dict[str, Any]:
        plugin = _plugin_id(plugin_id)
        credential = _credential_id(credential_id)
        token = _secret(secret)

        def write(conn: sqlite3.Connection) -> Any:
            row = self._owned(conn, plugin, credential, active_only=True)
            if row is None:
                self._insert_audit(conn, plugin, credential, "denied", "", "credential_denied", token)
                return "credential_denied"
            generation = int(row["generation"]) + 1
            now = _now()
            conn.execute(
                """
                UPDATE service_credentials
                SET secret = ?, generation = ?, updated_at = ?
                WHERE credential_id = ? AND plugin_id = ? AND state = 'active'
                """,
                (token, generation, now, credential, plugin),
            )
            self._insert_audit(
                conn,
                plugin,
                credential,
                "rotated",
                _destination_text(row["host"], int(row["port"])),
                "active",
                token,
            )
            return _public(
                credential,
                plugin,
                row["host"],
                int(row["port"]),
                row["label"],
                "active",
                generation,
            )

        result = self._finish(self._write(write))
        self._vacuum()
        return result

    def revoke(self, plugin_id: str, credential_id: str) -> dict[str, Any]:
        plugin = _plugin_id(plugin_id)
        credential = _credential_id(credential_id)

        def write(conn: sqlite3.Connection) -> Any:
            row = self._owned(conn, plugin, credential, active_only=True)
            if row is None:
                self._insert_audit(conn, plugin, credential, "denied", "", "credential_denied", "")
                return "credential_denied"
            now = _now()
            conn.execute(
                """
                UPDATE service_credentials
                SET secret = '', state = 'revoked', updated_at = ?
                WHERE credential_id = ? AND plugin_id = ? AND state = 'active'
                """,
                (now, credential, plugin),
            )
            self._insert_audit(
                conn,
                plugin,
                credential,
                "revoked",
                _destination_text(row["host"], int(row["port"])),
                "revoked",
                str(row["secret"]),
            )
            return _public(
                credential,
                plugin,
                row["host"],
                int(row["port"]),
                row["label"],
                "revoked",
                int(row["generation"]),
            )

        result = self._finish(self._write(write))
        self._vacuum()
        return result

    def revoke_plugin(self, plugin_id: str) -> int:
        """Wipe every active secret for one plugin. A later exchange does not dial."""
        plugin = _plugin_id(plugin_id)

        def write(conn: sqlite3.Connection) -> int:
            rows = conn.execute(
                """
                SELECT credential_id, host, port, secret
                FROM service_credentials
                WHERE plugin_id = ? AND state = 'active'
                """,
                (plugin,),
            ).fetchall()
            now = _now()
            for row in rows:
                conn.execute(
                    """
                    UPDATE service_credentials
                    SET secret = '', state = 'revoked', updated_at = ?
                    WHERE credential_id = ? AND plugin_id = ? AND state = 'active'
                    """,
                    (now, row["credential_id"], plugin),
                )
                self._insert_audit(
                    conn,
                    plugin,
                    str(row["credential_id"]),
                    "revoked",
                    _destination_text(str(row["host"]), int(row["port"])),
                    "revoked",
                    str(row["secret"]),
                )
            return len(rows)

        count = int(self._write(write))
        if count:
            self._vacuum()
        return count

    def credentials(self, plugin_id: str) -> list[dict[str, Any]]:
        plugin = _plugin_id(plugin_id)

        def read(conn: sqlite3.Connection) -> list[dict[str, Any]]:
            rows = conn.execute(
                """
                SELECT credential_id, plugin_id, host, port, label, state, generation
                FROM service_credentials
                WHERE plugin_id = ?
                ORDER BY created_at, credential_id
                """,
                (plugin,),
            ).fetchall()
            return [
                _public(
                    row["credential_id"],
                    row["plugin_id"],
                    row["host"],
                    int(row["port"]),
                    row["label"],
                    row["state"],
                    int(row["generation"]),
                )
                for row in rows
            ]

        result = self._read(read)
        return result

    def audit_events(self, plugin_id: str) -> list[dict[str, str]]:
        plugin = _plugin_id(plugin_id)

        def read(conn: sqlite3.Connection) -> list[dict[str, str]]:
            rows = conn.execute(
                """
                SELECT credential_id, event_kind, destination, outcome, created_at
                FROM credential_audit
                WHERE plugin_id = ?
                ORDER BY audit_id
                """,
                (plugin,),
            ).fetchall()
            secrets_held = [
                str(item["secret"])
                for item in conn.execute(
                    "SELECT secret FROM service_credentials WHERE plugin_id = ? AND secret != ''",
                    (plugin,),
                ).fetchall()
            ]
            events = []
            for row in rows:
                item = {
                    "credential_id": str(row["credential_id"]),
                    "event_kind": str(row["event_kind"]),
                    "destination": str(row["destination"]),
                    "outcome": str(row["outcome"]),
                    "created_at": str(row["created_at"]),
                }
                for token in secrets_held:
                    for key in item:
                        item[key] = _scrub(item[key], token)
                events.append(item)
            return events

        return self._read(read)

    def exchange(
        self,
        plugin_id: str,
        credential_id: str,
        grant: PluginNetworkGrant | dict[str, Any],
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        epoch: int = 0,
        resolve: Callable[[str, int], list[str]],
        transact: Callable[[PluginDial], PluginHttpResult],
    ) -> PluginHttpResponse:
        """Dial with the host secret only when the URL is that credential's https host."""
        plugin = _plugin_id(plugin_id)
        credential = _credential_id(credential_id)
        expected_epoch = _epoch(epoch)

        def snapshot(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = self._owned(conn, plugin, credential, active_only=True)
            if row is None:
                return None
            return {
                "secret": str(row["secret"]),
                "host": str(row["host"]),
                "port": int(row["port"]),
                "generation": int(row["generation"]),
                "epoch": int(row["authority_epoch"] or 0),
            }

        row = self._read(snapshot)
        if row is None:
            self._deny(plugin, credential, "", "credential_denied", "")
            raise PluginCredentialDenied("credential_denied")
        token = row["secret"]
        host = row["host"]
        port = row["port"]
        generation = row["generation"]
        if int(row["epoch"]) != expected_epoch:
            self._deny(plugin, credential, _destination_text(host, port), "credential_denied", token)
            raise PluginCredentialDenied("credential_denied")
        try:
            scheme, dest_host, dest_port = plugin_url_destination(url)
        except PluginNetworkDenied as exc:
            self._deny(plugin, credential, "", exc.code, token)
            raise PluginCredentialDenied(exc.code) from None
        if scheme != "https" or dest_host != host or dest_port != port:
            self._deny(plugin, credential, _destination_text(host, port), "credential_destination", token)
            raise PluginCredentialDenied("credential_destination")
        attached = PluginHostCredential(
            host=host,
            port=port,
            scheme="https",
            authorization="Bearer " + token,
        )

        def guarded(request: PluginDial) -> PluginHttpResult:
            still_active = self._read(
                lambda conn: self._generation(conn, plugin, credential) == generation
            )
            if not still_active:
                raise PluginCredentialDenied("credential_denied")
            return transact(request)

        try:
            result = plugin_network_exchange(
                grant,
                url,
                method=method,
                headers=headers,
                body=body,
                host_credential=attached,
                resolve=resolve,
                transact=guarded,
            )
        except PluginCredentialDenied as exc:
            self._deny(plugin, credential, _destination_text(host, port), exc.code, token)
            raise
        except PluginNetworkDenied as exc:
            self._deny(plugin, credential, _destination_text(host, port), exc.code, token)
            raise PluginCredentialDenied(exc.code) from None
        visible = PluginHttpResponse(
            status=result.status,
            url=_scrub(result.url, token),
            addresses=result.addresses,
            body=_redact_bytes(result.body, token),
            hops=result.hops,
        )
        self._deny(plugin, credential, _destination_text(host, port), str(result.status), token, event_kind="used")
        return visible

    def _create_file(self) -> None:
        if not self.path.exists():
            descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
            os.close(descriptor)
        os.chmod(self.path, 0o600)
        if self.path.is_symlink() or (os.stat(self.path).st_mode & 0o777) != 0o600:
            raise PluginCredentialDenied("store_path_rejected")

    def _create_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS service_credentials (
                credential_id TEXT PRIMARY KEY,
                plugin_id TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                scheme TEXT NOT NULL,
                label TEXT NOT NULL,
                secret TEXT NOT NULL,
                state TEXT NOT NULL,
                generation INTEGER NOT NULL,
                authority_epoch INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        columns = {row[1] for row in conn.execute("PRAGMA table_info(service_credentials)")}
        if "authority_epoch" not in columns:
            conn.execute(
                "ALTER TABLE service_credentials ADD COLUMN authority_epoch INTEGER NOT NULL DEFAULT 0"
            )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS credential_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                plugin_id TEXT NOT NULL,
                credential_id TEXT NOT NULL,
                event_kind TEXT NOT NULL,
                destination TEXT NOT NULL,
                outcome TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

    def _connect(self) -> sqlite3.Connection:
        previous = os.umask(0o177)
        try:
            conn = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        finally:
            os.umask(previous)
        conn.row_factory = sqlite3.Row
        return conn

    def _write(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                result = fn(conn)
                conn.execute("COMMIT")
                return result
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
                self._chmod()

    def _read(self, fn: Callable[[sqlite3.Connection], Any]) -> Any:
        with self._lock:
            conn = self._connect()
            try:
                return fn(conn)
            except sqlite3.Error:
                raise PluginCredentialDenied("store_unavailable") from None
            finally:
                conn.close()

    def _finish(self, result: Any) -> dict[str, Any]:
        if isinstance(result, str):
            raise PluginCredentialDenied(result)
        return result

    def _vacuum(self) -> None:
        with self._lock:
            previous = os.umask(0o177)
            try:
                conn = sqlite3.connect(self.path, isolation_level=None)
                try:
                    conn.execute("VACUUM")
                finally:
                    conn.close()
            finally:
                os.umask(previous)
            self._chmod()

    def _chmod(self) -> None:
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            raise PluginCredentialDenied("store_path_rejected") from None

    def _owned(
        self,
        conn: sqlite3.Connection,
        plugin_id: str,
        credential_id: str,
        *,
        active_only: bool,
    ) -> sqlite3.Row | None:
        row = conn.execute(
            """
            SELECT credential_id, plugin_id, host, port, label, secret, state, generation,
                   authority_epoch
            FROM service_credentials
            WHERE credential_id = ? AND plugin_id = ?
            """,
            (credential_id, plugin_id),
        ).fetchone()
        if row is None:
            return None
        if active_only and row["state"] != "active":
            return None
        return row

    def _generation(self, conn: sqlite3.Connection, plugin_id: str, credential_id: str) -> int | None:
        row = self._owned(conn, plugin_id, credential_id, active_only=True)
        if row is None:
            return None
        return int(row["generation"])

    def _insert_audit(
        self,
        conn: sqlite3.Connection,
        plugin_id: str,
        credential_id: str,
        event_kind: str,
        destination: str,
        outcome: str,
        secret: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO credential_audit (
                plugin_id, credential_id, event_kind, destination, outcome, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                plugin_id,
                credential_id,
                event_kind,
                _scrub(destination, secret),
                _scrub(outcome, secret),
                _now(),
            ),
        )
        conn.execute(
            """
            DELETE FROM credential_audit
            WHERE plugin_id = ? AND audit_id NOT IN (
                SELECT audit_id FROM credential_audit
                WHERE plugin_id = ?
                ORDER BY audit_id DESC
                LIMIT ?
            )
            """,
            (plugin_id, plugin_id, _MAX_AUDIT),
        )

    def _deny(
        self,
        plugin_id: str,
        credential_id: str,
        destination: str,
        outcome: str,
        secret: str,
        *,
        event_kind: str = "denied",
    ) -> None:
        def write(conn: sqlite3.Connection) -> None:
            self._insert_audit(
                conn,
                plugin_id,
                credential_id,
                event_kind,
                destination,
                outcome,
                secret,
            )

        self._write(write)


def _epoch(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 1_000_000:
        raise PluginCredentialDenied("credential_rejected")
    return value


def _public(
    credential_id: str,
    plugin_id: str,
    host: str,
    port: int,
    label: str,
    state: str,
    generation: int,
) -> dict[str, Any]:
    return {
        "credential_id": credential_id,
        "plugin_id": plugin_id,
        "destination": _destination_text(host, port),
        "scheme": "https",
        "label": label,
        "state": state,
        "generation": generation,
    }
