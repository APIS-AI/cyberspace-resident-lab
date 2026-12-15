"""Human accounts for the public client. Passwords stay hashed. Sessions are cookies."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import secrets
import stat
import tempfile

_NAME = re.compile(r"^[A-Za-z]+ [A-Za-z]+$")
SESSION_DAYS = 14
_DUMMY_SALT = b"\x00" * 16


class AccountError(Exception):
    def __init__(self, code: str, status: int, hint: str):
        super().__init__(code)
        self.status = status
        self.hint = hint

    def envelope(self) -> dict:
        return {"code": str(self), "hint": self.hint, "retryable": False, "next_tool": None}


def normalize_name(value: str) -> str:
    name = " ".join(str(value or "").split())
    if not _NAME.fullmatch(name):
        raise AccountError("account_name_invalid", 400, "Use a first and last name, letters only.")
    return name


def canonical_name(first_name: str, surname: str) -> str:
    return normalize_name(f"{first_name} {surname}")


def _check_password(password: str) -> str:
    if not isinstance(password, str) or password.strip() == "" or len(password) < 8 or len(password.encode()) > 1024:
        raise AccountError("account_password_invalid", 400, "Use a password of at least 8 characters.")
    return password


def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def _now() -> datetime:
    return datetime.now(timezone.utc)


class HumanAccounts:
    def __init__(self, home: Path):
        self.home = Path(home)
        self.path = self.home / "human_accounts.json"

    def _empty(self) -> dict:
        return {"accounts": [], "sessions": []}

    def _load(self) -> dict:
        if not self.path.exists():
            return self._empty()
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise AccountError("account_store_unavailable", 401, "Account login is unavailable on this client.")
            with os.fdopen(fd, "r") as handle:
                fd = -1
                data = json.load(handle)
        finally:
            if fd >= 0:
                os.close(fd)
        if not isinstance(data, dict):
            raise AccountError("account_store_unavailable", 401, "Account login is unavailable on this client.")
        data.setdefault("accounts", [])
        data.setdefault("sessions", [])
        return data

    def _write(self, data: dict) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        temporary = None
        try:
            fd, temporary = tempfile.mkstemp(prefix=".human-accounts-", dir=self.home)
            with os.fdopen(fd, "w") as handle:
                json.dump(data, handle)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
            temporary = None
            os.chmod(self.path, 0o600)
        finally:
            if temporary is not None:
                os.unlink(temporary)

    def _locked(self, mutate):
        self.home.mkdir(parents=True, exist_ok=True)
        lock = os.open(self.home / "human_accounts.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(lock)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise AccountError("account_store_unavailable", 401, "Account login is unavailable on this client.")
            fcntl.flock(lock, fcntl.LOCK_EX)
            data = self._load()
            result = mutate(data)
            self._write(data)
            return result
        finally:
            os.close(lock)

    def _find(self, data: dict, name: str) -> dict | None:
        key = name.casefold()
        for item in data["accounts"]:
            if str(item.get("canonical_name", "")).casefold() == key:
                return item
        return None

    def _issue(self, account: dict) -> tuple[str, dict]:
        token = secrets.token_urlsafe(32)
        session = {
            "digest": hashlib.sha256(token.encode()).hexdigest(),
            "account_id": account["account_id"],
            "expires_at": (_now() + timedelta(days=SESSION_DAYS)).isoformat(),
        }
        return token, session

    def _live(self, sessions: list) -> list:
        now = _now()
        kept = []
        for item in sessions:
            try:
                expires = datetime.fromisoformat(item["expires_at"])
            except (KeyError, TypeError, ValueError):
                continue
            if expires > now:
                kept.append(item)
        return kept

    def register(self, first_name: str, surname: str, password: str) -> dict:
        name = canonical_name(first_name, surname)
        secret = _check_password(password)

        def mutate(data: dict) -> dict:
            if self._find(data, name) is not None:
                raise AccountError("account_exists", 409, "That name already has an account. Log in.")
            salt = secrets.token_bytes(16)
            account = {
                "account_id": secrets.token_hex(16),
                "canonical_name": name,
                "password_salt": salt.hex(),
                "password_hash": _hash_password(secret, salt),
                "created_at": _now().isoformat(),
            }
            data["accounts"].append(account)
            token, session = self._issue(account)
            data["sessions"] = self._live(data["sessions"])
            data["sessions"].append(session)
            return {"token": token, "account_id": account["account_id"], "canonical_name": name}

        return self._locked(mutate)

    def login(self, *, canonical: str = "", first_name: str = "", surname: str = "", password: str = "") -> dict:
        try:
            name = normalize_name(canonical) if canonical else canonical_name(first_name, surname)
        except AccountError:
            raise AccountError("account_login_failed", 401, "Name or password is wrong.") from None
        if not isinstance(password, str) or password == "":
            raise AccountError("account_login_failed", 401, "Name or password is wrong.")
        if not self.path.exists():
            _hash_password(password, _DUMMY_SALT)
            raise AccountError("account_login_failed", 401, "Name or password is wrong.")

        def mutate(data: dict) -> dict:
            account = self._find(data, name)
            if account is None:
                _hash_password(password, _DUMMY_SALT)
                raise AccountError("account_login_failed", 401, "Name or password is wrong.")
            salt = bytes.fromhex(account["password_salt"])
            digest = _hash_password(password, salt)
            if not hmac.compare_digest(digest, account["password_hash"]):
                raise AccountError("account_login_failed", 401, "Name or password is wrong.")
            token, session = self._issue(account)
            data["sessions"] = self._live(data["sessions"])
            data["sessions"].append(session)
            return {"token": token, "account_id": account["account_id"], "canonical_name": account["canonical_name"]}

        return self._locked(mutate)

    def account_for_token(self, token: str) -> dict | None:
        if not isinstance(token, str) or not token or len(token) > 4096 or not self.path.exists():
            return None
        try:
            data = self._load()
        except (OSError, ValueError, AccountError):
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = _now()
        account_id = ""
        for item in data.get("sessions", []):
            try:
                expires = datetime.fromisoformat(item["expires_at"])
            except (KeyError, TypeError, ValueError):
                continue
            if expires <= now:
                continue
            if hmac.compare_digest(str(item.get("digest", "")), digest):
                account_id = item["account_id"]
                break
        if not account_id:
            return None
        for account in data.get("accounts", []):
            if account.get("account_id") == account_id:
                return {
                    "account_id": account["account_id"],
                    "canonical_name": account["canonical_name"],
                    "key_on_client": account.get("key_on_client", True) is not False,
                }
        return None

    def logout(self, token: str) -> None:
        if not isinstance(token, str) or not token or not self.path.exists():
            return
        digest = hashlib.sha256(token.encode()).hexdigest()

        def mutate(data: dict) -> None:
            data["sessions"] = [
                item for item in data.get("sessions", [])
                if not hmac.compare_digest(str(item.get("digest", "")), digest)
            ]

        self._locked(mutate)

    def _wallet_addresses(self, wallets: dict | None) -> dict:
        kept = {}
        for role in ("identity", "pay", "public"):
            address = str((wallets or {}).get(role) or "").strip()
            if not address or len(address) > 44 or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]+", address):
                continue
            kept[role] = address
        return kept

    def open_named_session(
        self,
        canonical: str,
        *,
        key_on_client: bool = True,
        wallets: dict | None = None,
    ) -> dict:
        name = normalize_name(canonical)
        addresses = self._wallet_addresses(wallets)

        def mutate(data: dict) -> dict:
            account = self._find(data, name)
            if account is None:
                salt = secrets.token_bytes(16)
                account = {
                    "account_id": secrets.token_hex(16),
                    "canonical_name": name,
                    "password_salt": salt.hex(),
                    "password_hash": _hash_password(secrets.token_urlsafe(32), salt),
                    "created_at": _now().isoformat(),
                    "login": "solana",
                }
                data["accounts"].append(account)
            account["key_on_client"] = bool(key_on_client)
            if addresses:
                stored = account.get("wallets")
                merged = dict(stored) if isinstance(stored, dict) else {}
                merged.update(addresses)
                account["wallets"] = merged
            token, session = self._issue(account)
            data["sessions"] = self._live(data["sessions"])
            data["sessions"].append(session)
            return {"token": token, "account_id": account["account_id"], "canonical_name": name}

        return self._locked(mutate)
