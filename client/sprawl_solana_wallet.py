"""Solana keypairs for human login.

An identity wallet signs login. A pay wallet spends. A public wallet receives.
The secret stays with the person. This module does not open a socket or keep a balance.
An export is the three secrets sealed with a password so they can move.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {char: index for index, char in enumerate(_ALPHABET)}
BIND_PREFIX = "cyberspace-wallet-bind-v1"


class WalletError(ValueError):
    pass


def b58encode(data: bytes) -> str:
    zeros = 0
    for byte in data:
        if byte != 0:
            break
        zeros += 1
    number = int.from_bytes(data, "big")
    chars = []
    while number:
        number, remainder = divmod(number, 58)
        chars.append(_ALPHABET[remainder])
    return ("1" * zeros) + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    raw = str(text or "").strip()
    if not raw or len(raw) > 200:
        raise WalletError("wallet_secret_invalid")
    number = 0
    for char in raw:
        try:
            number = number * 58 + _INDEX[char]
        except KeyError as exc:
            raise WalletError("wallet_secret_invalid") from exc
    zeros = 0
    for char in raw:
        if char != "1":
            break
        zeros += 1
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return (b"\x00" * zeros) + body


def wallet_from_private_key(private_key: Ed25519PrivateKey) -> dict[str, str]:
    seed = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "address": b58encode(public),
        "secret": b58encode(seed + public),
        "public_key": base64.b64encode(public).decode("ascii"),
    }


def generate_wallet() -> dict[str, str]:
    return wallet_from_private_key(Ed25519PrivateKey.generate())


def keypair_from_secret(secret: str) -> Ed25519PrivateKey:
    raw = b58decode(secret)
    if len(raw) == 64:
        seed, public = raw[:32], raw[32:]
    elif len(raw) == 32:
        seed, public = raw, b""
    else:
        raise WalletError("wallet_secret_invalid")
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    derived = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if public and derived != public:
        raise WalletError("wallet_secret_invalid")
    return private_key


def normalize_public_key(value: str) -> tuple[str, str]:
    text = str(value or "").strip()
    if not text or len(text) > 128:
        raise WalletError("wallet_public_key_invalid")
    raw = b""
    try:
        decoded = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception:
        decoded = b""
    if len(decoded) == 32:
        raw = decoded
    if not raw:
        try:
            decoded = b58decode(text)
        except WalletError:
            decoded = b""
        if len(decoded) == 32:
            raw = decoded
    if len(raw) != 32:
        raise WalletError("wallet_public_key_invalid")
    return base64.b64encode(raw).decode("ascii"), b58encode(raw)


def bind_message(name: str, address: str, nonce: str) -> str:
    return f"{BIND_PREFIX}\n{name}\n{address}\n{nonce}"


def sign_challenge(private_key: Ed25519PrivateKey, challenge: str) -> str:
    return base64.b64encode(private_key.sign(str(challenge).encode("utf-8"))).decode("ascii")


def verify_challenge(public_key: str, challenge: str, signature: str) -> None:
    if not str(signature or "").strip() or len(str(signature)) > 512:
        raise WalletError("invalid_challenge_signature")
    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(str(public_key).encode("ascii"), validate=True))
        key.verify(base64.b64decode(str(signature).encode("ascii"), validate=True), str(challenge).encode("utf-8"))
    except Exception as exc:
        raise WalletError("invalid_challenge_signature") from exc


_WRAP_AAD = b"cyberspace-wallet-wrap-v1"
_WALLET_ROLES = ("identity", "pay", "public")


def _decode_phrase(phrase: str) -> bytes:
    try:
        from sprawl_recovery_phrase import decode_recovery_phrase_v1
    except ImportError:  # pragma: no cover
        from .sprawl_recovery_phrase import decode_recovery_phrase_v1
    try:
        return decode_recovery_phrase_v1(phrase)
    except ValueError as exc:
        raise WalletError("recovery_phrase_invalid") from exc


def _wrap_key(phrase: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"sprawl_wallet_wrap_v1",
        info=b"wallet-secrets",
    ).derive(_decode_phrase(phrase))


def _secret_fields(item: object) -> dict[str, str]:
    if not isinstance(item, dict):
        raise WalletError("wallet_export_invalid")
    address = str(item.get("address") or "")
    secret = str(item.get("secret") or "")
    public_key = str(item.get("public_key") or "")
    if not address or not secret or not public_key:
        raise WalletError("wallet_export_invalid")
    if len(address) > 64 or len(secret) > 200 or len(public_key) > 128:
        raise WalletError("wallet_export_invalid")
    return {"address": address, "secret": secret, "public_key": public_key}


def wrap_wallet_secrets(phrase: str, wallets: dict[str, dict[str, str]]) -> str:
    """Encrypt the three secrets so the recovery phrase can open them later."""
    body = {
        "v": 1,
        "wallets": {role: _secret_fields(wallets.get(role)) for role in _WALLET_ROLES},
    }
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_wrap_key(phrase)).encrypt(nonce, json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"), _WRAP_AAD)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def unwrap_wallet_secrets(phrase: str, wrapped: str) -> dict[str, dict[str, str]]:
    raw = str(wrapped or "").strip()
    if not raw or len(raw) > 20000:
        raise WalletError("recovery_phrase_invalid")
    try:
        blob = base64.b64decode(raw.encode("ascii"), validate=True)
        if len(blob) < 13:
            raise WalletError("recovery_phrase_invalid")
        nonce, ciphertext = blob[:12], blob[12:]
        plain = AESGCM(_wrap_key(phrase)).decrypt(nonce, ciphertext, _WRAP_AAD)
        body = json.loads(plain)
    except WalletError:
        raise
    except Exception as exc:
        raise WalletError("recovery_phrase_invalid") from exc
    wallets = body.get("wallets") if isinstance(body, dict) else None
    if not isinstance(wallets, dict):
        raise WalletError("recovery_phrase_invalid")
    return {role: _secret_fields(wallets.get(role)) for role in _WALLET_ROLES}


EXPORT_FORMAT = "cyberspace-wallet-export-v1"
_EXPORT_SCRYPT_N = 2**14
_EXPORT_SCRYPT_R = 8
_EXPORT_SCRYPT_P = 1
_EXPORT_ROLES = ("identity", "pay", "public")


def check_export_password(password: str) -> str:
    if not isinstance(password, str) or password.strip() == "" or len(password) < 8 or len(password.encode()) > 1024:
        raise WalletError("wallet_export_password_invalid")
    return password


def _export_wallet(item: dict) -> dict[str, str]:
    if not isinstance(item, dict):
        raise WalletError("wallet_export_invalid")
    secret = str(item.get("secret") or "")
    derived = wallet_from_private_key(keypair_from_secret(secret))
    stated_public = str(item.get("public_key") or "").strip()
    stated_address = str(item.get("address") or "").strip()
    if stated_public and stated_public != derived["public_key"]:
        raise WalletError("wallet_export_invalid")
    if stated_address and stated_address != derived["address"]:
        raise WalletError("wallet_export_invalid")
    return derived


def export_wallet_document(payload: dict, password: str) -> str:
    """Seal the three wallet secrets. The password is not stored."""
    check_export_password(password)
    if not isinstance(payload, dict):
        raise WalletError("wallet_export_invalid")
    name = str(payload.get("canonical_name") or "").strip()
    wallets = payload.get("wallets")
    if not name or not isinstance(wallets, dict):
        raise WalletError("wallet_export_invalid")
    sealed = {role: _export_wallet(wallets.get(role)) for role in _EXPORT_ROLES}
    body = {"format": EXPORT_FORMAT, "canonical_name": name, "wallets": sealed}
    wrap = str(payload.get("recovery_wrap") or "").strip()
    if wrap:
        if len(wrap) > 12000:
            raise WalletError("wallet_export_invalid")
        body["recovery_wrap"] = wrap
    plain = json.dumps(body, separators=(",", ":")).encode("utf-8")
    salt_bytes = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_bytes,
        n=_EXPORT_SCRYPT_N,
        r=_EXPORT_SCRYPT_R,
        p=_EXPORT_SCRYPT_P,
        dklen=32,
    )
    ciphertext = AESGCM(key).encrypt(nonce, plain, EXPORT_FORMAT.encode("ascii"))
    return json.dumps(
        {
            "format": EXPORT_FORMAT,
            "kdf": "scrypt",
            "n": _EXPORT_SCRYPT_N,
            "r": _EXPORT_SCRYPT_R,
            "p": _EXPORT_SCRYPT_P,
            "salt": base64.b64encode(salt_bytes).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        },
        separators=(",", ":"),
    )


def open_wallet_document(document: str, password: str) -> dict:
    """Open a sealed export. A wrong password does not return the secrets."""
    check_export_password(password)
    if not isinstance(document, str) or len(document) < 20 or len(document) > 20000:
        raise WalletError("wallet_export_invalid")
    try:
        outer = json.loads(document)
    except json.JSONDecodeError as exc:
        raise WalletError("wallet_export_invalid") from exc
    if not isinstance(outer, dict) or outer.get("format") != EXPORT_FORMAT or outer.get("kdf") != "scrypt":
        raise WalletError("wallet_export_invalid")
    if (
        outer.get("n") != _EXPORT_SCRYPT_N
        or outer.get("r") != _EXPORT_SCRYPT_R
        or outer.get("p") != _EXPORT_SCRYPT_P
    ):
        raise WalletError("wallet_export_invalid")
    try:
        salt = base64.b64decode(str(outer.get("salt") or ""), validate=True)
        nonce = base64.b64decode(str(outer.get("nonce") or ""), validate=True)
        ciphertext = base64.b64decode(str(outer.get("ciphertext") or ""), validate=True)
    except Exception as exc:
        raise WalletError("wallet_export_invalid") from exc
    if len(salt) != 16 or len(nonce) != 12 or not ciphertext or len(ciphertext) > 16000:
        raise WalletError("wallet_export_invalid")
    key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_EXPORT_SCRYPT_N,
        r=_EXPORT_SCRYPT_R,
        p=_EXPORT_SCRYPT_P,
        dklen=32,
    )
    try:
        plain = AESGCM(key).decrypt(nonce, ciphertext, EXPORT_FORMAT.encode("ascii"))
    except InvalidTag as exc:
        raise WalletError("wallet_export_password_mismatch") from exc
    if len(plain) > 16000:
        raise WalletError("wallet_export_invalid")
    try:
        opened = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WalletError("wallet_export_invalid") from exc
    if not isinstance(opened, dict) or opened.get("format") != EXPORT_FORMAT:
        raise WalletError("wallet_export_invalid")
    wallets = opened.get("wallets")
    name = str(opened.get("canonical_name") or "").strip()
    if not name or not isinstance(wallets, dict):
        raise WalletError("wallet_export_invalid")
    opened_wallets = {
        "canonical_name": name,
        "wallets": {role: _export_wallet(wallets.get(role)) for role in _EXPORT_ROLES},
    }
    wrap = str(opened.get("recovery_wrap") or "").strip()
    if wrap:
        opened_wallets["recovery_wrap"] = wrap
    return opened_wallets
