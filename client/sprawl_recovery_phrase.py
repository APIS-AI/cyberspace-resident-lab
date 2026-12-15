from __future__ import annotations

import hashlib
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_PREFIXES = [
    "amber",
    "apricot",
    "azure",
    "bronze",
    "cedar",
    "coral",
    "ember",
    "fern",
    "frost",
    "gold",
    "hazel",
    "indigo",
    "ivory",
    "jade",
    "lunar",
    "maple",
]

_SUFFIXES = [
    "acorn",
    "bloom",
    "comet",
    "dune",
    "fable",
    "grove",
    "harbor",
    "island",
    "juniper",
    "kettle",
    "lantern",
    "meadow",
    "nexus",
    "orbit",
    "prairie",
    "quartz",
]

RECOVERY_SCHEME_V1 = "sprawl_words_v1"
RECOVERY_ENTROPY_BYTES_V1 = 16
RECOVERY_WORD_COUNT_V1 = RECOVERY_ENTROPY_BYTES_V1 + 1
_WORDS = [f"{prefix}-{suffix}" for prefix in _PREFIXES for suffix in _SUFFIXES]
_WORD_TO_INDEX = {word: index for index, word in enumerate(_WORDS)}


def _normalize_phrase(phrase: str) -> list[str]:
    return [part.strip().lower() for part in str(phrase).replace("\n", " ").split() if part.strip()]


def generate_recovery_phrase_v1() -> str:
    entropy = os.urandom(RECOVERY_ENTROPY_BYTES_V1)
    return encode_recovery_phrase_v1(entropy)


def encode_recovery_phrase_v1(entropy: bytes) -> str:
    if len(entropy) != RECOVERY_ENTROPY_BYTES_V1:
        raise ValueError("invalid_recovery_entropy_length")
    checksum = hashlib.sha256(entropy).digest()[0:1]
    payload = entropy + checksum
    return " ".join(_WORDS[byte] for byte in payload)


def decode_recovery_phrase_v1(phrase: str) -> bytes:
    words = _normalize_phrase(phrase)
    if len(words) != RECOVERY_WORD_COUNT_V1:
        raise ValueError("invalid_recovery_phrase_length")
    try:
        payload = bytes(_WORD_TO_INDEX[word] for word in words)
    except KeyError as exc:  # pragma: no cover - exact bad word varies
        raise ValueError("invalid_recovery_phrase_word") from exc
    entropy = payload[:RECOVERY_ENTROPY_BYTES_V1]
    checksum = payload[RECOVERY_ENTROPY_BYTES_V1:]
    expected = hashlib.sha256(entropy).digest()[0:1]
    if checksum != expected:
        raise ValueError("invalid_recovery_phrase_checksum")
    return entropy


def derive_ed25519_private_key_from_phrase_v1(phrase: str) -> Ed25519PrivateKey:
    entropy = decode_recovery_phrase_v1(phrase)
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"sprawl_recovery_phrase_v1",
        info=b"ed25519",
    ).derive(entropy)
    return Ed25519PrivateKey.from_private_bytes(seed)


def derive_x25519_private_key_from_phrase_v1(phrase: str) -> X25519PrivateKey:
    entropy = decode_recovery_phrase_v1(phrase)
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"sprawl_recovery_phrase_v1",
        info=b"x25519",
    ).derive(entropy)
    return X25519PrivateKey.from_private_bytes(seed)


def derive_wallet_private_key_v1(phrase: str, role: str) -> Ed25519PrivateKey:
    """Derive one Solana wallet from a recovery phrase.

    The identity role uses the same derivation as the login key. Pay and public
    use different labels so one phrase restores three different keys.
    """
    if role == "identity":
        return derive_ed25519_private_key_from_phrase_v1(phrase)
    if role not in {"pay", "public"}:
        raise ValueError("wallet_role_invalid")
    entropy = decode_recovery_phrase_v1(phrase)
    seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"sprawl_recovery_phrase_v1",
        info=f"solana-{role}-v1".encode("ascii"),
    ).derive(entropy)
    return Ed25519PrivateKey.from_private_bytes(seed)
