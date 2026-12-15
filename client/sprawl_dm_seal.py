"""Seal a same-room direct message before a node can see the text.

The node stores this envelope. It does not have either private key, so the
envelope stays ciphertext there. Each identity opens its own copy.
"""

from __future__ import annotations

import base64
import json
import os
from typing import Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

DM_SEAL_ALG = "x25519_aesgcm_v1"
_DM_SEAL_INFO = b"sprawl_room_dm_v1"


def direct_message_aad(
    *,
    room_id: str,
    sender_identity_id: str,
    sender_participant_id: str,
    recipient_participant_id: str,
) -> bytes:
    payload = {
        "recipient_participant_id": str(recipient_participant_id or ""),
        "room_id": str(room_id or ""),
        "sender_identity_id": str(sender_identity_id or ""),
        "sender_participant_id": str(sender_participant_id or ""),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_room_direct_message(
    *,
    plaintext: str,
    recipient_public_keys: Mapping[str, bytes],
    aad: bytes,
) -> str:
    text = str(plaintext or "")
    if not text:
        raise ValueError("direct_message_body_required")
    if not recipient_public_keys:
        raise ValueError("direct_message_recipient_key_required")
    ephemeral = X25519PrivateKey.generate()
    ephemeral_public = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    recipients: list[dict[str, str]] = []
    for identity_id, public_key in recipient_public_keys.items():
        peer = X25519PublicKey.from_public_bytes(public_key)
        shared = ephemeral.exchange(peer)
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=_DM_SEAL_INFO,
        ).derive(shared)
        nonce = os.urandom(12)
        ciphertext = AESGCM(derived).encrypt(nonce, text.encode("utf-8"), aad)
        recipients.append(
            {
                "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                "identity_id": str(identity_id),
                "nonce": base64.b64encode(nonce).decode("ascii"),
            }
        )
    envelope = {
        "alg": DM_SEAL_ALG,
        "ephemeral_public_key": base64.b64encode(ephemeral_public).decode("ascii"),
        "recipients": recipients,
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":"))


def open_room_direct_message(
    *,
    envelope: str,
    identity_id: str,
    private_key: X25519PrivateKey,
    aad: bytes,
) -> str:
    try:
        parsed = json.loads(envelope)
    except json.JSONDecodeError as exc:
        raise ValueError("direct_message_envelope_invalid") from exc
    if not isinstance(parsed, dict) or parsed.get("alg") != DM_SEAL_ALG:
        raise ValueError("direct_message_envelope_invalid")
    try:
        ephemeral_raw = base64.b64decode(
            str(parsed.get("ephemeral_public_key") or "").encode("ascii"),
            validate=True,
        )
        ephemeral = X25519PublicKey.from_public_bytes(ephemeral_raw)
    except Exception as exc:
        raise ValueError("direct_message_envelope_invalid") from exc
    shared = private_key.exchange(ephemeral)
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=_DM_SEAL_INFO,
    ).derive(shared)
    wanted = str(identity_id or "")
    for item in list(parsed.get("recipients") or []):
        if not isinstance(item, dict) or str(item.get("identity_id") or "") != wanted:
            continue
        try:
            nonce = base64.b64decode(str(item.get("nonce") or "").encode("ascii"), validate=True)
            ciphertext = base64.b64decode(str(item.get("ciphertext") or "").encode("ascii"), validate=True)
            return AESGCM(derived).decrypt(nonce, ciphertext, aad).decode("utf-8")
        except Exception as exc:
            raise ValueError("direct_message_open_failed") from exc
    raise ValueError("direct_message_not_for_identity")
