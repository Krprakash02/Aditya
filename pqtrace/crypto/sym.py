"""Symmetric primitives: AES-256-GCM (SP 800-38D) and HKDF-SHA3-256 (SP 800-56C).

AES-256 retains ~128-bit security against Grover-style quantum search, so it
is paired with ML-KEM for a fully post-quantum hybrid-free construction.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..util import PQTraceError


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA3_256(), length=length, salt=salt, info=info).derive(ikm)


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Returns (nonce, ciphertext||tag). A fresh 96-bit random nonce per call."""
    if len(key) != 32:
        raise PQTraceError("AES-256-GCM requires a 32-byte key")
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_encrypt_nonce(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt with a caller-chosen fresh nonce (used when the nonce must be
    bound inside the associated data, e.g. the signed envelope header)."""
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag:
        raise PQTraceError("AES-256-GCM authentication failed (wrong key or tampered data)") from None
