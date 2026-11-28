"""Forensic watermark payload and keyed pseudo-randomness.

Payload (96 bits) = 64-bit random session watermark id || CRC-32 check.
The CRC lets an extractor recognise a correct decode among the thousands of
geometric hypotheses it tries; final confirmation is the ledger commitment
match, which is a 2^-64 event for a wrong id.

The ledger never stores the raw id. It stores
``commit = SHA3-256(tag || session_id || wm_id)``, so knowing the ledger does
not let anyone forge (frame) another recipient's watermark.
"""

from __future__ import annotations

import hashlib
import zlib

from ..util import tagged_hash

ID_BYTES = 8
PAYLOAD_BITS = 96


def shake(key: bytes, label: str, n: int) -> bytes:
    return hashlib.shake_256(len(key).to_bytes(2, "big") + key + label.encode()).digest(n)


def _crc(wm_id: bytes) -> bytes:
    return zlib.crc32(b"pqtrace-wm/v1" + wm_id).to_bytes(4, "big")


def bytes_to_bits(data: bytes) -> list[int]:
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i : i + 8]:
            v = (v << 1) | (b & 1)
        out.append(v)
    return bytes(out)


def whitening(key: bytes) -> list[int]:
    return bytes_to_bits(shake(key, "payload-whitening", PAYLOAD_BITS // 8))


def encode(wm_id: bytes, key: bytes) -> list[int]:
    """wm_id -> whitened 96-bit channel word."""
    if len(wm_id) != ID_BYTES:
        raise ValueError("watermark id must be 8 bytes")
    bits = bytes_to_bits(wm_id + _crc(wm_id))
    return [b ^ w for b, w in zip(bits, whitening(key))]


def decode(channel_bits: list[int], key: bytes) -> bytes | None:
    """Whitened channel word -> wm_id if the CRC checks, else None."""
    raw = bits_to_bytes([b ^ w for b, w in zip(channel_bits, whitening(key))])
    wm_id, crc = raw[:ID_BYTES], raw[ID_BYTES:]
    return wm_id if _crc(wm_id) == crc else None


def crc_ok(raw: bytes) -> bool:
    """raw = unwhitened 12-byte word."""
    return _crc(raw[:ID_BYTES]) == raw[ID_BYTES:]


def chase_decode(soft: list[float], key: bytes, max_flips: int = 12) -> tuple[bytes | None, int]:
    """Soft-decision (Chase-II style) decoding with erasures.

    ``soft[i] > 0`` is evidence for channel bit 1, magnitude is confidence and
    exactly 0 is an erasure (no observation). Erasures are always included in
    the test set (up to 16), then the least reliable bits up to ``max_flips``.
    Returns (wm_id, number_of_bits_flipped) or (None, 0).
    """
    n = len(soft)
    word = 0
    for s in soft:
        word = (word << 1) | (1 if s > 0 else 0)
    white = int.from_bytes(bits_to_bytes(whitening(key)), "big")
    erasures = [i for i in range(n) if soft[i] == 0]
    if len(erasures) > 16:
        return None, 0
    rest = sorted((i for i in range(n) if soft[i] != 0), key=lambda i: abs(soft[i]))
    test = erasures + rest[: max(0, max_flips - len(erasures))]
    masks = [1 << (n - 1 - i) for i in test]
    best = None
    for pattern in range(1 << len(test)):
        w = word
        flips = 0
        p = pattern
        j = 0
        while p:
            if p & 1:
                w ^= masks[j]
                flips += 1
            p >>= 1
            j += 1
        raw = (w ^ white).to_bytes(n // 8, "big")
        wm_id = raw[:ID_BYTES]
        if _crc(wm_id) == raw[ID_BYTES:] and (best is None or flips < best[1]):
            best = (wm_id, flips)
    return best if best else (None, 0)


def keyed_permutation(key: bytes, label: str, n: int) -> list[int]:
    """Deterministic Fisher-Yates permutation driven by SHAKE-256 (portable)."""
    stream = shake(key, "perm:" + label, 4 * n)
    perm = list(range(n))
    for i in range(n - 1, 0, -1):
        r = int.from_bytes(stream[4 * i : 4 * i + 4], "big") % (i + 1)
        perm[i], perm[r] = perm[r], perm[i]
    return perm


def commitment(session_id: str, wm_id: bytes) -> str:
    return tagged_hash("pqtrace/wm-commit/v1", session_id.encode() + b"\x00" + wm_id).hex()
