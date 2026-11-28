"""Shamir secret sharing over GF(2^8), applied byte-wise.

Used to split each document's *escrow half-key* across the ledger validators
so that no single validator (or administrator) can release it alone. Any
``threshold`` shares reconstruct the secret; fewer reveal nothing.
"""

from __future__ import annotations

import os

from ..util import PQTraceError

# GF(2^8) with the AES polynomial x^8 + x^4 + x^3 + x + 1, generator 3.
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x ^= (_x << 1) ^ (0x11B if _x & 0x80 else 0)  # multiply by 3
    _x &= 0xFF
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _div(a: int, b: int) -> int:
    if b == 0:
        raise ZeroDivisionError
    if a == 0:
        return 0
    return _EXP[(_LOG[a] - _LOG[b]) % 255]


def split(secret: bytes, n: int, k: int) -> list[tuple[int, bytes]]:
    """Split ``secret`` into ``n`` shares (x = 1..n), any ``k`` of which recover it."""
    if not 1 <= k <= n <= 255:
        raise PQTraceError("invalid Shamir parameters")
    coeffs = [os.urandom(k - 1) for _ in secret]  # random polynomial per byte
    shares = []
    for x in range(1, n + 1):
        out = bytearray()
        for i, s in enumerate(secret):
            y, xp = s, 1
            for c in coeffs[i]:
                xp = _mul(xp, x)
                y ^= _mul(c, xp)
            out.append(y)
        shares.append((x, bytes(out)))
    return shares


def combine(shares: list[tuple[int, bytes]], k: int) -> bytes:
    """Lagrange interpolation at x = 0 using the first ``k`` distinct shares."""
    uniq: dict[int, bytes] = {}
    for x, y in shares:
        uniq.setdefault(x, y)
    if len(uniq) < k:
        raise PQTraceError(f"need {k} distinct shares, have {len(uniq)}")
    pts = list(uniq.items())[:k]
    length = len(pts[0][1])
    if any(len(y) != length for _, y in pts):
        raise PQTraceError("inconsistent share lengths")
    out = bytearray(length)
    for j, (xj, yj) in enumerate(pts):
        # basis polynomial l_j(0) = prod_{m != j} x_m / (x_m - x_j); subtraction is XOR
        num, den = 1, 1
        for m, (xm, _) in enumerate(pts):
            if m != j:
                num = _mul(num, xm)
                den = _mul(den, xm ^ xj)
        lj = _div(num, den)
        for i in range(length):
            out[i] ^= _mul(yj[i], lj)
    return bytes(out)
