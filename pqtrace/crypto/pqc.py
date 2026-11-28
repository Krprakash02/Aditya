"""NIST post-quantum primitives: ML-KEM (FIPS 203) and ML-DSA (FIPS 204).

Backed by the OpenSSL 4.x implementation bundled in ``cryptography`` -- a
local native library, so no network, cloud KMS or external service is ever
contacted. Default parameter sets follow CNSA 2.0 (Category 5):
ML-KEM-1024 for key establishment and ML-DSA-87 for signatures. The
Category 3 sets (ML-KEM-768 / ML-DSA-65) are also supported.

Private keys are stored as FIPS seeds (ML-KEM: 64-byte d||z, ML-DSA: 32-byte
xi) and re-expanded on load.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from ..util import PQTraceError, b64d, b64e, sha3, sha3_hex

DEFAULT_SIG_ALG = "ML-DSA-87"
DEFAULT_KEM_ALG = "ML-KEM-1024"

_SIG = {
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}
_KEM = {
    "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey),
    "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey),
}


def _sig_classes(alg: str):
    try:
        return _SIG[alg]
    except KeyError:
        raise PQTraceError(f"unsupported signature algorithm {alg!r}") from None


def _kem_classes(alg: str):
    try:
        return _KEM[alg]
    except KeyError:
        raise PQTraceError(f"unsupported KEM algorithm {alg!r}") from None


def _ctx(context: str) -> bytes:
    c = context.encode()
    if len(c) > 255:  # FIPS 204 limit on the context string
        raise PQTraceError("ML-DSA context string longer than 255 bytes")
    return c


@dataclass(frozen=True)
class VerifyKey:
    alg: str
    raw: bytes

    def verify(self, signature: bytes, message: bytes, context: str) -> bool:
        _, pub_cls = _sig_classes(self.alg)
        try:
            pub_cls.from_public_bytes(self.raw).verify(signature, message, _ctx(context))
            return True
        except (InvalidSignature, ValueError):
            return False

    def fingerprint(self) -> str:
        return sha3_hex(self.alg.encode() + b"\x00" + self.raw)

    def to_b64(self) -> str:
        return b64e(self.raw)

    @classmethod
    def from_b64(cls, alg: str, text: str) -> "VerifyKey":
        raw = b64d(text)
        _sig_classes(alg)[1].from_public_bytes(raw)  # validates length / encoding
        return cls(alg, raw)


class SigningKey:
    """ML-DSA private key. Signing uses FIPS 204 domain-separation contexts."""

    def __init__(self, alg: str, seed: bytes):
        priv_cls, _ = _sig_classes(alg)
        self.alg = alg
        self._seed = seed
        self._key = priv_cls.from_seed_bytes(seed)
        self.public = VerifyKey(alg, self._key.public_key().public_bytes_raw())

    @classmethod
    def generate(cls, alg: str = DEFAULT_SIG_ALG) -> "SigningKey":
        priv_cls, _ = _sig_classes(alg)
        return cls(alg, priv_cls.generate().private_bytes_raw())

    def sign(self, message: bytes, context: str) -> bytes:
        return self._key.sign(message, _ctx(context))

    def seed(self) -> bytes:
        return self._seed


@dataclass(frozen=True)
class KemPublicKey:
    alg: str
    raw: bytes

    def encapsulate(self) -> tuple[bytes, bytes]:
        """Returns (shared_secret, ciphertext)."""
        _, pub_cls = _kem_classes(self.alg)
        return pub_cls.from_public_bytes(self.raw).encapsulate()

    def fingerprint(self) -> str:
        return sha3_hex(self.alg.encode() + b"\x00" + self.raw)

    def to_b64(self) -> str:
        return b64e(self.raw)

    @classmethod
    def from_b64(cls, alg: str, text: str) -> "KemPublicKey":
        raw = b64d(text)
        _kem_classes(alg)[1].from_public_bytes(raw)
        return cls(alg, raw)


class KemPrivateKey:
    def __init__(self, alg: str, seed: bytes):
        priv_cls, _ = _kem_classes(alg)
        self.alg = alg
        self._seed = seed
        self._key = priv_cls.from_seed_bytes(seed)
        self.public = KemPublicKey(alg, self._key.public_key().public_bytes_raw())

    @classmethod
    def generate(cls, alg: str = DEFAULT_KEM_ALG) -> "KemPrivateKey":
        priv_cls, _ = _kem_classes(alg)
        return cls(alg, priv_cls.generate().private_bytes_raw())

    def decapsulate(self, ciphertext: bytes) -> bytes:
        try:
            return self._key.decapsulate(ciphertext)
        except ValueError as e:
            raise PQTraceError(f"ML-KEM decapsulation failed: {e}") from None

    def seed(self) -> bytes:
        return self._seed


# Pinned regression vectors: public-key digests for fixed seeds, recorded from
# this implementation. Keygen-from-seed is deterministic per FIPS 203/204, so
# a substituted or broken backend is caught at start-up.
_PINNED = {
    ("ML-DSA-87", bytes(range(32))): "e6cf50a9c2fa5234f59949ff61f8161db4d629532127f4aefa8bb10811ecfb1e",
    ("ML-KEM-1024", bytes(range(64))): "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535",
}


def self_test() -> dict:
    """Power-on self-test: pairwise consistency for every parameter set plus
    deterministic keygen checks. Raises PQTraceError on any failure."""
    results = {}
    for alg in _SIG:
        k = SigningKey.generate(alg)
        msg = b"pqtrace self-test"
        sig = k.sign(msg, "selftest")
        ok = k.public.verify(sig, msg, "selftest")
        bad_ctx = k.public.verify(sig, msg, "other")
        bad_msg = k.public.verify(sig, msg + b"!", "selftest")
        if not ok or bad_ctx or bad_msg:
            raise PQTraceError(f"{alg} pairwise consistency test failed")
        results[alg] = "ok"
    for alg in _KEM:
        k = KemPrivateKey.generate(alg)
        ss, ct = k.public.encapsulate()
        if k.decapsulate(ct) != ss or len(ss) != 32:
            raise PQTraceError(f"{alg} pairwise consistency test failed")
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        if k.decapsulate(tampered) == ss:  # implicit rejection must change the key
            raise PQTraceError(f"{alg} implicit-rejection test failed")
        results[alg] = "ok"
    for (alg, seed), expected in _PINNED.items():
        pub = (SigningKey(alg, seed).public.raw if alg in _SIG else KemPrivateKey(alg, seed).public.raw)
        digest = sha3(pub).hex()
        if digest != expected:
            raise PQTraceError(f"{alg} deterministic keygen vector mismatch")
        results[f"{alg}-keygen-vector"] = "ok"
    return results
