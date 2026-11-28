"""Local, passphrase-protected identity keystore (no cloud KMS).

The file holds the ML-DSA and ML-KEM *seeds* encrypted with AES-256-GCM under
a key derived by PBKDF2-HMAC-SHA-256 (SP 800-132). In a production air-gapped
deployment this class is the seam where a PKCS#11 HSM or smart card would be
plugged in; nothing else in the code touches raw private key material.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from ..util import PQTraceError, b64d, b64e, canonical, read_json, write_json
from .pqc import DEFAULT_KEM_ALG, DEFAULT_SIG_ALG, KemPrivateKey, SigningKey
from .sym import aead_decrypt, aead_encrypt

KDF_ITERATIONS = 600_000
FAST_KDF_ITERATIONS = 2_000  # tests / demo only (opt-in via env PQTRACE_FAST_KDF=1)


def _iterations() -> int:
    return FAST_KDF_ITERATIONS if os.environ.get("PQTRACE_FAST_KDF") == "1" else KDF_ITERATIONS


def _derive(passphrase: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(
        passphrase.encode("utf-8")
    )


@dataclass
class Identity:
    """An unlocked identity: subject name plus its PQ signing and KEM keys."""

    subject: str
    sig: SigningKey
    kem: KemPrivateKey | None

    @classmethod
    def generate(cls, subject: str, sig_alg: str = DEFAULT_SIG_ALG, kem_alg: str | None = DEFAULT_KEM_ALG):
        return cls(subject, SigningKey.generate(sig_alg), KemPrivateKey.generate(kem_alg) if kem_alg else None)

    def save(self, path: str | Path, passphrase: str) -> None:
        secret = {"sig_alg": self.sig.alg, "sig_seed": b64e(self.sig.seed())}
        if self.kem:
            secret.update({"kem_alg": self.kem.alg, "kem_seed": b64e(self.kem.seed())})
        salt = os.urandom(16)
        iters = _iterations()
        aad = canonical({"subject": self.subject, "v": 1})
        nonce, ct = aead_encrypt(_derive(passphrase, salt, iters), canonical(secret), aad)
        write_json(
            path,
            {
                "type": "pqtrace-keystore/v1",
                "subject": self.subject,
                "kdf": {"alg": "PBKDF2-HMAC-SHA256", "iterations": iters, "salt": b64e(salt)},
                "aead": {"alg": "AES-256-GCM", "nonce": b64e(nonce)},
                "ciphertext": b64e(ct),
            },
            private=True,
        )

    @classmethod
    def load(cls, path: str | Path, passphrase: str) -> "Identity":
        doc = read_json(path)
        if doc.get("type") != "pqtrace-keystore/v1":
            raise PQTraceError(f"{path} is not a PQ-Trace keystore")
        key = _derive(passphrase, b64d(doc["kdf"]["salt"]), int(doc["kdf"]["iterations"]))
        aad = canonical({"subject": doc["subject"], "v": 1})
        try:
            raw = aead_decrypt(key, b64d(doc["aead"]["nonce"]), b64d(doc["ciphertext"]), aad)
        except PQTraceError:
            raise PQTraceError(f"cannot unlock keystore {path}: wrong passphrase or corrupted file") from None
        import json

        secret = json.loads(raw)
        sig = SigningKey(secret["sig_alg"], b64d(secret["sig_seed"]))
        kem = KemPrivateKey(secret["kem_alg"], b64d(secret["kem_seed"])) if "kem_seed" in secret else None
        return cls(doc["subject"], sig, kem)
