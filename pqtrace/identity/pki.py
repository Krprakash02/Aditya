"""Offline organisational PKI with post-quantum certificates.

A self-signed ML-DSA-87 root CA (kept offline) issues JSON certificates that
bind a subject name and roles to its ML-DSA verification key and ML-KEM
encapsulation key. Certificates are content-addressed by their SHA3-256
fingerprint, which is what transactions and envelopes reference.
"""

from __future__ import annotations

from ..crypto.keystore import Identity
from ..crypto.pqc import KemPublicKey, VerifyKey
from ..util import PQTraceError, b64d, b64e, canonical, iso_after, now_iso, parse_iso, random_hex, sha3_hex

CERT_TYPE = "pqtrace-cert/v1"
CERT_CTX = "pqtrace/cert/v1"
ROLES = {"ca", "validator", "sender", "recipient", "investigator"}


def _tbs(cert: dict) -> bytes:
    return canonical({k: v for k, v in cert.items() if k != "signature"})


def cert_fp(cert: dict) -> str:
    return sha3_hex(canonical(cert))


def issue_cert(
    ca: Identity,
    ca_cert: dict | None,
    subject_identity: Identity,
    roles: list[str],
    display_name: str = "",
    valid_days: int = 3650,
) -> dict:
    """Issue a certificate for ``subject_identity``. ``ca_cert`` None => self-signed root."""
    bad = set(roles) - ROLES
    if bad:
        raise PQTraceError(f"unknown roles {sorted(bad)}")
    cert = {
        "type": CERT_TYPE,
        "serial": random_hex(16),
        "subject": subject_identity.subject,
        "display_name": display_name or subject_identity.subject,
        "roles": sorted(roles),
        "sig_alg": subject_identity.sig.alg,
        "sig_pk": subject_identity.sig.public.to_b64(),
        "not_before": now_iso(),
        "not_after": iso_after(valid_days * 86400),
        "issuer": ca.subject,
        "issuer_fp": cert_fp(ca_cert) if ca_cert else None,
    }
    if subject_identity.kem:
        cert["kem_alg"] = subject_identity.kem.alg
        cert["kem_pk"] = subject_identity.kem.public.to_b64()
    cert["signature"] = b64e(ca.sig.sign(_tbs(cert), CERT_CTX))
    return cert


def sig_key(cert: dict) -> VerifyKey:
    return VerifyKey.from_b64(cert["sig_alg"], cert["sig_pk"])


def kem_key(cert: dict) -> KemPublicKey:
    if "kem_pk" not in cert:
        raise PQTraceError(f"certificate for {cert['subject']} has no KEM key")
    return KemPublicKey.from_b64(cert["kem_alg"], cert["kem_pk"])


def verify_root(root: dict) -> None:
    if root.get("type") != CERT_TYPE or "ca" not in root.get("roles", []):
        raise PQTraceError("not a root CA certificate")
    if root.get("issuer_fp") is not None or root["issuer"] != root["subject"]:
        raise PQTraceError("root CA certificate must be self-signed")
    if not sig_key(root).verify(b64d(root["signature"]), _tbs(root), CERT_CTX):
        raise PQTraceError("root CA self-signature invalid")


def verify_cert(cert: dict, root: dict, at: str | None = None, role: str | None = None) -> None:
    """Verify issuance by ``root``, validity window at time ``at`` and optional role."""
    if cert.get("type") != CERT_TYPE:
        raise PQTraceError("not a PQ-Trace certificate")
    if cert_fp(cert) == cert_fp(root):
        verify_root(root)
    else:
        if cert.get("issuer_fp") != cert_fp(root):
            raise PQTraceError(f"certificate of {cert.get('subject')} not issued by this root CA")
        if not sig_key(root).verify(b64d(cert["signature"]), _tbs(cert), CERT_CTX):
            raise PQTraceError(f"certificate signature of {cert.get('subject')} invalid")
    t = parse_iso(at or now_iso())
    if not (parse_iso(cert["not_before"]) <= t <= parse_iso(cert["not_after"])):
        raise PQTraceError(f"certificate of {cert['subject']} not valid at {at}")
    if role and role not in cert["roles"]:
        raise PQTraceError(f"{cert['subject']} lacks role {role!r}")
