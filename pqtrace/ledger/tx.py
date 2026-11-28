"""Ledger transactions: construction, signing and signature verification.

Every transaction is signed with the submitter's ML-DSA key over the
canonical encoding of (version, type, body, signer, signer cert, chain id),
using a FIPS 204 context string per transaction type. A DECRYPT_RECORD is
therefore a non-repudiable statement by the recipient: *"I, holder of this
certified key, opened document D in session S, and my copy carries the
watermark committed to by C."*
"""

from __future__ import annotations

from ..crypto.keystore import Identity
from ..crypto.pqc import VerifyKey
from ..util import PQTraceError, b64d, b64e, canonical

TX_TYPES = ("CERT_REGISTER", "CERT_REVOKE", "DOC_REGISTER", "DECRYPT_RECORD", "DECRYPT_RECEIPT")


def _signing_bytes(tx: dict, chain_id: str) -> bytes:
    return canonical({"v": tx["v"], "type": tx["type"], "body": tx["body"], "signer": tx["signer"],
                      "signer_cert_fp": tx["signer_cert_fp"], "chain_id": chain_id})


def ctx_for(tx_type: str) -> str:
    return "pqtrace/tx/" + tx_type


def make_tx(ident: Identity, cert_fp: str, tx_type: str, body: dict, chain_id: str) -> dict:
    if tx_type not in TX_TYPES:
        raise PQTraceError(f"unknown transaction type {tx_type}")
    tx = {"v": 1, "type": tx_type, "body": body, "signer": ident.subject, "signer_cert_fp": cert_fp}
    tx["sig"] = b64e(ident.sig.sign(_signing_bytes(tx, chain_id), ctx_for(tx_type)))
    return tx


def verify_tx_signature(tx: dict, key: VerifyKey, chain_id: str) -> bool:
    try:
        return key.verify(b64d(tx["sig"]), _signing_bytes(tx, chain_id), ctx_for(tx["type"]))
    except (KeyError, ValueError):
        return False


def check_shape(tx: dict) -> None:
    if not isinstance(tx, dict) or set(tx) != {"v", "type", "body", "signer", "signer_cert_fp", "sig"}:
        raise PQTraceError("malformed transaction")
    if tx["v"] != 1 or tx["type"] not in TX_TYPES or not isinstance(tx["body"], dict):
        raise PQTraceError("unsupported transaction version/type")
