"""Broadcast-encryption envelope (``.pqt``) and sender workflow.

The document is encrypted once with AES-256-GCM under a content key that is
*split by construction* into two independent halves::

    CEK = HKDF-SHA3-256(R || E, salt = doc_id, info = "pqtrace/cek/v1")

* ``R`` (recipient half) is wrapped individually for each recipient with
  ML-KEM-1024 -> HKDF -> AES-256-GCM.
* ``E`` (escrow half) is Shamir-split k-of-n across the ledger validators,
  each share ML-KEM-encrypted to one validator and published in the
  DOC_REGISTER transaction.

A recipient therefore cannot decrypt until a quorum of validators releases
E, and validators only do so for a recipient-signed decryption record that
is already committed to the ledger: **no decryption without an immutable,
signed audit record**. Validators never learn R, so even all of them
colluding cannot read the document.
"""

from __future__ import annotations

import json
import os
import struct

from ..crypto import shamir
from ..crypto.keystore import Identity
from ..crypto.sym import aead_decrypt, aead_encrypt, aead_encrypt_nonce, hkdf
from ..identity.pki import cert_fp, kem_key, sig_key, verify_cert
from ..ledger.chain import tx_hash
from ..ledger.node import escrow_share_key
from ..ledger.tx import make_tx
from ..util import PQTraceError, b64d, b64e, canonical, now_iso, random_hex, sha3_hex, tagged_hash
from ..watermark import detect_media
from .org import Org

MAGIC = b"PQTRACE\x01"
ENV_CTX = "pqtrace/envelope/v1"


def derive_cek(r: bytes, e: bytes, doc_id: str) -> bytes:
    return hkdf(r + e, bytes.fromhex(doc_id), b"pqtrace/cek/v1")


def kek(ss: bytes, doc_id: str, recipient: str) -> bytes:
    return hkdf(ss, bytes.fromhex(doc_id), b"pqtrace/kek/v1|" + recipient.encode())


def content_aad(header: dict) -> bytes:
    core = {k: v for k, v in header.items() if k not in ("signature", "ciphertext_sha3")}
    return tagged_hash("pqtrace/envelope-aad", canonical(core))


def pack(header: dict, ciphertext: bytes) -> bytes:
    h = canonical(header)
    return MAGIC + struct.pack(">I", len(h)) + h + ciphertext


def unpack(data: bytes) -> tuple[dict, bytes]:
    if not data.startswith(MAGIC):
        raise PQTraceError("not a PQ-Trace envelope")
    (n,) = struct.unpack(">I", data[8:12])
    header = json.loads(data[12 : 12 + n])
    ct = data[12 + n :]
    if sha3_hex(ct) != header.get("ciphertext_sha3"):
        raise PQTraceError("envelope ciphertext hash mismatch (corrupted or tampered)")
    return header, ct


def header_sha3(header: dict) -> str:
    return sha3_hex(canonical(header))


def verify_header(header: dict, root: dict) -> dict:
    """Verify the sender's ML-DSA signature and certificate; returns sender cert."""
    scert = header["sender_cert"]
    verify_cert(scert, root, at=header["created"], role="sender")
    if cert_fp(scert) != header["sender_cert_fp"] or scert["subject"] != header["sender"]:
        raise PQTraceError("sender certificate mismatch")
    body = canonical({k: v for k, v in header.items() if k != "signature"})
    if not sig_key(scert).verify(b64d(header["signature"]), body, ENV_CTX):
        raise PQTraceError("envelope sender signature invalid")
    return scert


def encrypt_document(org: Org, sender: Identity, plaintext: bytes, recipients: list[str], filename: str,
                     label: str = "") -> tuple[bytes, dict]:
    """Encrypt once for many recipients, register on the ledger, return (envelope, receipt)."""
    scert = org.cert(sender.subject)
    if "sender" not in scert["roles"]:
        raise PQTraceError(f"{sender.subject} is not authorised to send")
    params = org.genesis["params"]
    doc_id = random_hex(16)
    r_half, e_half = os.urandom(32), os.urandom(32)
    cek = derive_cek(r_half, e_half, doc_id)

    entries = {}
    for rid in sorted(set(recipients)):
        rcert = org.cert(rid)
        verify_cert(rcert, org.root, role="recipient")
        ss, kct = kem_key(rcert).encapsulate()
        nonce, wrapped = aead_encrypt(kek(ss, doc_id, rid), r_half, (doc_id + "|" + rid).encode())
        entries[rid] = {"cert_fp": cert_fp(rcert), "kem_alg": rcert["kem_alg"], "kem_ct": b64e(kct),
                        "nonce": b64e(nonce), "wrapped_r": b64e(wrapped)}

    vcerts = org.validator_certs()
    shares = {}
    for (x, share), vid in zip(shamir.split(e_half, len(vcerts), params["escrow_threshold"]), sorted(vcerts)):
        ss, kct = kem_key(vcerts[vid]).encapsulate()
        nonce, ct = aead_encrypt(escrow_share_key(ss, doc_id, vid), share, (doc_id + "|" + vid).encode())
        shares[vid] = {"x": x, "kem_ct": b64e(kct), "nonce": b64e(nonce), "ct": b64e(ct)}

    media = detect_media(plaintext, filename)
    header = {
        "type": "pqtrace-envelope/v1",
        "doc_id": doc_id,
        "chain_id": org.cfg["chain_id"],
        "genesis_hash": org.cfg["genesis_hash"],
        "filename": os.path.basename(filename),
        "media_type": media,
        "label": label,
        "created": now_iso(),
        "sender": sender.subject,
        "sender_cert_fp": cert_fp(scert),
        "sender_cert": scert,
        "recipients": entries,
        "escrow": {"threshold": params["escrow_threshold"], "validators": sorted(vcerts)},
        "aead": {"alg": "AES-256-GCM", "nonce": b64e(os.urandom(12))},
    }
    ct = aead_encrypt_nonce(cek, b64d(header["aead"]["nonce"]), plaintext, content_aad(header))
    header["ciphertext_sha3"] = sha3_hex(ct)
    header["signature"] = b64e(sender.sig.sign(canonical(header), ENV_CTX))

    body = {
        "doc_id": doc_id,
        "header_sha3": header_sha3(header),
        "ciphertext_sha3": header["ciphertext_sha3"],
        "sender": sender.subject,
        "recipients": sorted(entries),
        "label": label,
        "media_type": media,
        "created": header["created"],
        "escrow": {"threshold": params["escrow_threshold"], "shares": shares},
    }
    tx = make_tx(sender, cert_fp(scert), "DOC_REGISTER", body, org.cfg["chain_id"])
    receipt = org.client.submit_and_wait(tx)
    return pack(header, ct), {"doc_id": doc_id, "tx_hash": tx_hash(tx), "height": receipt["proof"]["height"],
                              "recipients": sorted(entries), "media_type": media}


def open_content(header: dict, ct: bytes, cek: bytes) -> bytes:
    return aead_decrypt(cek, b64d(header["aead"]["nonce"]), ct, content_aad(header))
