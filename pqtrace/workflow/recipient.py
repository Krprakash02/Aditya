"""Recipient workflow: ledger-gated decryption with a per-session forensic watermark.

    1. verify the envelope (sender ML-DSA signature + certificate chain)
    2. create a session: session_id, random 64-bit watermark id, and an
       ephemeral ML-KEM key pair for receiving escrow shares
    3. sign a DECRYPT_RECORD with the recipient's own ML-DSA key. It binds
       recipient, document, envelope hash, session, watermark commitment and
       ephemeral key hash.
    4. wait until the record is committed under a validator quorum certificate
       (verified locally)
    5. collect >= k escrow shares (each ML-DSA-signed by its validator and
       ML-KEM-encrypted to the session key) and rebuild the escrow half E
    6. decapsulate the recipient half R with the recipient's ML-KEM key,
       derive the CEK and decrypt
    7. embed the session watermark (visually identical, forensically unique)
    8. sign and commit a DECRYPT_RECEIPT with the fingerprinted copy's hash
    9. only then release the plaintext to the user
"""

from __future__ import annotations

import os
import platform

from ..crypto import shamir
from ..crypto.keystore import Identity
from ..crypto.pqc import KemPrivateKey
from ..crypto.sym import aead_decrypt
from ..identity.pki import cert_fp, sig_key
from ..ledger.chain import tx_hash
from ..ledger.node import RELEASE_CTX, escrow_release_key
from ..ledger.tx import make_tx
from ..util import PQTraceError, b64d, b64e, canonical, now_iso, random_hex, sha3_hex
from .. import watermark as WM
from ..watermark.payload import commitment
from .envelope import derive_cek, header_sha3, kek, open_content, unpack, verify_header
from .org import Org


def decrypt_document(org: Org, me: Identity, envelope: bytes) -> tuple[bytes, dict]:
    header, ct = unpack(envelope)
    if header["chain_id"] != org.cfg["chain_id"] or header["genesis_hash"] != org.cfg["genesis_hash"]:
        raise PQTraceError("envelope belongs to a different organisation ledger")
    verify_header(header, org.root)
    entry = header["recipients"].get(me.subject)
    if entry is None:
        raise PQTraceError(f"{me.subject} is not a recipient of this document")
    mycert = org.cert(me.subject)
    if sig_key(mycert) != me.sig.public:
        raise PQTraceError("local identity does not match its certificate")

    # ---- session
    media = header["media_type"]
    scheme = WM.scheme_for(media)
    session_id = random_hex(16)
    wm_id = os.urandom(8)
    eph = KemPrivateKey.generate(me.kem.alg)
    record_body = {
        "doc_id": header["doc_id"],
        "header_sha3": header_sha3(header),
        "recipient": me.subject,
        "session_id": session_id,
        "wm_commit": commitment(session_id, wm_id),
        "wm_scheme": scheme,
        "media_type": media,
        "ephemeral_kem_alg": eph.alg,
        "ephemeral_kem_pk_sha3": sha3_hex(eph.public.raw),
        "requested_at": now_iso(),
        "client": {"app": "pqtrace/1.0", "host": platform.node() or "unknown"},
    }
    record = make_tx(me, cert_fp(mycert), "DECRYPT_RECORD", record_body, org.cfg["chain_id"])
    record_receipt = org.client.submit_and_wait(record)
    rtx = tx_hash(record)

    # ---- escrow release (threshold)
    vcerts = org.validator_certs()
    shares = []
    for resp in org.client.release_shares(rtx, eph.alg, eph.public.to_b64()):
        if "error" in resp:
            continue
        vid = resp.get("validator")
        if vid not in vcerts or resp.get("record_tx") != rtx:
            continue
        body = {k: v for k, v in resp.items() if k != "sig"}
        if not sig_key(vcerts[vid]).verify(b64d(resp["sig"]), canonical(body), RELEASE_CTX):
            continue
        ss = eph.decapsulate(b64d(resp["kem_ct"]))
        share = aead_decrypt(escrow_release_key(ss, rtx, vid), b64d(resp["nonce"]), b64d(resp["ct"]),
                             (rtx + "|" + vid).encode())
        shares.append((resp["x"], share))
    k = header["escrow"]["threshold"]
    if len(shares) < k:
        raise PQTraceError(f"only {len(shares)} of the required {k} validators released escrow shares")
    e_half = shamir.combine(shares, k)

    # ---- unwrap recipient half and decrypt
    ss = me.kem.decapsulate(b64d(entry["kem_ct"]))
    r_half = aead_decrypt(kek(ss, header["doc_id"], me.subject), b64d(entry["nonce"]), b64d(entry["wrapped_r"]),
                          (header["doc_id"] + "|" + me.subject).encode())
    plaintext = open_content(header, ct, derive_cek(r_half, e_half, header["doc_id"]))

    # ---- forensic fingerprint
    media_info: dict = {}
    if scheme != "none":
        marked, wm_stats = WM.embed(plaintext, media, wm_id, org.watermark_key())
        if media == "image":
            media_info = {"width": wm_stats["width"], "height": wm_stats["height"]}
    else:
        marked, wm_stats = plaintext, {"warning": "no watermark engine for this media type; ledger + hash only"}

    receipt_body = {
        "record_tx": rtx,
        "session_id": session_id,
        "output_sha3": sha3_hex(marked),
        "output_size": len(marked),
        "media_info": media_info,
        "completed_at": now_iso(),
    }
    receipt = make_tx(me, cert_fp(mycert), "DECRYPT_RECEIPT", receipt_body, org.cfg["chain_id"])
    receipt_proof = org.client.submit_and_wait(receipt)
    return marked, {
        "doc_id": header["doc_id"],
        "filename": header["filename"],
        "session_id": session_id,
        "record_tx": rtx,
        "record_height": record_receipt["proof"]["height"],
        "receipt_tx": tx_hash(receipt),
        "receipt_height": receipt_proof["proof"]["height"],
        "watermark": {"scheme": scheme, **{k: v for k, v in wm_stats.items()}},
        "escrow_shares": len(shares),
        "output_sha3": receipt_body["output_sha3"],
    }
