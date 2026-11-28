"""Forensic attribution of a leaked copy and offline evidence verification.

``trace`` (investigator workstation, inside the air gap):
  1. download the ledger from the validators and re-verify every block, QC
     and transaction locally, so no single node (or its admin) is trusted
  2. exact-copy check: SHA3-256 of the leak against committed receipts
  3. blind watermark extraction (text / DOCX / PDF / image, with geometric
     re-synchronisation hints taken from ledger receipts)
  4. match: SHA3(session_id || wm_id) == wm_commit of a signed record
  5. assemble a self-contained evidence bundle (record + receipt + document
     registration, each with Merkle proof and commit QC, certificates,
     genesis, cross-validator observations) and sign it with the
     investigator's ML-DSA key (chain of custody)

``verify_evidence`` (anyone - court, auditor - fully offline) checks every
link with nothing but the pinned root-CA fingerprint.
"""

from __future__ import annotations

from ..crypto.keystore import Identity
from ..identity.pki import cert_fp, sig_key, verify_cert
from ..ledger.chain import (
    ValidatorSet,
    block_hash,
    genesis_hash,
    merkle_proof,
    tx_hash,
    verify_genesis,
    verify_inclusion,
)
from ..ledger.tx import verify_tx_signature
from ..util import PQTraceError, b64d, b64e, canonical, now_iso, sha3_hex
from .. import watermark as WM
from ..watermark.payload import commitment

EVIDENCE_CTX = "pqtrace/evidence/v1"


def _proof_for(blocks: list[dict], loc: tuple[int, int]) -> tuple[dict, dict]:
    h, idx = loc
    item = blocks[h - 1]
    txs = item["block"]["txs"]
    return txs[idx], {"height": h, "index": idx, "header": item["block"]["header"],
                      "merkle_proof": merkle_proof([tx_hash(t) for t in txs], idx), "commit_qc": item["qc"]}


def trace_leak(org, investigator: Identity | None, leaked: bytes, filename: str = "") -> dict:
    state, blocks, provenance = org.client.fetch_verified_chain()
    leak_hash = sha3_hex(leaked)
    result = {"leaked_file": {"name": filename, "sha3_256": leak_hash, "size": len(leaked)}}

    exact_receipt = state.outputs.get(leak_hash)
    hints = []
    for rtx in state.receipts.values():
        h, idx = state.tx_index[rtx]
        mi = blocks[h - 1]["block"]["txs"][idx]["body"].get("media_info") or {}
        if "width" in mi:
            hints.append((mi["width"], mi["height"]))
    extraction = _no_floats(WM.extract(leaked, org.watermark_key(), filename, size_hints=sorted(set(hints))))
    result["watermark"] = extraction

    record_tx = None
    if extraction.get("wm_id"):
        wm_id = bytes.fromhex(extraction["wm_id"])
        for th, rec in state.records.items():
            if commitment(rec["body"]["session_id"], wm_id) == rec["body"]["wm_commit"]:
                record_tx = th
                break
    if record_tx is None and exact_receipt:
        h, idx = state.tx_index[exact_receipt]
        record_tx = blocks[h - 1]["block"]["txs"][idx]["body"]["record_tx"]
    result["exact_copy_match"] = bool(exact_receipt)

    if record_tx is None:
        result["verdict"] = "UNATTRIBUTED"
        result["explanation"] = ("no forensic watermark could be matched to a signed decryption record"
                                 if not extraction.get("wm_id") else
                                 "a watermark was decoded but matches no committed record (forged or foreign)")
        return result

    rec_tx, rec_proof = _proof_for(blocks, state.tx_index[record_tx])
    doc = state.docs[rec_tx["body"]["doc_id"]]
    doc_tx, doc_proof = _proof_for(blocks, state.tx_index[doc["tx"]])
    receipt_th = state.receipts.get(record_tx)
    rc_tx, rc_proof = _proof_for(blocks, state.tx_index[receipt_th]) if receipt_th else (None, None)
    rh = rec_proof["height"]
    observed = {}
    for pid, peer in org.peers.items():
        try:
            observed[pid] = peer.call("get_header_hash", {"height": rh}, timeout=3).get("block_hash")
        except Exception:
            observed[pid] = None
    certs = {fp: state.certs[fp] for fp in {rec_tx["signer_cert_fp"], doc_tx["signer_cert_fp"]}}
    bundle = {
        "type": "pqtrace-forensic-evidence/v1",
        "generated_at": now_iso(),
        "leaked_file": result["leaked_file"],
        "watermark": extraction,
        "exact_copy_match": result["exact_copy_match"],
        "attribution": {
            "recipient": rec_tx["signer"],
            "recipient_cert_fp": rec_tx["signer_cert_fp"],
            "doc_id": rec_tx["body"]["doc_id"],
            "document_label": doc["body"].get("label", ""),
            "sender": doc["body"]["sender"],
            "session_id": rec_tx["body"]["session_id"],
            "decryption_requested_at": rec_tx["body"]["requested_at"],
            "committed_at_block": rh,
            "committed_block_time": rec_proof["header"]["timestamp"],
            "client": rec_tx["body"].get("client"),
        },
        "ledger": {
            "chain_id": org.cfg["chain_id"],
            "genesis_hash": genesis_hash(org.genesis),
            "decryption_record": {"tx": rec_tx, "proof": rec_proof},
            "decryption_receipt": {"tx": rc_tx, "proof": rc_proof} if rc_tx else None,
            "document_registration": {"tx": doc_tx, "proof": doc_proof},
            "validator_observations": {"height": rh, "block_hash": block_hash(rec_proof["header"]),
                                       "served_by": observed},
            "chain_height_at_trace": len(blocks),
        },
        "certificates": certs,
        "genesis": org.genesis,
    }
    if investigator is not None:
        icert = org.cert(investigator.subject)
        bundle["investigator"] = {"subject": investigator.subject, "cert": icert}
        bundle["investigator_signature"] = b64e(investigator.sig.sign(canonical(bundle), EVIDENCE_CTX))
    bundle["verdict"] = "ATTRIBUTED"
    return bundle


def verify_evidence(bundle: dict, pinned_root_fp: str, leaked: bytes | None = None,
                    watermark_key: bytes | None = None) -> dict:
    """Independently verify an evidence bundle. Raises nothing; returns a report."""
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, fn):
        try:
            detail = fn()
            checks.append((name, True, detail or ""))
            return True
        except Exception as e:
            checks.append((name, False, str(e)))
            return False

    if bundle.get("verdict") != "ATTRIBUTED":
        return {"valid": False, "checks": [("bundle", False, "bundle contains no attribution")]}
    g = bundle["genesis"]
    led = bundle["ledger"]
    rec = led["decryption_record"]["tx"]
    doc = led["document_registration"]["tx"]
    att = bundle["attribution"]

    check("genesis signed by pinned root CA", lambda: verify_genesis(g, pinned_root_fp))
    check("genesis hash matches bundle", lambda: _eq(genesis_hash(g), led["genesis_hash"]))
    vset = ValidatorSet(g)
    root = g["root_ca"]
    check(f"decryption record committed (Merkle proof + {vset.quorum}-of-{vset.n} ML-DSA commit QC)",
          lambda: verify_inclusion(vset, rec, led["decryption_record"]["proof"]))
    check("document registration committed",
          lambda: verify_inclusion(vset, doc, led["document_registration"]["proof"]))
    if led.get("decryption_receipt"):
        check("decryption receipt committed",
              lambda: verify_inclusion(vset, led["decryption_receipt"]["tx"], led["decryption_receipt"]["proof"]))

    def recipient_sig():
        cert = bundle["certificates"][rec["signer_cert_fp"]]
        _eq(cert_fp(cert), rec["signer_cert_fp"])
        verify_cert(cert, root, at=rec["body"]["requested_at"], role="recipient")
        if not verify_tx_signature(rec, sig_key(cert), g["chain_id"]):
            raise PQTraceError("ML-DSA signature invalid")
        return f"{cert['sig_alg']} signature by {cert['subject']} (cert {rec['signer_cert_fp'][:16]}...)"

    check("record signed with the recipient's own post-quantum key (non-repudiation)", recipient_sig)

    def sender_sig():
        cert = bundle["certificates"][doc["signer_cert_fp"]]
        verify_cert(cert, root, at=doc["body"]["created"], role="sender")
        if not verify_tx_signature(doc, sig_key(cert), g["chain_id"]):
            raise PQTraceError("ML-DSA signature invalid")
        if rec["signer"] not in doc["body"]["recipients"]:
            raise PQTraceError("recipient not on distribution list")
        _eq(rec["body"]["header_sha3"], doc["body"]["header_sha3"])
        return f"{doc['signer']} distributed {doc['body']['doc_id']} to {len(doc['body']['recipients'])} recipients"

    check("document registered by an authorised sender and recipient on its distribution list", sender_sig)

    def wm_binding():
        wm_id = bytes.fromhex(bundle["watermark"]["wm_id"])
        _eq(commitment(rec["body"]["session_id"], wm_id), rec["body"]["wm_commit"])
        return f"SHA3(session || {wm_id.hex()}) == wm_commit"

    if bundle["watermark"].get("wm_id"):
        check("extracted watermark opens the signed commitment", wm_binding)
    if bundle.get("exact_copy_match") and led.get("decryption_receipt"):
        check("leak is a byte-exact copy of the fingerprinted output",
              lambda: _eq(led["decryption_receipt"]["tx"]["body"]["output_sha3"], bundle["leaked_file"]["sha3_256"]))
    check("attribution summary matches signed record",
          lambda: (_eq(att["recipient"], rec["signer"]), _eq(att["session_id"], rec["body"]["session_id"]),
                   _eq(att["doc_id"], rec["body"]["doc_id"])) and None)

    obs = led.get("validator_observations", {})
    agreeing = [v for v, h in obs.get("served_by", {}).items() if h == obs.get("block_hash")]
    checks.append((f"validators serving the same block at height {obs.get('height')}", len(agreeing) >= 1,
                   f"{len(agreeing)}/{len(obs.get('served_by', {}))}: {', '.join(agreeing)} (informational)"))

    if leaked is not None:
        check("supplied leaked file matches bundle hash", lambda: _eq(sha3_hex(leaked), bundle["leaked_file"]["sha3_256"]))
        if watermark_key is not None:
            def reextract():
                hints = []
                rc = led.get("decryption_receipt")
                if rc and rc["tx"]["body"].get("media_info", {}).get("width"):
                    mi = rc["tx"]["body"]["media_info"]
                    hints = [(mi["width"], mi["height"])]
                r = WM.extract(leaked, watermark_key, bundle["leaked_file"].get("name", ""), size_hints=hints)
                _eq(r.get("wm_id"), bundle["watermark"]["wm_id"])
                return "independent re-extraction agrees"
            check("watermark re-extracted from supplied file", reextract)

    if "investigator_signature" in bundle:
        def inv():
            icert = bundle["investigator"]["cert"]
            verify_cert(icert, root, at=bundle["generated_at"], role="investigator")
            body = {k: v for k, v in bundle.items() if k not in ("investigator_signature", "verdict")}
            if not sig_key(icert).verify(b64d(bundle["investigator_signature"]), canonical(body), EVIDENCE_CTX):
                raise PQTraceError("investigator signature invalid")
            return f"signed by {icert['subject']}"
        check("evidence bundle signed by an authorised investigator (chain of custody)", inv)

    critical = [c for c in checks if not c[0].startswith("validators serving")]
    return {
        "valid": all(ok for _, ok, _ in critical),
        "recipient": rec["signer"],
        "doc_id": rec["body"]["doc_id"],
        "session_id": rec["body"]["session_id"],
        "checks": [{"check": n, "ok": ok, "detail": d} for n, ok, d in checks],
    }


def _no_floats(obj):
    """Signed evidence uses canonical JSON, which forbids floats: render them as strings."""
    if isinstance(obj, float):
        return f"{obj:.4f}"
    if isinstance(obj, dict):
        return {k: _no_floats(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_no_floats(v) for v in obj]
    return obj


def _eq(a, b):
    if a != b:
        raise PQTraceError(f"mismatch: {a!r} != {b!r}")
