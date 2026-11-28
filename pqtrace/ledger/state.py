"""Deterministic ledger state machine and transaction validity rules.

Every validator re-executes these rules before voting, so a quorum
certificate on a block is also a quorum attestation that every transaction
in it was valid *at that point in history* (certificate issued by the root
CA, not revoked, signer authorised, document registered, recipient on the
distribution list, session and watermark commitment unique, ...).
"""

from __future__ import annotations

import copy

from ..identity.pki import cert_fp, sig_key, verify_cert
from ..util import PQTraceError, parse_iso
from .chain import tx_hash
from .tx import check_shape, verify_tx_signature

HEX64 = set("0123456789abcdef")


def _hex(s, n: int, what: str) -> None:
    if not isinstance(s, str) or len(s) != n or not set(s) <= HEX64:
        raise PQTraceError(f"{what} must be {n} lowercase hex chars")


class LedgerState:
    def __init__(self, genesis: dict):
        self.genesis = genesis
        self.chain_id = genesis["chain_id"]
        self.root = genesis["root_ca"]
        self.root_fp = cert_fp(self.root)
        self.validator_ids = [c["subject"] for c in genesis["validators"]]
        self.params = genesis["params"]
        self.certs: dict[str, dict] = {self.root_fp: self.root}
        self.subject_fps: dict[str, list[str]] = {self.root["subject"]: [self.root_fp]}
        self.revoked: dict[str, str] = {}
        self.docs: dict[str, dict] = {}
        self.records: dict[str, dict] = {}
        self.sessions: set[str] = set()
        self.wm_commits: dict[str, str] = {}
        self.receipts: dict[str, str] = {}
        self.outputs: dict[str, str] = {}
        self.tx_index: dict[str, tuple[int, int]] = {}
        for c in genesis["validators"] + genesis["certs"]:
            self._add_cert(c)

    def clone(self) -> "LedgerState":
        new = copy.copy(self)
        for attr in ("certs", "revoked", "docs", "records", "wm_commits", "receipts", "outputs", "tx_index"):
            setattr(new, attr, dict(getattr(self, attr)))
        new.subject_fps = {k: list(v) for k, v in self.subject_fps.items()}
        new.sessions = set(self.sessions)
        return new

    def _add_cert(self, c: dict) -> None:
        fp = cert_fp(c)
        self.certs[fp] = c
        self.subject_fps.setdefault(c["subject"], []).append(fp)

    # ------------------------------------------------------------- queries
    def cert_valid(self, fp: str, at: str, role: str | None = None) -> dict:
        c = self.certs.get(fp)
        if c is None:
            raise PQTraceError("signer certificate is not registered on the ledger")
        if fp in self.revoked and parse_iso(self.revoked[fp]) <= parse_iso(at):
            raise PQTraceError(f"certificate of {c['subject']} is revoked")
        verify_cert(c, self.root, at=at, role=role)
        return c

    def current_cert(self, subject: str, at: str, role: str | None = None) -> dict:
        for fp in reversed(self.subject_fps.get(subject, [])):
            try:
                return self.cert_valid(fp, at, role)
            except PQTraceError:
                continue
        raise PQTraceError(f"no valid certificate for {subject!r}" + (f" with role {role}" if role else ""))

    # ---------------------------------------------------------- validation
    def check(self, tx: dict, block_ts: str) -> None:
        check_shape(tx)
        t, b = tx["type"], tx["body"]
        h = tx_hash(tx)
        if h in self.tx_index:
            raise PQTraceError("duplicate transaction")
        if t == "CERT_REGISTER":
            cert = b.get("cert")
            if not isinstance(cert, dict):
                raise PQTraceError("CERT_REGISTER needs a certificate")
            verify_cert(cert, self.root, at=block_ts)
            if cert_fp(cert) in self.certs:
                raise PQTraceError("certificate already registered")
            if tx["signer"] != cert["subject"] or tx["signer_cert_fp"] != cert_fp(cert):
                raise PQTraceError("CERT_REGISTER must be signed by the certified key (proof of possession)")
            if not verify_tx_signature(tx, sig_key(cert), self.chain_id):
                raise PQTraceError("bad signature")
            if "validator" in cert["roles"] or "ca" in cert["roles"]:
                raise PQTraceError("validator/CA certificates can only come from genesis")
            return
        if t == "CERT_REVOKE":
            if tx["signer_cert_fp"] != self.root_fp:
                raise PQTraceError("only the root CA can revoke certificates")
            if not verify_tx_signature(tx, sig_key(self.root), self.chain_id):
                raise PQTraceError("bad signature")
            if b.get("fp") not in self.certs or b["fp"] in self.revoked:
                raise PQTraceError("unknown or already revoked certificate")
            parse_iso(b["revoked_at"])
            return
        # remaining types are signed by end-entity certificates
        role = {"DOC_REGISTER": "sender", "DECRYPT_RECORD": "recipient", "DECRYPT_RECEIPT": "recipient"}[t]
        cert = self.cert_valid(tx["signer_cert_fp"], block_ts, role)
        if cert["subject"] != tx["signer"]:
            raise PQTraceError("signer name does not match certificate")
        if not verify_tx_signature(tx, sig_key(cert), self.chain_id):
            raise PQTraceError("bad ML-DSA signature")
        if t == "DOC_REGISTER":
            self._check_doc(tx, b)
        elif t == "DECRYPT_RECORD":
            self._check_record(tx, b, block_ts)
        else:
            self._check_receipt(tx, b)

    def _check_doc(self, tx: dict, b: dict) -> None:
        _hex(b.get("doc_id"), 32, "doc_id")
        _hex(b.get("header_sha3"), 64, "header_sha3")
        _hex(b.get("ciphertext_sha3"), 64, "ciphertext_sha3")
        if b["doc_id"] in self.docs:
            raise PQTraceError("document id already registered")
        if b.get("sender") != tx["signer"]:
            raise PQTraceError("sender mismatch")
        rcpts = b.get("recipients")
        if not isinstance(rcpts, list) or not rcpts or len(set(rcpts)) != len(rcpts):
            raise PQTraceError("recipient list must be non-empty and unique")
        for r in rcpts:
            if not self.subject_fps.get(r):
                raise PQTraceError(f"recipient {r!r} has no registered certificate")
        esc = b.get("escrow", {})
        shares = esc.get("shares", {})
        if set(shares) != set(self.validator_ids):
            raise PQTraceError("escrow must contain exactly one share per validator")
        if esc.get("threshold") != self.params["escrow_threshold"]:
            raise PQTraceError("escrow threshold does not match chain parameters")

    def _check_record(self, tx: dict, b: dict, block_ts: str) -> None:
        doc = self.docs.get(b.get("doc_id"))
        if doc is None:
            raise PQTraceError("document is not registered on the ledger")
        if tx["signer"] not in doc["body"]["recipients"]:
            raise PQTraceError(f"{tx['signer']} is not an authorised recipient of this document")
        if b.get("recipient") != tx["signer"]:
            raise PQTraceError("recipient field must equal signer")
        if b.get("header_sha3") != doc["body"]["header_sha3"]:
            raise PQTraceError("record refers to a different envelope")
        _hex(b.get("session_id"), 32, "session_id")
        _hex(b.get("wm_commit"), 64, "wm_commit")
        _hex(b.get("ephemeral_kem_pk_sha3"), 64, "ephemeral_kem_pk_sha3")
        if b["session_id"] in self.sessions:
            raise PQTraceError("session id reused")
        if b["wm_commit"] in self.wm_commits:
            raise PQTraceError("watermark commitment reused")
        skew = abs((parse_iso(block_ts) - parse_iso(b["requested_at"])).total_seconds())
        if skew > self.params["max_clock_skew_s"]:
            raise PQTraceError("record timestamp too far from block time")

    def _check_receipt(self, tx: dict, b: dict) -> None:
        rec = self.records.get(b.get("record_tx"))
        if rec is None:
            raise PQTraceError("receipt references an unknown decryption record")
        if rec["signer"] != tx["signer"] or rec["body"]["session_id"] != b.get("session_id"):
            raise PQTraceError("receipt must be signed by the same recipient/session")
        if b["record_tx"] in self.receipts:
            raise PQTraceError("receipt already recorded for this session")
        _hex(b.get("output_sha3"), 64, "output_sha3")

    # ---------------------------------------------------------------- apply
    def apply(self, tx: dict, height: int, index: int) -> None:
        h = tx_hash(tx)
        t, b = tx["type"], tx["body"]
        if t == "CERT_REGISTER":
            self._add_cert(b["cert"])
        elif t == "CERT_REVOKE":
            self.revoked[b["fp"]] = b["revoked_at"]
        elif t == "DOC_REGISTER":
            self.docs[b["doc_id"]] = {"tx": h, "body": b, "height": height}
        elif t == "DECRYPT_RECORD":
            self.records[h] = {"tx": h, "body": b, "signer": tx["signer"], "height": height}
            self.sessions.add(b["session_id"])
            self.wm_commits[b["wm_commit"]] = h
        elif t == "DECRYPT_RECEIPT":
            self.receipts[b["record_tx"]] = h
            self.outputs.setdefault(b["output_sha3"], h)
        self.tx_index[h] = (height, index)
