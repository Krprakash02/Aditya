"""Chain primitives: Merkle trees, block headers, quorum certificates, genesis.

Integrity is layered so that any retroactive edit is detectable offline:

    tx  --(Merkle inclusion proof)-->  header.merkle_root
    header --(SHA3-256)--> block_hash --(>= 2f+1 ML-DSA validator votes)--> QC
    header.prev_hash links every block to its predecessor and to genesis,
    and genesis (validator set, root CA, parameters) is signed by the root CA.

Changing one byte of a committed record therefore requires forging the
signatures of a quorum of independently operated validators.
"""

from __future__ import annotations

from ..crypto.keystore import Identity
from ..identity.pki import cert_fp, sig_key, verify_cert, verify_root
from ..util import PQTraceError, b64d, b64e, canonical, tagged_hash

VOTE_CTX = "pqtrace/vote/v1"
GENESIS_CTX = "pqtrace/genesis/v1"
ZERO = "00" * 32


# ------------------------------------------------------------------ merkle
def _leaf(h: str) -> bytes:
    return tagged_hash("pqtrace/merkle-leaf", bytes.fromhex(h))


def _node(a: bytes, b: bytes) -> bytes:
    return tagged_hash("pqtrace/merkle-node", a + b)


def merkle_root(leaves: list[str]) -> str:
    if not leaves:
        return ZERO
    level = [_leaf(h) for h in leaves]
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])  # promote odd node (no duplication -> no CVE-2012-2459)
        level = nxt
    return level[0].hex()


def merkle_proof(leaves: list[str], index: int) -> list[dict]:
    proof = []
    level = [_leaf(h) for h in leaves]
    i = index
    while len(level) > 1:
        sib = i ^ 1
        if sib < len(level):
            proof.append({"side": "L" if sib < i else "R", "h": level[sib].hex()})
        nxt = [_node(level[k], level[k + 1]) for k in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
        i //= 2
    return proof


def verify_merkle(leaf: str, proof: list[dict], root: str) -> bool:
    h = _leaf(leaf)
    for step in proof:
        s = bytes.fromhex(step["h"])
        h = _node(s, h) if step["side"] == "L" else _node(h, s)
    return h.hex() == root


# ------------------------------------------------------------------ blocks
def block_hash(header: dict) -> str:
    return tagged_hash("pqtrace/block/v1", canonical(header)).hex()


def tx_hash(tx: dict) -> str:
    return tagged_hash("pqtrace/tx/v1", canonical(tx)).hex()


def vote_message(chain_id: str, phase: str, height: int, rnd: int, bhash: str) -> bytes:
    return canonical({"chain_id": chain_id, "phase": phase, "height": height, "round": rnd, "block_hash": bhash})


def sign_vote(ident: Identity, chain_id: str, phase: str, height: int, rnd: int, bhash: str) -> dict:
    sig = ident.sig.sign(vote_message(chain_id, phase, height, rnd, bhash), VOTE_CTX)
    return {"phase": phase, "height": height, "round": rnd, "block_hash": bhash, "validator": ident.subject, "sig": b64e(sig)}


# ----------------------------------------------------------------- genesis
def make_genesis(ca: Identity, root: dict, validator_certs: list[dict], user_certs: list[dict], chain_id: str,
                 created: str, escrow_threshold: int | None = None) -> dict:
    n = len(validator_certs)
    if n < 4:
        raise PQTraceError("BFT requires at least 4 validators (n = 3f + 1)")
    f = (n - 1) // 3
    g = {
        "type": "pqtrace-genesis/v1",
        "chain_id": chain_id,
        "created": created,
        "root_ca": root,
        "validators": validator_certs,
        "certs": user_certs,
        "params": {
            "f": f,
            "quorum": n - f,
            "escrow_threshold": escrow_threshold or (n - f),
            "max_block_txs": 200,
            "max_clock_skew_s": 900,
        },
    }
    g["ca_signature"] = b64e(ca.sig.sign(canonical(g), GENESIS_CTX))
    return g


def genesis_hash(g: dict) -> str:
    return tagged_hash("pqtrace/genesis/v1", canonical(g)).hex()


def verify_genesis(g: dict, pinned_root_fp: str | None = None) -> None:
    root = g["root_ca"]
    verify_root(root)
    if pinned_root_fp and cert_fp(root) != pinned_root_fp:
        raise PQTraceError("genesis root CA does not match the pinned root fingerprint")
    body = {k: v for k, v in g.items() if k != "ca_signature"}
    if not sig_key(root).verify(b64d(g["ca_signature"]), canonical(body), GENESIS_CTX):
        raise PQTraceError("genesis is not signed by the root CA")
    ids = set()
    for c in g["validators"]:
        verify_cert(c, root, at=g["created"], role="validator")
        if c["subject"] in ids:
            raise PQTraceError("duplicate validator id")
        ids.add(c["subject"])
    for c in g["certs"]:
        verify_cert(c, root, at=g["created"])


class ValidatorSet:
    def __init__(self, genesis: dict):
        self.chain_id = genesis["chain_id"]
        self.ids = [c["subject"] for c in genesis["validators"]]
        self.keys = {c["subject"]: sig_key(c) for c in genesis["validators"]}
        self.certs = {c["subject"]: c for c in genesis["validators"]}
        self.n = len(self.ids)
        self.f = genesis["params"]["f"]
        self.quorum = genesis["params"]["quorum"]
        self.digest = tagged_hash("pqtrace/valset", canonical(genesis["validators"])).hex()

    def leader(self, height: int, rnd: int) -> str:
        return self.ids[(height + rnd) % self.n]

    def check_vote(self, v: dict, phase: str, height: int, rnd: int, bhash: str) -> bool:
        if (v.get("phase"), v.get("height"), v.get("round"), v.get("block_hash")) != (phase, height, rnd, bhash):
            return False
        key = self.keys.get(v.get("validator"))
        if key is None:
            return False
        try:
            return key.verify(b64d(v["sig"]), vote_message(self.chain_id, phase, height, rnd, bhash), VOTE_CTX)
        except Exception:
            return False

    def make_qc(self, votes: list[dict], phase: str, height: int, rnd: int, bhash: str) -> dict | None:
        sigs = {}
        for v in votes:
            if v and self.check_vote(v, phase, height, rnd, bhash):
                sigs[v["validator"]] = v["sig"]
        if len(sigs) < self.quorum:
            return None
        return {"phase": phase, "height": height, "round": rnd, "block_hash": bhash, "sigs": dict(sorted(sigs.items()))}

    def verify_qc(self, qc: dict, phase: str, height: int | None = None, bhash: str | None = None) -> None:
        if not isinstance(qc, dict) or qc.get("phase") != phase:
            raise PQTraceError(f"not a {phase} quorum certificate")
        if height is not None and qc.get("height") != height:
            raise PQTraceError("quorum certificate height mismatch")
        if bhash is not None and qc.get("block_hash") != bhash:
            raise PQTraceError("quorum certificate does not certify this block")
        good = 0
        for vid, sig in qc.get("sigs", {}).items():
            v = {"phase": phase, "height": qc["height"], "round": qc["round"], "block_hash": qc["block_hash"],
                 "validator": vid, "sig": sig}
            if self.check_vote(v, phase, qc["height"], qc["round"], qc["block_hash"]):
                good += 1
        if good < self.quorum:
            raise PQTraceError(f"quorum certificate has {good} valid signatures, needs {self.quorum}")


def verify_inclusion(vset: ValidatorSet, tx: dict, proof: dict) -> None:
    """Verify that ``tx`` is committed: Merkle path -> header -> commit QC."""
    header = proof["header"]
    bh = block_hash(header)
    if not verify_merkle(tx_hash(tx), proof["merkle_proof"], header["merkle_root"]):
        raise PQTraceError("Merkle inclusion proof invalid")
    if header["chain_id"] != vset.chain_id:
        raise PQTraceError("proof is for a different chain")
    vset.verify_qc(proof["commit_qc"], "commit", header["height"], bh)
