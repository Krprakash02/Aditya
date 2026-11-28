import json
import sqlite3
import time

import pytest

from pqtrace.crypto.keystore import Identity
from pqtrace.identity.pki import cert_fp, issue_cert
from pqtrace.ledger.chain import ValidatorSet, block_hash, make_genesis, merkle_proof, merkle_root, verify_merkle
from pqtrace.ledger.client import LedgerClient
from pqtrace.ledger.node import ValidatorNode
from pqtrace.ledger.transport import LocalPeer
from pqtrace.ledger.tx import make_tx
from pqtrace.util import PQTraceError, canonical, now_iso


@pytest.fixture()
def cluster(tmp_path):
    ca = Identity.generate("root-ca", kem_alg=None)
    root = issue_cert(ca, None, ca, ["ca"])
    vids = [Identity.generate(f"validator-{i}") for i in range(1, 5)]
    g = make_genesis(ca, root, [issue_cert(ca, root, v, ["validator"]) for v in vids], [], "t", now_iso())
    nodes = [ValidatorNode(v, g, str(tmp_path / f"{v.subject}.db"), base_timeout=0.3) for v in vids]
    peers = {n.id: LocalPeer(n) for n in nodes}
    for n in nodes:
        n.peers = {k: p for k, p in peers.items() if k != n.id}
        n.start()
    env = {"ca": ca, "root": root, "g": g, "nodes": nodes, "client": LedgerClient(g, peers), "vids": vids, "dir": tmp_path}
    yield env
    for n in nodes:
        n.running = False


def _user_tx(env, name):
    u = Identity.generate(name)
    cert = issue_cert(env["ca"], env["root"], u, ["recipient"])
    return make_tx(u, cert_fp(cert), "CERT_REGISTER", {"cert": cert}, "t")


def test_merkle_proofs_all_sizes():
    for n in range(1, 12):
        leaves = [f"{i:064x}" for i in range(n)]
        root = merkle_root(leaves)
        for i in range(n):
            assert verify_merkle(leaves[i], merkle_proof(leaves, i), root)
        assert not verify_merkle("f" * 64, merkle_proof(leaves, 0), root)


def test_commit_and_receipt_verification(cluster):
    res = cluster["client"].submit_and_wait(_user_tx(cluster, "u1"))
    assert res["status"] == "committed" and len(res["proof"]["commit_qc"]["sigs"]) >= 3
    time.sleep(0.2)
    assert {n.height for n in cluster["nodes"]} == {1}
    assert all(n.handle("audit", {})["ok"] for n in cluster["nodes"])


def test_liveness_with_crashed_leader(cluster):
    cluster["client"].submit_and_wait(_user_tx(cluster, "u1"))
    nodes = cluster["nodes"]
    leader = next(n for n in nodes if n.id == n.vset.leader(2, 0))
    leader.down = True
    res = cluster["client"].submit_and_wait(_user_tx(cluster, "u2"), timeout=20)
    assert res["proof"]["height"] == 2 and res["proof"]["commit_qc"]["round"] >= 1
    leader.down = False
    cluster["client"].submit_and_wait(_user_tx(cluster, "u3"), timeout=20)
    deadline = time.time() + 5
    while time.time() < deadline and len({n.height for n in nodes}) > 1:
        time.sleep(0.1)
    assert {n.height for n in nodes} == {3}  # the crashed node caught up


def test_no_commit_without_quorum(cluster):
    nodes = cluster["nodes"]
    nodes[0].down = nodes[1].down = True
    tx = _user_tx(cluster, "u1")
    with pytest.raises(PQTraceError):
        cluster["client"].submit_and_wait(tx, timeout=2)
    assert all(n.height == 0 for n in nodes)
    nodes[0].down = nodes[1].down = False
    from pqtrace.ledger.chain import tx_hash

    assert cluster["client"].wait_committed(tx_hash(tx), timeout=30)["status"] == "committed"


def test_invalid_transactions_rejected(cluster):
    cl = cluster["client"]
    tx = _user_tx(cluster, "u1")
    bad = json.loads(json.dumps(tx))
    bad["body"]["cert"]["roles"] = ["sender"]  # breaks CA signature
    with pytest.raises(PQTraceError):
        cl.submit(bad)
    forged_sig = dict(tx, sig=_user_tx(cluster, "u1")["sig"])
    with pytest.raises(PQTraceError):
        cl.submit(forged_sig)
    h = cl.submit_and_wait(tx)["proof"]["height"]
    assert cl._try("submit_tx", {"tx": tx})[1]["status"] == "committed"  # replay is idempotent, never re-applied
    time.sleep(0.5)
    assert {n.height for n in cluster["nodes"]} == {h}


def test_qc_forgery_detected(cluster):
    vset = ValidatorSet(cluster["g"])
    cluster["client"].submit_and_wait(_user_tx(cluster, "u1"))
    block, qc = cluster["nodes"][0].blocks[1]
    bh = block_hash(block["header"])
    vset.verify_qc(qc, "commit", 1, bh)
    two = dict(qc, sigs=dict(list(qc["sigs"].items())[:2]))
    with pytest.raises(PQTraceError):
        vset.verify_qc(two, "commit", 1, bh)
    with pytest.raises(PQTraceError):
        vset.verify_qc(qc, "commit", 1, "0" * 64)
    dup = dict(qc, sigs={k: list(qc["sigs"].values())[0] for k in qc["sigs"]})
    with pytest.raises(PQTraceError):
        vset.verify_qc(dup, "commit", 1, bh)


def test_vote_once_per_round_and_lock_rule(cluster):
    """A validator never signs two different blocks in the same round."""
    cl = cluster["client"]
    cl.submit_and_wait(_user_tx(cluster, "u1"))
    n = cluster["nodes"][0]
    for m in cluster["nodes"]:
        m.running = False
    time.sleep(0.1)
    leader_id = n.vset.leader(2, 7)
    leader = next(m for m in cluster["nodes"] if m.id == leader_id)
    from pqtrace.ledger.node import PROPOSAL_CTX, proposal_bytes
    from pqtrace.util import b64e

    def proposal(name):
        with n.lock:
            n.mempool.clear()
        n._admit(_user_tx(cluster, name))
        b = n._build_block(2, 7)
        b["header"]["proposer"] = leader_id
        bh = block_hash(b["header"])
        return {"block": b, "round": 7, "justify": None, "proposer": leader_id,
                "sig": b64e(leader.ident.sig.sign(proposal_bytes("t", 2, 7, bh), PROPOSAL_CTX))}

    p1, p2 = proposal("x1"), proposal("x2")
    assert "vote" in n.handle("propose", p1)
    assert "error" in n.handle("propose", p2)  # equivocation refused


def test_tamper_detected_quarantined_and_healed(cluster):
    cl = cluster["client"]
    for i in range(3):
        cl.submit_and_wait(_user_tx(cluster, f"u{i}"))
    time.sleep(0.3)
    victim = cluster["nodes"][1]
    db = sqlite3.connect(victim.store.path)
    h, raw = db.execute("SELECT height, block FROM blocks WHERE height = 2").fetchone()
    blk = json.loads(raw)
    blk["txs"][0]["body"]["cert"]["display_name"] = "Mallory"
    db.execute("UPDATE blocks SET block = ? WHERE height = 2", (canonical(blk).decode(),))
    db.commit()
    rep = victim.handle("audit", {})
    assert not rep["ok"] and any(e.get("height") == 2 for e in rep["errors"])
    healed = victim.handle("repair", {})
    assert healed["height"] == 3 and any(a["type"] == "local-store-tamper" for a in healed["alarms"])
    assert victim.handle("audit", {})["ok"]
    assert {block_hash(n.headers[3]) for n in cluster["nodes"]} == {block_hash(victim.headers[3])}


def test_client_rejects_tampered_chain(cluster):
    cl = cluster["client"]
    cl.submit_and_wait(_user_tx(cluster, "u1"))
    blocks = cl._download(cluster["nodes"][0].id)
    cl._replay(blocks)
    blocks[0]["block"]["txs"][0]["signer"] = "mallory"
    with pytest.raises(Exception):
        cl._replay(blocks)
