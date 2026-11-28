"""Validator node: PQ-BFT consensus, sync, audit/repair and key-escrow release.

Consensus is a single-decree-per-height, two-phase, locking BFT protocol in
the HotStuff / Tendermint family, with every message signed with ML-DSA:

  1. NEW-ROUND  leader(h, r) polls validators for their highest *locked*
                prepare-QC at height h.
  2. PROPOSE    leader re-proposes the highest locked block (justified by its
                QC) or a fresh block from its mempool.
  3. PREPARE    validators re-execute every transaction and vote once per
                (h, r). Safety rule: a validator locked on block B only votes
                for B' != B if the proposal carries a prepare-QC for B' from a
                later round than its lock.
  4. PRECOMMIT  2f+1 prepare votes form a prepare-QC; validators lock on it
                and cast commit votes.
  5. DECIDE     2f+1 commit votes form the commit-QC that finalises the block.

Safety holds with up to f = floor((n-1)/3) Byzantine validators: two
conflicting commit-QCs would need an honest validator to violate its lock.
Liveness uses rotating leaders and exponentially growing round timeouts.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed

from ..crypto.keystore import Identity
from ..crypto.pqc import KemPublicKey
from ..crypto.sym import aead_decrypt, aead_encrypt, hkdf
from ..identity.pki import sig_key
from ..util import PQTraceError, b64d, b64e, canonical, now_iso, parse_iso, sha3_hex
from .chain import (
    ValidatorSet,
    block_hash,
    genesis_hash,
    merkle_proof,
    merkle_root,
    sign_vote,
    tx_hash,
    verify_genesis,
)
from .state import LedgerState
from .store import Store

PROPOSAL_CTX = "pqtrace/proposal/v1"
RELEASE_CTX = "pqtrace/escrow-release/v1"
RPC_TIMEOUT = 3.0


def proposal_bytes(chain_id: str, height: int, rnd: int, bhash: str) -> bytes:
    return canonical({"chain_id": chain_id, "height": height, "round": rnd, "block_hash": bhash})


def escrow_share_key(ss: bytes, doc_id: str, validator: str) -> bytes:
    return hkdf(ss, bytes.fromhex(doc_id), b"pqtrace/escrow-share/v1|" + validator.encode())


def escrow_release_key(ss: bytes, record_tx: str, validator: str) -> bytes:
    return hkdf(ss, bytes.fromhex(record_tx), b"pqtrace/escrow-release/v1|" + validator.encode())


class ValidatorNode:
    def __init__(self, identity: Identity, genesis: dict, db_path: str, base_timeout: float = 1.5):
        verify_genesis(genesis)
        self.ident = identity
        self.id = identity.subject
        self.genesis = genesis
        self.ghash = genesis_hash(genesis)
        self.vset = ValidatorSet(genesis)
        if self.id not in self.vset.ids:
            raise PQTraceError(f"{self.id} is not in the genesis validator set")
        if sig_key(self.vset.certs[self.id]) != identity.sig.public:
            raise PQTraceError("validator key does not match its genesis certificate")
        self.chain_id = self.vset.chain_id
        self.params = genesis["params"]
        self.log = logging.getLogger(f"pqtrace.node.{self.id}")
        self.store = Store(db_path)
        self.lock = threading.RLock()
        self.cv = threading.Condition(self.lock)
        self.peers: dict = {}
        self.mempool: OrderedDict[str, dict] = OrderedDict()
        self.rejected: dict[str, str] = {}
        self.proposals: dict[str, dict] = {}
        self.attempted: set = set()
        self.alarms: list[dict] = []
        self.base_timeout = base_timeout
        self.running = False
        self.down = False  # fault injection for tests / demo
        self.pool = ThreadPoolExecutor(max_workers=24, thread_name_prefix=f"{self.id}-rpc")
        self._load()

    # ================================================================ load
    def _load(self) -> None:
        self.state = LedgerState(self.genesis)
        self.headers: dict[int, dict] = {}
        self.blocks: dict[int, tuple[dict, dict]] = {}
        self.height, self.tip, self.tip_ts = 0, self.ghash, self.genesis["created"]
        for h, bh, block, qc in self.store.blocks():
            try:
                self._apply_verified(block, qc, persist=False)
            except PQTraceError as e:
                # tampered or corrupted local copy: quarantine and heal from the quorum
                bad = self.store.blocks(h)
                self.store.set_meta(f"quarantine:{now_iso()}", {"from_height": h, "error": str(e),
                                                                  "rows": [[r[0], r[1], r[2], r[3]] for r in bad]})
                self.alarms.append({"type": "local-store-tamper", "height": h, "error": str(e), "at": now_iso()})
                self.log.error("local store invalid at height %d (%s): quarantined, will resync", h, e)
                self.store.truncate_from(h)
                break
        self.cur_round = self.store.get_meta("cur_round", 0) if self.store.get_meta("round_height") == self.height + 1 else 0
        self.locked = self.store.get_meta("locked")
        if self.locked and self.locked["qc"]["height"] != self.height + 1:
            self.locked = None
        self.voted = {k: v for k, v in (self.store.get_meta("voted", {}) or {}).items() if int(k.split(":")[0]) > self.height}
        self.round_started = time.monotonic()

    def _persist_consensus(self) -> None:
        self.store.set_meta("cur_round", self.cur_round)
        self.store.set_meta("round_height", self.height + 1)
        self.store.set_meta("locked", self.locked)
        self.store.set_meta("voted", self.voted)

    # ========================================================= verification
    def _verify_block(self, block: dict, qc: dict | None, check_time: bool = True) -> tuple[LedgerState, str]:
        try:
            header, txs = block["header"], block["txs"]
            bh = block_hash(header)
            exp = {"chain_id": self.chain_id, "height": self.height + 1, "prev_hash": self.tip,
                   "validator_set": self.vset.digest, "tx_count": len(txs)}
            for k, v in exp.items():
                if header.get(k) != v:
                    raise PQTraceError(f"block header field {k!r} invalid")
            if set(header) != set(exp) | {"round", "merkle_root", "timestamp", "proposer"}:
                raise PQTraceError("unexpected block header fields")
        except (KeyError, TypeError) as e:
            raise PQTraceError(f"malformed block: {e}") from None
        if not 0 < len(txs) <= self.params["max_block_txs"]:
            raise PQTraceError("block transaction count out of range")
        if header["proposer"] != self.vset.leader(header["height"], header["round"]):
            raise PQTraceError("block proposer is not the leader of its round")
        if merkle_root([tx_hash(t) for t in txs]) != header["merkle_root"]:
            raise PQTraceError("Merkle root mismatch")
        if parse_iso(header["timestamp"]) <= parse_iso(self.tip_ts):
            raise PQTraceError("block timestamp not after parent")
        if check_time and (parse_iso(header["timestamp"]) - parse_iso(now_iso())).total_seconds() > self.params["max_clock_skew_s"]:
            raise PQTraceError("block timestamp too far in the future")
        if qc is not None:
            self.vset.verify_qc(qc, "commit", header["height"], bh)
        s = self.state.clone()
        for i, tx in enumerate(txs):
            s.check(tx, header["timestamp"])
            s.apply(tx, header["height"], i)
        return s, bh

    def _apply_verified(self, block: dict, qc: dict, persist: bool = True) -> str:
        s, bh = self._verify_block(block, qc, check_time=persist)
        h = block["header"]["height"]
        if persist:
            self.store.append(h, bh, block, qc)
        self.state = s
        self.headers[h] = block["header"]
        self.blocks[h] = (block, qc)
        self.height, self.tip, self.tip_ts = h, bh, block["header"]["timestamp"]
        for tx in block["txs"]:
            th = tx_hash(tx)
            self.mempool.pop(th, None)
            self.rejected.pop(th, None)
        return bh

    # ============================================================= dispatch
    def handle(self, method: str, payload: dict) -> dict:
        fn = getattr(self, "rpc_" + method, None)
        if fn is None:
            return {"error": f"unknown method {method}"}
        try:
            return fn(payload or {})
        except PQTraceError as e:
            return {"error": str(e)}

    def _call(self, pid: str, method: str, payload: dict, timeout: float = RPC_TIMEOUT):
        if pid == self.id:
            return self.handle(method, payload)
        return self.peers[pid].call(method, payload, timeout)

    def _broadcast(self, method: str, payload: dict, timeout: float = RPC_TIMEOUT) -> dict[str, dict]:
        out = {}
        futs = {self.pool.submit(self._call, pid, method, payload, timeout): pid for pid in self.vset.ids}
        try:
            for fut in as_completed(futs, timeout=timeout + 2):
                try:
                    out[futs[fut]] = fut.result()
                except Exception as e:  # unreachable peer
                    out[futs[fut]] = {"error": f"unreachable: {e}"}
        except TimeoutError:
            pass
        for pid in self.vset.ids:
            out.setdefault(pid, {"error": "timeout"})
        return out

    # ========================================================= transactions
    def _admit(self, tx: dict) -> dict:
        th = tx_hash(tx)
        with self.lock:
            if th in self.state.tx_index:
                return {"tx_hash": th, "status": "committed"}
            if th in self.mempool:
                return {"tx_hash": th, "status": "pending"}
            self.state.check(tx, now_iso())  # raises PQTraceError with the policy reason
            self.mempool[th] = tx
            self.cv.notify_all()
        return {"tx_hash": th, "status": "pending", "new": True}

    def rpc_submit_tx(self, p: dict) -> dict:
        res = self._admit(p["tx"])
        if res.get("new"):
            for pid in self.vset.ids:
                if pid != self.id:
                    self.pool.submit(self._safe_call, pid, "gossip_tx", {"tx": p["tx"]})
        res.pop("new", None)
        return res

    def _safe_call(self, pid, method, payload):
        try:
            return self._call(pid, method, payload)
        except Exception:
            return None

    def rpc_gossip_tx(self, p: dict) -> dict:
        res = self._admit(p["tx"])
        res.pop("new", None)
        return res

    def _proof(self, th: str) -> dict:
        h, idx = self.state.tx_index[th]
        block, qc = self.blocks[h]
        leaves = [tx_hash(t) for t in block["txs"]]
        return {"height": h, "index": idx, "header": block["header"], "merkle_proof": merkle_proof(leaves, idx),
                "commit_qc": qc}

    def rpc_get_tx(self, p: dict) -> dict:
        th = p["tx_hash"]
        deadline = time.monotonic() + min(float(p.get("wait", 0)), 30.0)
        with self.cv:
            while True:
                if th in self.state.tx_index:
                    h, idx = self.state.tx_index[th]
                    return {"status": "committed", "tx": self.blocks[h][0]["txs"][idx], "proof": self._proof(th)}
                if th in self.rejected:
                    return {"status": "rejected", "reason": self.rejected[th]}
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {"status": "pending" if th in self.mempool else "unknown"}
                self.cv.wait(remaining)

    def rpc_status(self, p: dict) -> dict:
        with self.lock:
            return {"validator": self.id, "chain_id": self.chain_id, "genesis": self.ghash, "height": self.height,
                    "tip": self.tip, "round": self.cur_round, "mempool": len(self.mempool),
                    "locked": bool(self.locked), "alarms": len(self.alarms), "time": now_iso()}

    def rpc_get_blocks(self, p: dict) -> dict:
        start = max(1, int(p.get("from", 1)))
        limit = min(int(p.get("limit", 100)), 500)
        with self.lock:
            hs = [h for h in range(start, min(self.height, start + limit - 1) + 1)]
            return {"blocks": [{"block": self.blocks[h][0], "qc": self.blocks[h][1]} for h in hs], "height": self.height}

    def rpc_get_header_hash(self, p: dict) -> dict:
        h = int(p["height"])
        with self.lock:
            return {"height": h, "block_hash": block_hash(self.headers[h]) if h in self.headers else None}

    # ============================================================ consensus
    def rpc_new_round(self, p: dict) -> dict:
        with self.lock:
            if p.get("height") == self.height + 1 and int(p.get("round", 0)) > self.cur_round:
                self.cur_round = int(p["round"])
                self.round_started = time.monotonic()
                self._persist_consensus()
            return {"validator": self.id, "height": self.height, "tip": self.tip, "round": self.cur_round,
                    "locked": self.locked}

    def rpc_propose(self, p: dict) -> dict:
        block, rnd, justify = p["block"], int(p["round"]), p.get("justify")
        h = block["header"]["height"]
        with self.lock:
            if h != self.height + 1:
                if h > self.height + 1:
                    self.pool.submit(self.sync)
                return {"error": "height mismatch", "height": self.height}
            if rnd < self.cur_round:
                return {"error": f"stale round {rnd} < {self.cur_round}"}
            leader = self.vset.leader(h, rnd)
            if p.get("proposer") != leader:
                return {"error": "proposal not from the round leader"}
            bh = block_hash(block["header"])
            if not self.vset.keys[leader].verify(b64d(p["sig"]), proposal_bytes(self.chain_id, h, rnd, bh), PROPOSAL_CTX):
                return {"error": "bad proposal signature"}
            if block["header"]["round"] > rnd:
                return {"error": "block from a future round"}
            key = f"{h}:{rnd}:prepare"
            if key in self.voted and self.voted[key] != bh:
                return {"error": "already voted for another block in this round"}
            self._verify_block(block, None)
            if justify is not None:
                self.vset.verify_qc(justify, "prepare", h, bh)
            if self.locked and self.locked["qc"]["block_hash"] != bh:
                if justify is None or justify["round"] <= self.locked["qc"]["round"]:
                    return {"error": "locked on a different block"}
            if rnd > self.cur_round:
                self.cur_round = rnd
                self.round_started = time.monotonic()
            self.voted[key] = bh
            self.proposals[bh] = block
            self._persist_consensus()
            return {"vote": sign_vote(self.ident, self.chain_id, "prepare", h, rnd, bh)}

    def rpc_precommit(self, p: dict) -> dict:
        qc, block = p["qc"], p["block"]
        with self.lock:
            h = self.height + 1
            bh = block_hash(block["header"])
            self.vset.verify_qc(qc, "prepare", h, bh)
            rnd = qc["round"]
            if rnd < self.cur_round:
                return {"error": f"stale round {rnd} < {self.cur_round}"}
            if bh not in self.proposals:
                self._verify_block(block, None)
                self.proposals[bh] = block
            key = f"{h}:{rnd}:commit"
            if key in self.voted and self.voted[key] != bh:
                return {"error": "already committed to another block in this round"}
            if self.locked is None or qc["round"] > self.locked["qc"]["round"]:
                self.locked = {"qc": qc, "block": block}
            self.cur_round = rnd
            self.voted[key] = bh
            self._persist_consensus()
            return {"vote": sign_vote(self.ident, self.chain_id, "commit", h, rnd, bh)}

    def rpc_decide(self, p: dict) -> dict:
        block, qc = p["block"], p["qc"]
        h = block["header"]["height"]
        bh = block_hash(block["header"])
        with self.lock:
            if h <= self.height:
                if block_hash(self.headers[h]) != bh:
                    self.vset.verify_qc(qc, "commit", h, bh)
                    alarm = {"type": "conflicting-commit", "height": h, "ours": block_hash(self.headers[h]), "theirs": bh, "at": now_iso()}
                    self.alarms.append(alarm)
                    self.log.critical("FORK ALARM %s", alarm)
                    return {"error": "conflicting commit"}
                return {"status": "duplicate"}
            if h > self.height + 1:
                self.pool.submit(self.sync)
                return {"status": "behind"}
            self._commit(block, qc)
            return {"status": "committed", "height": h}

    def _commit(self, block: dict, qc: dict) -> None:
        bh = self._apply_verified(block, qc)
        self.locked = None
        self.cur_round = 0
        self.proposals.clear()
        self.attempted = {a for a in self.attempted if a[0] > self.height}
        self.voted = {k: v for k, v in self.voted.items() if int(k.split(":")[0]) > self.height}
        self.round_started = time.monotonic()
        self._persist_consensus()
        self.cv.notify_all()
        self.log.info("committed height %d %s (%d txs)", self.height, bh[:12], len(block["txs"]))

    def _build_block(self, h: int, rnd: int) -> dict | None:
        with self.lock:
            if h != self.height + 1:
                return None
            ts = now_iso()
            if parse_iso(ts) <= parse_iso(self.tip_ts):
                t = parse_iso(self.tip_ts).timestamp() + 0.001
                ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + f".{int(t * 1000) % 1000:03d}Z"
            s = self.state.clone()
            txs = []
            for th, tx in list(self.mempool.items()):
                if len(txs) >= self.params["max_block_txs"]:
                    break
                try:
                    s.check(tx, ts)
                    s.apply(tx, h, len(txs))
                    txs.append(tx)
                except PQTraceError as e:
                    self.mempool.pop(th, None)
                    self.rejected[th] = str(e)
                    self.cv.notify_all()
            if not txs:
                return None
            header = {"chain_id": self.chain_id, "height": h, "round": rnd, "prev_hash": self.tip,
                      "merkle_root": merkle_root([tx_hash(t) for t in txs]), "tx_count": len(txs),
                      "timestamp": ts, "proposer": self.id, "validator_set": self.vset.digest}
            return {"header": header, "txs": txs}

    def drive_round(self, h: int, rnd: int) -> bool:
        """Leader logic for (h, rnd). Returns True if a block was committed."""
        statuses = self._broadcast("new_round", {"height": h, "round": rnd})
        good = []
        for pid, st in statuses.items():
            if "error" in st:
                continue
            if st["height"] >= h:
                self.sync()
                return False
            if st["height"] == h - 1:
                good.append(st)
        if len(good) < self.vset.quorum:
            return False
        best = None
        for st in good:
            lk = st.get("locked")
            if not lk:
                continue
            try:
                self.vset.verify_qc(lk["qc"], "prepare", h, block_hash(lk["block"]["header"]))
            except PQTraceError:
                continue
            if best is None or lk["qc"]["round"] > best["qc"]["round"]:
                best = lk
        if best:
            block, justify = best["block"], best["qc"]
        else:
            block, justify = self._build_block(h, rnd), None
            if block is None:
                return False
        bh = block_hash(block["header"])
        prop = {"block": block, "round": rnd, "justify": justify, "proposer": self.id,
                "sig": b64e(self.ident.sig.sign(proposal_bytes(self.chain_id, h, rnd, bh), PROPOSAL_CTX))}
        votes = [r.get("vote") for r in self._broadcast("propose", prop).values()]
        pqc = self.vset.make_qc(votes, "prepare", h, rnd, bh)
        if pqc is None:
            return False
        cvotes = [r.get("vote") for r in self._broadcast("precommit", {"qc": pqc, "block": block}).values()]
        cqc = self.vset.make_qc(cvotes, "commit", h, rnd, bh)
        if cqc is None:
            return False
        self._broadcast("decide", {"block": block, "qc": cqc})
        return True

    def _timeout(self, rnd: int) -> float:
        return self.base_timeout * (1.5 ** min(rnd, 8))

    def _pacemaker(self) -> None:
        while self.running:
            time.sleep(0.02)
            if self.down:
                continue
            with self.lock:
                h, r = self.height + 1, self.cur_round
                busy = bool(self.mempool) or self.locked is not None
                now = time.monotonic()
                if not busy:
                    self.round_started = now
                    continue
                if now - self.round_started > self._timeout(r):
                    self.cur_round += 1
                    self.round_started = now
                    self._persist_consensus()
                    r = self.cur_round
                mine = self.vset.leader(h, r) == self.id and (h, r) not in self.attempted
                if mine:
                    self.attempted.add((h, r))
            if mine:
                try:
                    time.sleep(0.03)  # small batching window
                    self.drive_round(h, r)
                except Exception as e:  # never kill the pacemaker
                    self.log.warning("round (%d,%d) failed: %s", h, r, e)

    # ================================================================= sync
    def sync(self) -> int:
        """Catch up from any peer; every block is verified against its commit QC."""
        added = 0
        for pid in self.vset.ids:
            if pid == self.id:
                continue
            try:
                while True:
                    with self.lock:
                        start = self.height + 1
                    res = self._call(pid, "get_blocks", {"from": start, "limit": 100})
                    items = res.get("blocks", [])
                    if not items:
                        break
                    for it in items:
                        with self.lock:
                            if it["block"]["header"]["height"] != self.height + 1:
                                continue
                            self._commit(it["block"], it["qc"])
                            added += 1
            except Exception as e:
                self.log.debug("sync from %s failed: %s", pid, e)
        return added

    # ================================================================ audit
    def rpc_audit(self, p: dict) -> dict:
        """Independently re-verify the on-disk chain (hash links, Merkle roots,
        quorum certificates, every transaction signature and policy rule)."""
        errors = []
        st = LedgerState(self.genesis)
        prev, prev_ts, height = self.ghash, self.genesis["created"], 0
        with self.lock:
            saved = (self.state, self.height, self.tip, self.tip_ts)
            try:
                self.state, self.height, self.tip, self.tip_ts = st, 0, prev, prev_ts
                for h, bh_stored, block, qc in self.store.blocks():
                    if h != height + 1:
                        errors.append({"height": h, "error": f"gap: expected height {height + 1}"})
                        break
                    try:
                        s, bh = self._verify_block(block, qc, check_time=False)
                    except PQTraceError as e:
                        errors.append({"height": h, "error": str(e)})
                        break
                    if bh != bh_stored:
                        errors.append({"height": h, "error": "stored block hash column mismatch"})
                    self.state, self.height, self.tip, self.tip_ts = s, h, bh, block["header"]["timestamp"]
                    height = h
                disk_tip, disk_height = self.tip, self.height
            finally:
                self.state, self.height, self.tip, self.tip_ts = saved
            mem = {"height": self.height, "tip": self.tip}
        if disk_height != mem["height"] or disk_tip != mem["tip"]:
            errors.append({"error": f"on-disk chain (height {disk_height}) differs from served chain (height {mem['height']})"})
        return {"validator": self.id, "ok": not errors, "disk_height": disk_height, "disk_tip": disk_tip,
                "served_height": mem["height"], "served_tip": mem["tip"], "errors": errors, "alarms": self.alarms}

    def rpc_repair(self, p: dict) -> dict:
        """Quarantine any invalid on-disk suffix, reload and resync from peers."""
        with self.lock:
            self.store.set_meta("round_height", -1)
            self._load()
        added = self.sync()
        return {"validator": self.id, "height": self.height, "resynced_blocks": added, "alarms": self.alarms}

    # =============================================================== escrow
    def rpc_escrow_release(self, p: dict) -> dict:
        """Release this validator's escrow share for a *committed* decryption
        record, encrypted to the record's ephemeral ML-KEM key."""
        rtx = p["record_tx"]
        with self.lock:
            rec = self.state.records.get(rtx)
            if rec is None:
                raise PQTraceError("decryption record not committed on this validator")
            body = rec["body"]
            doc = self.state.docs[body["doc_id"]]
            self.state.current_cert(rec["signer"], now_iso(), "recipient")  # revoked since? deny
        eph_raw = b64d(p["ephemeral_pk"])
        if sha3_hex(eph_raw) != body["ephemeral_kem_pk_sha3"] or p.get("ephemeral_alg") != body["ephemeral_kem_alg"]:
            raise PQTraceError("ephemeral key does not match the signed decryption record")
        share = doc["body"]["escrow"]["shares"][self.id]
        ss = self.ident.kem.decapsulate(b64d(share["kem_ct"]))
        aad = (body["doc_id"] + "|" + self.id).encode()
        secret = aead_decrypt(escrow_share_key(ss, body["doc_id"], self.id), b64d(share["nonce"]), b64d(share["ct"]), aad)
        ss2, kct = KemPublicKey(body["ephemeral_kem_alg"], eph_raw).encapsulate()
        nonce, ct = aead_encrypt(escrow_release_key(ss2, rtx, self.id), secret, (rtx + "|" + self.id).encode())
        resp = {"validator": self.id, "x": share["x"], "record_tx": rtx, "kem_ct": b64e(kct), "nonce": b64e(nonce),
                "ct": b64e(ct), "released_at": now_iso()}
        resp["sig"] = b64e(self.ident.sig.sign(canonical(resp), RELEASE_CTX))
        self.log.info("escrow share released for record %s", rtx[:12])
        return resp

    # ============================================================ lifecycle
    def start(self) -> None:
        if self.running:
            return
        self.running = True
        threading.Thread(target=self._pacemaker, name=f"{self.id}-pacemaker", daemon=True).start()
        threading.Thread(target=self.sync, name=f"{self.id}-initial-sync", daemon=True).start()

    def stop(self) -> None:
        self.running = False
        self.pool.shutdown(wait=False, cancel_futures=True)
        self.store.close()
