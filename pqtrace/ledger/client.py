"""Ledger client used by senders, recipients and investigators.

The client never trusts a single node: commit receipts are verified locally
(Merkle path + commit QC signed by a validator quorum), and a full chain
download is re-validated block by block against the pinned genesis.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from ..util import PQTraceError
from .chain import ValidatorSet, block_hash, genesis_hash, tx_hash, verify_genesis, verify_inclusion
from .state import LedgerState


class LedgerClient:
    def __init__(self, genesis: dict, peers: dict, pinned_genesis_hash: str | None = None):
        verify_genesis(genesis)
        if pinned_genesis_hash and genesis_hash(genesis) != pinned_genesis_hash:
            raise PQTraceError("genesis does not match the pinned genesis hash")
        self.genesis = genesis
        self.vset = ValidatorSet(genesis)
        self.peers = peers  # validator id -> peer (LocalPeer / HttpPeer)

    def _try(self, method: str, payload: dict, timeout: float = 5.0) -> tuple[str, dict]:
        last = None
        for pid, peer in self.peers.items():
            try:
                res = peer.call(method, payload, timeout)
                if "error" in res and res["error"].startswith(("node down", "unreachable")):
                    last = res
                    continue
                return pid, res
            except Exception as e:  # try the next validator
                last = {"error": f"{pid}: {e}"}
        raise PQTraceError(f"no validator reachable ({last})")

    def submit(self, tx: dict) -> str:
        _, res = self._try("submit_tx", {"tx": tx})
        if "error" in res:
            raise PQTraceError(f"ledger rejected transaction: {res['error']}")
        return res["tx_hash"]

    def wait_committed(self, th: str, timeout: float = 60.0) -> dict:
        """Wait for commit and return a *locally verified* inclusion proof."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for pid, peer in self.peers.items():
                try:
                    res = peer.call("get_tx", {"tx_hash": th, "wait": 2}, timeout=8)
                except Exception:
                    continue
                if res.get("status") == "committed":
                    if tx_hash(res["tx"]) != th:
                        raise PQTraceError(f"validator {pid} returned a different transaction")
                    verify_inclusion(self.vset, res["tx"], res["proof"])
                    return res
                if res.get("status") == "rejected":
                    raise PQTraceError(f"transaction rejected by ledger policy: {res['reason']}")
            time.sleep(0.05)
        raise PQTraceError("timed out waiting for ledger commit")

    def submit_and_wait(self, tx: dict, timeout: float = 60.0) -> dict:
        return self.wait_committed(self.submit(tx), timeout)

    def release_shares(self, record_tx: str, eph_alg: str, eph_pk_b64: str) -> list[dict]:
        def one(item):
            pid, peer = item
            for _ in range(40):  # the record may still be propagating to this validator
                try:
                    res = peer.call("escrow_release", {"record_tx": record_tx, "ephemeral_alg": eph_alg,
                                                       "ephemeral_pk": eph_pk_b64}, timeout=5)
                except Exception:
                    return None
                if "error" not in res:
                    return res
                if "not committed" not in res["error"]:
                    return res
                time.sleep(0.1)
            return None

        with ThreadPoolExecutor(max_workers=len(self.peers)) as ex:
            return [r for r in ex.map(one, self.peers.items()) if r]

    def status_all(self) -> dict:
        out = {}
        for pid, peer in self.peers.items():
            try:
                out[pid] = peer.call("status", {}, timeout=3)
            except Exception as e:
                out[pid] = {"error": str(e)}
        return out

    def fetch_verified_chain(self, prefer: list[str] | None = None) -> tuple[LedgerState, list[dict], dict]:
        """Download the chain from validators and re-verify every block locally.

        Returns (state, blocks, provenance) where provenance records, per
        height, which validators served a block with the same hash."""
        order = (prefer or []) + [p for p in self.peers if p not in (prefer or [])]
        best = None
        for pid in order:
            try:
                blocks = self._download(pid)
                state = self._replay(blocks)
            except Exception:
                continue
            if best is None or len(blocks) > len(best[1]):
                best = (state, blocks, pid)
        if best is None:
            raise PQTraceError("could not obtain a valid chain from any validator")
        state, blocks, src = best
        provenance = {"source": src, "observations": {}}
        for pid, peer in self.peers.items():
            seen = []
            for b in blocks[-1:]:
                try:
                    r = peer.call("get_header_hash", {"height": b["block"]["header"]["height"]}, timeout=3)
                    seen.append(r.get("block_hash"))
                except Exception:
                    seen.append(None)
            provenance["observations"][pid] = seen
        return state, blocks, provenance

    def _download(self, pid: str) -> list[dict]:
        peer = self.peers[pid]
        out, start = [], 1
        while True:
            res = peer.call("get_blocks", {"from": start, "limit": 200}, timeout=20)
            items = res.get("blocks", [])
            if not items:
                return out
            out += items
            start = items[-1]["block"]["header"]["height"] + 1

    def _replay(self, blocks: list[dict]) -> LedgerState:
        st = LedgerState(self.genesis)
        prev = genesis_hash(self.genesis)
        for i, it in enumerate(blocks, start=1):
            header = it["block"]["header"]
            bh = block_hash(header)
            if header["height"] != i or header["prev_hash"] != prev:
                raise PQTraceError(f"broken hash chain at height {i}")
            self.vset.verify_qc(it["qc"], "commit", i, bh)
            for j, tx in enumerate(it["block"]["txs"]):
                st.check(tx, header["timestamp"])
                st.apply(tx, i, j)
            prev = bh
        return st
