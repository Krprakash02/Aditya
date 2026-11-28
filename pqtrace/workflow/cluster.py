"""Run validator nodes for an organisation (HTTP for deployment, in-process for tests)."""

from __future__ import annotations

from urllib.parse import urlparse

from ..ledger.node import ValidatorNode
from ..ledger.transport import HttpPeer, LocalPeer, serve
from .org import Org


def build_node(org: Org, vid: str, passphrase: str, base_timeout: float = 1.5) -> ValidatorNode:
    ident = org.identity(vid, passphrase)
    return ValidatorNode(ident, org.genesis, str(org.dir / "nodes" / vid / "ledger.db"), base_timeout=base_timeout)


def run_http_node(org: Org, vid: str, passphrase: str, host: str | None = None, port: int | None = None):
    node = build_node(org, vid, passphrase)
    node.peers = {v: HttpPeer(c["url"]) for v, c in org.cfg["validators"].items() if v != vid}
    u = urlparse(org.cfg["validators"][vid]["url"])
    srv = serve(node, host or u.hostname, port or u.port)
    node.start()
    return node, srv


def start_local_cluster(org_dir, passphrase: str, base_timeout: float = 0.6) -> tuple[Org, list[ValidatorNode]]:
    org = Org(org_dir)
    nodes = [build_node(org, vid, passphrase, base_timeout) for vid in org.cfg["validators"]]
    peers = {n.id: LocalPeer(n) for n in nodes}
    for n in nodes:
        n.peers = {k: v for k, v in peers.items() if k != n.id}
        n.start()
    return Org(org_dir, peers=peers), nodes
