"""Organisation workspace: offline provisioning and loading.

``provision`` runs once on an air-gapped admin workstation and produces::

    <dir>/org.json                 chain id, pinned genesis hash + root fingerprint, node addresses
    <dir>/genesis.json             CA-signed validator set, initial certificates, BFT parameters
    <dir>/ca/root.cert.json        ML-DSA-87 root certificate (public)
    <dir>/ca/root.key              root CA keystore (move to offline storage after setup)
    <dir>/identities/<s>/          per-subject keystore + certificate
    <dir>/secrets/watermark.key    organisation watermark key (client + investigator hosts)
    <dir>/nodes/<validator>/       per-validator ledger database

In a real deployment each validator directory goes to a different custodian
(e.g. Security, Legal, IT, Internal Audit) on a different machine.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..crypto.keystore import Identity
from ..crypto.pqc import DEFAULT_KEM_ALG, DEFAULT_SIG_ALG
from ..identity.pki import cert_fp, issue_cert
from ..ledger.chain import genesis_hash, make_genesis
from ..ledger.client import LedgerClient
from ..ledger.transport import HttpPeer
from ..util import PQTraceError, now_iso, random_hex, read_json, write_bytes, write_json


def provision(
    directory: str | Path,
    passphrase: str,
    validators: int = 4,
    senders: list[str] = ("hq-sender",),
    recipients: list[str] = ("alice", "bob", "carol", "dave", "erin"),
    investigators: list[str] = ("investigator",),
    host: str = "127.0.0.1",
    base_port: int = 7101,
    sig_alg: str = DEFAULT_SIG_ALG,
    kem_alg: str = DEFAULT_KEM_ALG,
) -> dict:
    d = Path(directory)
    if (d / "org.json").exists():
        raise PQTraceError(f"{d} already contains an organisation")
    chain_id = "pqtrace-" + random_hex(4)
    ca = Identity.generate("root-ca", sig_alg="ML-DSA-87", kem_alg=None)
    root = issue_cert(ca, None, ca, ["ca"], display_name="Organisation Root CA (offline)", valid_days=7300)
    ca.save(d / "ca" / "root.key", passphrase)
    write_json(d / "ca" / "root.cert.json", root)

    def make(subject: str, roles: list[str]) -> dict:
        ident = Identity.generate(subject, sig_alg=sig_alg, kem_alg=kem_alg)
        cert = issue_cert(ca, root, ident, roles)
        ident.save(d / "identities" / subject / "identity.key", passphrase)
        write_json(d / "identities" / subject / "cert.json", cert)
        return cert

    vids = [f"validator-{i}" for i in range(1, validators + 1)]
    vcerts = [make(v, ["validator"]) for v in vids]
    roles: dict[str, set] = {}
    for s in senders:
        roles.setdefault(s, set()).add("sender")
    for r in recipients:
        roles.setdefault(r, set()).add("recipient")
    for i in investigators:
        roles.setdefault(i, set()).add("investigator")
    ucerts = [make(s, sorted(rs)) for s, rs in roles.items()]
    genesis = make_genesis(ca, root, vcerts, ucerts, chain_id, now_iso())
    write_json(d / "genesis.json", genesis)
    write_bytes(d / "secrets" / "watermark.key", os.urandom(32).hex().encode(), private=True)
    org = {
        "chain_id": chain_id,
        "genesis_hash": genesis_hash(genesis),
        "root_fp": cert_fp(root),
        "validators": {v: {"url": f"http://{host}:{base_port + i}"} for i, v in enumerate(vids)},
        "watermark_key_file": "secrets/watermark.key",
    }
    write_json(d / "org.json", org)
    for v in vids:
        (d / "nodes" / v).mkdir(parents=True, exist_ok=True)
    return org


class Org:
    """Loaded workspace. ``peers`` may be overridden (e.g. in-process cluster)."""

    def __init__(self, directory: str | Path, peers: dict | None = None):
        self.dir = Path(directory)
        if not (self.dir / "org.json").exists():
            raise PQTraceError(f"{self.dir} is not a PQ-Trace organisation directory (run `pqtrace init`)")
        self.cfg = read_json(self.dir / "org.json")
        self.genesis = read_json(self.dir / "genesis.json")
        if genesis_hash(self.genesis) != self.cfg["genesis_hash"]:
            raise PQTraceError("genesis.json does not match the pinned genesis hash in org.json")
        self.peers = peers or {v: HttpPeer(c["url"]) for v, c in self.cfg["validators"].items()}
        self._client = None

    @property
    def client(self) -> LedgerClient:
        if self._client is None:
            self._client = LedgerClient(self.genesis, self.peers, self.cfg["genesis_hash"])
        return self._client

    def identity(self, subject: str, passphrase: str) -> Identity:
        p = self.dir / "identities" / subject / "identity.key"
        if not p.exists():
            raise PQTraceError(f"no identity for {subject!r} in this workspace")
        return Identity.load(p, passphrase)

    def cert(self, subject: str) -> dict:
        p = self.dir / "identities" / subject / "cert.json"
        if not p.exists():
            raise PQTraceError(f"no certificate for {subject!r}")
        return read_json(p)

    @property
    def root(self) -> dict:
        return self.genesis["root_ca"]

    def watermark_key(self) -> bytes:
        return bytes.fromhex((self.dir / self.cfg["watermark_key_file"]).read_text().strip())

    def validator_certs(self) -> dict[str, dict]:
        return {c["subject"]: c for c in self.genesis["validators"]}
