"""Pattern detection: mule-network discovery, pre-emptive mule flags and surge detection."""

from __future__ import annotations

import hashlib
import math
from collections import Counter, defaultdict

import numpy as np

from ..timeutil import DAY
from .registry import AccountRegistry


class UnionFind:
    def __init__(self):
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        parent = self.parent
        parent.setdefault(x, x)
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:  # path compression
            parent[x], x = root, parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def account_communities(registry: AccountRegistry, min_edge_weight: int = 2) -> dict[str, str]:
    """Group accounts into networks via a weighted identifier co-occurrence graph.

    Nodes are identifiers (device fingerprints, phones). Two identifiers are linked with a
    weight equal to the number of *distinct accounts* that use both. Only edges confirmed by
    ``min_edge_weight`` accounts are merged, so a single bridging account (a borrowed handset,
    a recycled SIM) cannot chain two syndicates - or a legitimate customer - into one giant
    component, which is what plain union-find over shared identifiers does at scale.
    """
    weights: Counter = Counter()
    for info in registry.accounts.values():
        ids = sorted(set(("d:" + d for d in info.devices)) | set(("p:" + p for p in info.phones)))
        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                weights[(ids[i], ids[j])] += 1
    uf = UnionFind()
    for (a, b), w in weights.items():
        if w >= min_edge_weight:
            uf.union(a, b)
    out: dict[str, str] = {}
    for acc, info in registry.accounts.items():
        roots = Counter(uf.find("d:" + d) for d in info.devices)
        if not roots:
            roots = Counter(uf.find("p:" + p) for p in info.phones)
        out[acc] = roots.most_common(1)[0][0] if roots else "a:" + acc
    return out


def build_clusters(registry: AccountRegistry, complaints_by_account: dict[str, dict], cashout_by_account: dict[str, Counter],
                   now: float, min_accounts: int = 2) -> list[dict]:
    """Mule networks (see ``account_communities``) that contain at least one reported account.

    ``complaints_by_account`` maps account -> {"n", "amount", "first", "last", "recent7", "prev21", "categories"}.
    """
    groups: dict[str, list[str]] = defaultdict(list)
    for acc, root in account_communities(registry).items():
        groups[root].append(acc)

    clusters = []
    for root, accs in groups.items():
        reported = [a for a in accs if a in complaints_by_account]
        if not reported or len(accs) < min_accounts:
            continue
        stats = [complaints_by_account[a] for a in reported]
        n_compl = sum(s["n"] for s in stats)
        recent7 = sum(s["recent7"] for s in stats)
        prev21 = sum(s["prev21"] for s in stats)
        districts: Counter = Counter()
        for a in reported:
            districts.update(cashout_by_account.get(a, Counter()))
        cats: Counter = Counter()
        for s in stats:
            cats.update(s["categories"])
        devices = {d for a in accs for d in registry.accounts[a].devices}
        phones = {p for a in accs for p in registry.accounts[a].phones}
        banks = Counter(registry.accounts[a].bank for a in accs)
        velocity_ratio = (recent7 / 7.0) / max(prev21 / 21.0, 0.25)
        clusters.append({
            "cluster_id": "NET-" + hashlib.sha1(root.encode()).hexdigest()[:8].upper(),
            "accounts": len(accs),
            "reported_accounts": len(reported),
            "unreported_accounts": len(accs) - len(reported),
            "devices": len(devices),
            "phones": len(phones),
            "complaints": n_compl,
            "amount": round(sum(s["amount"] for s in stats), 2),
            "first_seen": min(s["first"] for s in stats),
            "last_seen": max(s["last"] for s in stats),
            "complaints_7d": recent7,
            "velocity_ratio": round(velocity_ratio, 2),
            "emerging": bool(recent7 >= 5 and velocity_ratio >= 2.0),
            "top_cashout_districts": [{"district": d, "count": c} for d, c in districts.most_common(3)],
            "top_categories": [{"category": k, "count": v} for k, v in cats.most_common(2)],
            "banks": [{"bank": b, "accounts": n} for b, n in banks.most_common(4)],
            "members": sorted(accs),
        })
    clusters.sort(key=lambda c: (c["complaints_7d"], c["complaints"]), reverse=True)
    return clusters


def suspected_mules(registry: AccountRegistry, complaints_by_account: dict[str, dict], now: float,
                    opened_within_days: float = 90.0, limit: int = 200) -> list[dict]:
    """Accounts not yet named in any complaint but linked to reported mule accounts.

    These are the accounts a bank can put under enhanced monitoring *before* victim money
    lands in them. Device links weigh more than phone links (SIMs get recycled).
    """
    out = []
    for acc, info in registry.accounts.items():
        if acc in complaints_by_account:
            continue
        if info.opened_at is not None and info.opened_at < now - opened_within_days * DAY:
            continue
        dev_links, ph_links = set(), set()
        for d in info.devices:
            dev_links |= {a for a in registry.by_device.get(d, ()) if a in complaints_by_account}
        for p in info.phones:
            ph_links |= {a for a in registry.by_phone.get(p, ()) if a in complaints_by_account}
        ph_links -= dev_links
        if not dev_links and not ph_links:
            continue
        evidence = (1.0 * sum(math.log1p(complaints_by_account[a]["n"]) for a in dev_links)
                    + 0.35 * sum(math.log1p(complaints_by_account[a]["n"]) for a in ph_links))
        out.append({
            "account_no": acc,
            "bank": info.bank,
            "opened_at": info.opened_at,
            "score": round(1.0 - math.exp(-evidence), 4),
            "linked_via_device": sorted(dev_links)[:5],
            "linked_via_phone": sorted(ph_links)[:5],
            "linked_complaints": sum(complaints_by_account[a]["n"] for a in dev_links | ph_links),
        })
    out.sort(key=lambda r: (r["score"], r["linked_complaints"]), reverse=True)
    return out[:limit]


def surge_scores(last24: np.ndarray, baseline_daily: np.ndarray) -> np.ndarray:
    """Poisson z-score of the last-24h count against the trailing daily mean."""
    mu = baseline_daily.mean(axis=0) if len(baseline_daily) else np.zeros_like(last24)
    return (last24 - mu) / np.sqrt(mu + 0.5)
