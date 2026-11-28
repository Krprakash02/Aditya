"""Point-in-time feature store for withdrawal-location prediction.

The ``HistoryStore`` is the single source of features for both training and serving. It is
updated *only* when a cash-out becomes known to the system (``observed_time``: the bank has
linked the withdrawal to a complaint), and features for a complaint are read at the
complaint's filing time. Replaying events in time order therefore yields training features
that are exactly what the live system would have seen - no look-ahead leakage - and the same
object keeps learning online after deployment.

All counters decay exponentially so that syndicates which move their cash-out base are
followed within days instead of being anchored to stale history.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict

import numpy as np

from ..geo import DIST_KM, INDEX
from ..taxonomy import CATEGORY_INDEX, PAYMENT_INDEX
from ..timeutil import DAY, HOUR
from .registry import AccountRegistry

TAU_NETWORK = 21 * DAY  # memory of account / device / phone / bank / category counters
TAU_GLOBAL = 7 * DAY    # memory of the national "where is cash coming out right now" prior

FEATURE_NAMES = [
    "acct_share", "acct_n", "net_share", "net_n", "phone_share", "phone_n",
    "bank_share", "cat_share", "glob_share", "is_branch", "branch_km", "victim_km",
    "center_km", "category", "payment_mode", "log_amount", "log_delay_h", "fraud_hour",
]
CATEGORICAL = [FEATURE_NAMES.index("category"), FEATURE_NAMES.index("payment_mode")]
F = len(FEATURE_NAMES)
FI = {n: i for i, n in enumerate(FEATURE_NAMES)}

LAG_FEATURES = ["category", "payment_mode", "log_amount", "fraud_hour", "net_lag_h", "cat_lag_h",
                "has_network", "log_delay_h"]


class Decayed:
    """A vector of exponentially-decayed counts with a single shared timestamp."""

    __slots__ = ("v", "t")

    def __init__(self, n: int):
        self.v = np.zeros(n)
        self.t = -math.inf

    def add(self, idx: int, t: float, w: float, tau: float) -> None:
        if self.t != -math.inf and t > self.t:
            self.v *= math.exp(-(t - self.t) / tau)
        if t > self.t:
            self.t = t
        self.v[idx] += w

    def at(self, t: float, tau: float) -> np.ndarray:
        if self.t == -math.inf:
            return self.v
        return self.v * math.exp(-max(0.0, t - self.t) / tau)


class EWMean:
    __slots__ = ("mean", "n")

    def __init__(self):
        self.mean, self.n = 0.0, 0

    def add(self, x: float) -> None:
        self.n += 1
        alpha = max(1.0 / self.n, 0.1)
        self.mean += alpha * (x - self.mean)


def _share(v: np.ndarray) -> tuple[np.ndarray, float]:
    s = float(v.sum())
    return (v / s if s > 0 else v), s


class HistoryStore:
    def __init__(self, n_districts: int):
        self.n = n_districts
        self.acct: dict[str, Decayed] = {}
        self.dev: dict[str, Decayed] = {}
        self.phone: dict[str, Decayed] = {}
        self.bank: dict[str, Decayed] = {}
        self.cat: dict[str, Decayed] = {}
        self.glob = Decayed(n_districts)
        self.lag_dev: dict[str, EWMean] = {}
        self.lag_cat: dict[str, EWMean] = {}
        self.point_counts: dict[int, Counter] = defaultdict(Counter)
        self.dev_points: dict[str, Counter] = defaultdict(Counter)
        self.n_observed = 0
        self.last_observed = -math.inf

    # ------------------------------------------------------------------ online update
    def update(self, w: dict, c: dict, registry: AccountRegistry) -> None:
        """Ingest one cash-out ``w`` (linked to complaint ``c``) at its observed time."""
        t = float(w["observed_time"])
        d = INDEX[w["district"]]
        info = registry.get(w["account_no"])
        devices = info.devices if info else ()
        phones = set(info.phones) if info else set()
        if c.get("suspect_phone"):
            phones.add(c["suspect_phone"])
        n = self.n
        for store, key in ((self.acct, w["account_no"]), (self.bank, c["beneficiary_bank"]), (self.cat, c["category"])):
            store.setdefault(key, Decayed(n)).add(d, t, 1.0, TAU_NETWORK)
        for dev in devices:
            self.dev.setdefault(dev, Decayed(n)).add(d, t, 1.0, TAU_NETWORK)
        for ph in phones:
            self.phone.setdefault(ph, Decayed(n)).add(d, t, 1.0, TAU_NETWORK)
        self.glob.add(d, t, 1.0, TAU_GLOBAL)
        lag_h = max(0.0, (float(w["withdrawal_time"]) - float(c["fraud_time"])) / HOUR)
        for dev in devices:
            self.lag_dev.setdefault(dev, EWMean()).add(lag_h)
        self.lag_cat.setdefault(c["category"], EWMean()).add(lag_h)
        pid = w.get("point_id")
        if pid:
            self.point_counts[d][pid] += 1
            for dev in devices:
                self.dev_points[dev][pid] += 1
        self.n_observed += 1
        self.last_observed = max(self.last_observed, t)

    # ------------------------------------------------------------------ feature reads
    def _vec(self, store: dict, key, t: float, tau: float = TAU_NETWORK) -> np.ndarray:
        obj = store.get(key) if key is not None else None
        return obj.at(t, tau) if obj is not None else np.zeros(self.n)

    def _sum(self, store: dict, keys, t: float) -> np.ndarray:
        out = np.zeros(self.n)
        for k in keys:
            obj = store.get(k)
            if obj is not None:
                out += obj.at(t, TAU_NETWORK)
        return out

    def build(self, c: dict, registry: AccountRegistry) -> tuple[np.ndarray, dict]:
        """Feature matrix (one row per candidate district) for complaint ``c``."""
        t = float(c["complaint_time"])
        n = self.n
        account = c.get("beneficiary_account")
        info = registry.get(account)
        devices = info.devices if info else ()
        phones = set(info.phones) if info else set()
        if c.get("suspect_phone"):
            phones.add(c["suspect_phone"])
        branch = info.branch if info and info.branch is not None else INDEX.get(c.get("beneficiary_branch_district") or "")
        bank = c.get("beneficiary_bank") or (info.bank if info else None)

        acct_s, acct_n = _share(self._vec(self.acct, account, t))
        net_s, net_n = _share(self._sum(self.dev, devices, t))
        ph_s, ph_n = _share(self._sum(self.phone, phones, t))
        bank_s, _ = _share(self._vec(self.bank, bank, t))
        cat_s, _ = _share(self._vec(self.cat, c.get("category"), t))
        glob_s, _ = _share(self.glob.at(t, TAU_GLOBAL))

        combined = acct_s * acct_n + net_s * net_n + ph_s * ph_n
        center = int(np.argmax(combined)) if combined.sum() > 0 else None

        X = np.empty((n, F), dtype=np.float32)
        X[:, FI["acct_share"]] = acct_s
        X[:, FI["acct_n"]] = math.log1p(acct_n)
        X[:, FI["net_share"]] = net_s
        X[:, FI["net_n"]] = math.log1p(net_n)
        X[:, FI["phone_share"]] = ph_s
        X[:, FI["phone_n"]] = math.log1p(ph_n)
        X[:, FI["bank_share"]] = bank_s
        X[:, FI["cat_share"]] = cat_s
        X[:, FI["glob_share"]] = glob_s
        X[:, FI["is_branch"]] = 0.0
        if branch is not None:
            X[branch, FI["is_branch"]] = 1.0
            X[:, FI["branch_km"]] = np.log1p(DIST_KM[branch])
        else:
            X[:, FI["branch_km"]] = np.nan
        victim = INDEX.get(c.get("victim_district") or "")
        X[:, FI["victim_km"]] = np.log1p(DIST_KM[victim]) if victim is not None else np.nan
        X[:, FI["center_km"]] = np.log1p(DIST_KM[center]) if center is not None else np.nan
        X[:, FI["category"]] = CATEGORY_INDEX.get(c.get("category"), -1)
        X[:, FI["payment_mode"]] = PAYMENT_INDEX.get(c.get("payment_mode"), -1)
        X[:, FI["log_amount"]] = math.log1p(float(c.get("amount") or 0.0))
        delay_h = max(0.0, (t - float(c.get("fraud_time") or t)) / HOUR)
        X[:, FI["log_delay_h"]] = math.log1p(delay_h)
        X[:, FI["fraud_hour"]] = ((float(c.get("fraud_time") or t) % DAY) / HOUR)

        # Transparent heuristic prior: used as a baseline, for hard-negative sampling and as
        # the exposure signal for the hotspot forecaster (kept model-free to avoid stacking leakage).
        parts = [(0.35, net_s, net_n), (0.25, acct_s, acct_n), (0.10, ph_s, ph_n),
                 (0.10, bank_s, 1.0 if bank_s.sum() else 0.0), (0.10, cat_s, 1.0 if cat_s.sum() else 0.0),
                 (0.10, glob_s, 1.0 if glob_s.sum() else 0.0)]
        prior = np.full(n, 1e-3)
        for weight, share, mass in parts:
            if mass > 0:
                prior += weight * share
        prior /= prior.sum()

        net_lag = [self.lag_dev[d].mean for d in devices if d in self.lag_dev]
        cat_lag = self.lag_cat.get(c.get("category"))
        aux = {
            "prior": prior,
            "acct_n": acct_n, "net_n": net_n, "phone_n": ph_n,
            "acct_share": acct_s, "net_share": net_s, "phone_share": ph_s, "glob_share": glob_s,
            "cat_share": cat_s, "branch": branch, "center": center, "devices": devices,
            "net_lag_h": float(np.mean(net_lag)) if net_lag else np.nan,
            "cat_lag_h": cat_lag.mean if cat_lag else np.nan,
            "delay_h": delay_h,
        }
        return X, aux

    def lag_features(self, c: dict, aux: dict) -> np.ndarray:
        return np.array([
            CATEGORY_INDEX.get(c.get("category"), -1),
            PAYMENT_INDEX.get(c.get("payment_mode"), -1),
            math.log1p(float(c.get("amount") or 0.0)),
            (float(c.get("fraud_time") or c["complaint_time"]) % DAY) / HOUR,
            aux["net_lag_h"], aux["cat_lag_h"],
            1.0 if aux["net_n"] > 0 else 0.0,
            math.log1p(aux["delay_h"]),
        ], dtype=np.float32)

    def top_points(self, district: int, devices, points_by_district: dict[int, list[str]], k: int = 3):
        """Most likely cash points within a district for this network."""
        cands = points_by_district.get(district, [])
        local = self.point_counts.get(district, Counter())
        scored = []
        for pid in cands:
            s = 0.5 + local.get(pid, 0)
            for dev in devices:
                s += 3.0 * self.dev_points.get(dev, Counter()).get(pid, 0)
            scored.append((s, pid))
        scored.sort(reverse=True)
        total = sum(s for s, _ in scored) or 1.0
        return [(pid, s / total) for s, pid in scored[:k]]
