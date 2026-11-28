"""Online serving facade over the trained models and the live feature store."""

from __future__ import annotations

import math
import threading
from collections import OrderedDict, defaultdict
from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd

from ..geo import DIST_KM, DISTRICTS, INDEX, N_DISTRICTS, district_dict
from ..taxonomy import CATEGORIES
from ..timeutil import HOUR, day_index
from . import hotspot as hs
from .features import HistoryStore
from .registry import AccountRegistry
from .training import normalise

MODEL_VERSION = "cs-ranker-1"
OPEN_WINDOW_S = 48 * HOUR


@dataclass
class OpenComplaint:
    t: float
    dist: np.ndarray
    amount: float
    category: str
    withdrawn: bool = False


def risk_level(index: float) -> str:
    if index >= 70:
        return "CRITICAL"
    if index >= 40:
        return "HIGH"
    if index >= 15:
        return "MEDIUM"
    return "LOW"


class Engine:
    def __init__(self, bundle: dict, cash_points: pd.DataFrame):
        self.ranker = bundle["ranker"]
        self.alpha = float(bundle.get("alpha", 1.0))
        self.lag50 = bundle["lag50"]
        self.lag90 = bundle["lag90"]
        self.hotspot = bundle["hotspot"]
        self.store: HistoryStore = bundle["store"]
        self.registry: AccountRegistry = bundle["registry"]
        self.metrics: dict = bundle.get("metrics", {})
        self.snapshot_time: float = float(bundle.get("snapshot_time", 0.0))
        self.version = bundle.get("version", MODEL_VERSION)
        self.lock = threading.RLock()
        self.points = cash_points.set_index("point_id").to_dict("index")
        self.points_by_district: dict[int, list[str]] = defaultdict(list)
        for pid, row in self.points.items():
            self.points_by_district[INDEX[row["district"]]].append(pid)
        self.daily_counts: dict[int, np.ndarray] = defaultdict(lambda: np.zeros(N_DISTRICTS))
        self.daily_exposure: dict[int, np.ndarray] = defaultdict(lambda: np.zeros(N_DISTRICTS))
        self.open: OrderedDict[str, OpenComplaint] = OrderedDict()
        self._seen_withdrawals: set[str] = set()

    # ------------------------------------------------------------------ persistence
    @staticmethod
    def save_bundle(path, bundle: dict) -> None:
        joblib.dump(bundle, path, compress=3)

    @classmethod
    def load(cls, path, cash_points: pd.DataFrame) -> "Engine":
        return cls(joblib.load(path), cash_points)

    # ------------------------------------------------------------------ prediction
    def predict(self, c: dict, top_k: int = 5) -> dict:
        """Ranked likely cash-out districts / cash points and a timing window for complaint ``c``."""
        with self.lock:
            X, aux = self.store.build(c, self.registry)
        return self.predict_batch([c], [X], [aux], top_k)[0]

    def predict_batch(self, cs: list[dict], Xs: list[np.ndarray], auxs: list[dict], top_k: int = 5) -> list[dict]:
        """Vectorised prediction from precomputed point-in-time features."""
        if not cs:
            return []
        scores = self.ranker.predict_proba(np.vstack(Xs))[:, 1].reshape(len(cs), -1)
        LF = np.vstack([self.store.lag_features(c, a) for c, a in zip(cs, auxs)])
        q50s = np.expm1(self.lag50.predict(LF))
        q90s = np.expm1(self.lag90.predict(LF))
        return [self._assemble(c, normalise(s, self.alpha), aux, float(q50), float(q90), top_k)
                for c, s, aux, q50, q90 in zip(cs, scores, auxs, q50s, q90s)]

    def _assemble(self, c: dict, p: np.ndarray, aux: dict, q50: float, q90: float, top_k: int) -> dict:
        with self.lock:
            network = self.registry.linked_accounts(c.get("beneficiary_account") or "", c.get("suspect_phone"))
            order = np.argsort(-p)[:top_k]
            districts = []
            for rank, i in enumerate(order, start=1):
                i = int(i)
                pts = self.store.top_points(i, aux["devices"], self.points_by_district)
                districts.append({
                    **district_dict(i),
                    "rank": rank,
                    "probability": round(float(p[i]), 4),
                    "drivers": self._drivers(i, aux, c, len(network)),
                    "cash_points": [{"point_id": pid, "score": round(s, 3), **{k: self.points[pid][k] for k in ("lat", "lon", "kind", "bank")}}
                                    for pid, s in pts],
                })
        q50 = max(0.0, q50)
        q90 = max(q50, q90)
        ft = float(c.get("fraud_time") or c["complaint_time"])
        ct = float(c["complaint_time"])
        median_at, p90_at = ft + q50 * HOUR, ft + q90 * HOUR
        if p90_at < ct:
            status = "LIKELY_PASSED"
        elif median_at - ct <= 6 * HOUR:
            status = "IMMINENT"
        else:
            status = "OPEN"
        if aux["acct_n"] > 0:
            basis = "account_history"
        elif aux["net_n"] > 0 or aux["phone_n"] > 0:
            basis = "linked_network"
        else:
            basis = "priors_only"
        cum = float(sum(d["probability"] for d in districts[:3]))
        return {
            "model_version": self.version,
            "districts": districts,
            "top3_probability": round(cum, 4),
            "window": {
                "status": status,
                "median_hours_after_fraud": round(q50, 1),
                "p90_hours_after_fraud": round(q90, 1),
                "median_at": median_at,
                "p90_at": p90_at,
            },
            "context": {
                "basis": basis,
                "account_history_events": round(aux["acct_n"], 2),
                "network_history_events": round(aux["net_n"], 2),
                "linked_accounts": len(network),
                "known_account": self.registry.get(c.get("beneficiary_account")) is not None,
            },
            "_prior": aux["prior"],
            "_dist": p,
        }

    def _drivers(self, i: int, aux: dict, c: dict, network_size: int) -> list[str]:
        out = []
        a = float(aux["acct_share"][i])
        if aux["acct_n"] > 0 and a >= 0.15:
            out.append(f"{a:.0%} of this beneficiary account's earlier cash-outs happened here")
        n = float(aux["net_share"][i])
        if aux["net_n"] > 0 and n >= 0.15:
            out.append(f"{n:.0%} of cash-outs by the linked device network ({network_size} linked accounts) happened here")
        ph = float(aux["phone_share"][i])
        if aux["phone_n"] > 0 and ph >= 0.15:
            out.append(f"{ph:.0%} of cash-outs tied to the suspect / registered phone happened here")
        if aux["branch"] == i:
            out.append("Home branch district of the beneficiary account")
        g = float(aux["glob_share"][i])
        if g >= 0.08:
            out.append(f"National hotspot: {g:.0%} of all cash-outs in the last week")
        cs = float(aux["cat_share"][i])
        cat = CATEGORIES.get(c.get("category"))
        if cs >= 0.12 and cat:
            out.append(f"{cs:.0%} of recent '{cat.label}' cash-outs occur here")
        center = aux["center"]
        if center is not None and center != i and DIST_KM[center, i] < 150:
            out.append(f"{DIST_KM[center, i]:.0f} km from the network's main cash-out area ({DISTRICTS[center].name})")
        return out or ["Low-evidence candidate (general priors only)"]

    # ------------------------------------------------------------------ online learning
    def learn_account(self, account_no: str, bank: str, branch_district: str | None, devices=(), phones=(),
                      opened_at: float | None = None) -> None:
        with self.lock:
            self.registry.add(account_no, bank, branch_district, devices, phones, opened_at)

    def register_complaint(self, c: dict, prior: np.ndarray, dist: np.ndarray, withdrawn: bool = False) -> None:
        with self.lock:
            self.daily_exposure[day_index(float(c["complaint_time"]))] += prior
            self.open[c["complaint_id"]] = OpenComplaint(float(c["complaint_time"]), np.asarray(dist, float),
                                                         float(c.get("amount") or 0.0), c.get("category"), withdrawn)
            cutoff = float(c["complaint_time"]) - 3 * OPEN_WINDOW_S
            while self.open:
                cid, oc = next(iter(self.open.items()))
                if oc.t >= cutoff:
                    break
                self.open.popitem(last=False)

    def observe_withdrawal(self, w: dict, c: dict, update_store: bool = True) -> bool:
        with self.lock:
            if w["withdrawal_id"] in self._seen_withdrawals:
                return False
            self._seen_withdrawals.add(w["withdrawal_id"])
            if update_store:
                self.store.update(w, c, self.registry)
            self.daily_counts[day_index(float(w["withdrawal_time"]))][INDEX[w["district"]]] += 1
            oc = self.open.get(c["complaint_id"])
            if oc is not None:
                oc.withdrawn = True
            return True

    # ------------------------------------------------------------------ geospatial risk
    def forecast(self, now: float) -> np.ndarray:
        """Expected cash-out events per district for the current day (next ~24h)."""
        T = day_index(now)
        k = hs.MIN_HISTORY_DAYS
        with self.lock:
            counts = np.vstack([self.daily_counts.get(T - k + j, np.zeros(N_DISTRICTS)) for j in range(k + 1)])
            expo = np.vstack([self.daily_exposure.get(T - k + j, np.zeros(N_DISTRICTS)) for j in range(k + 1)])
        X = hs.panel_features(counts, expo, k, T)
        return np.clip(self.hotspot.predict(X), 0.0, None)

    def live_exposure(self, now: float, category: str | None = None):
        ev = np.zeros(N_DISTRICTS)
        amt = np.zeros(N_DISTRICTS)
        n = 0
        with self.lock:
            for oc in self.open.values():
                if oc.withdrawn or now - oc.t > OPEN_WINDOW_S or oc.t > now:
                    continue
                if category and oc.category != category:
                    continue
                ev += oc.dist
                amt += oc.dist * oc.amount
                n += 1
        return ev, amt, n

    def district_risk(self, now: float, category: str | None = None, category_share: np.ndarray | None = None) -> list[dict]:
        f = self.forecast(now)
        if category and category_share is not None:
            f = f * category_share
        ev, amt, n_open = self.live_exposure(now, category)
        score = f + ev
        scale = max(float(score.max()), 5.0)  # floor keeps quiet days from looking critical
        rows = []
        for i in np.argsort(-score):
            i = int(i)
            idx = 100.0 * score[i] / scale
            rows.append({
                **district_dict(i),
                "forecast_24h": round(float(f[i]), 2),
                "pending_exposure": round(float(ev[i]), 2),
                "amount_at_risk": round(float(amt[i]), 0),
                "risk_score": round(float(score[i]), 2),
                "risk_index": round(idx, 1),
                "risk_level": risk_level(idx),
            })
        return rows

    def heat_points(self, risk_rows: list[dict]) -> list[list[float]]:
        """ATM / BC-point level intensities: district risk spread by historical point usage."""
        pts = []
        top = max((r["risk_score"] for r in risk_rows), default=0.0) or 1.0
        with self.lock:
            for r in risk_rows:
                if r["risk_score"] <= 0:
                    continue
                i = INDEX[r["code"]]
                ids = self.points_by_district.get(i, [])
                local = self.store.point_counts.get(i, {})
                w = np.array([0.5 + local.get(pid, 0) for pid in ids], float)
                if not len(w):
                    continue
                w /= w.sum()
                for pid, wi in zip(ids, w):
                    p = self.points[pid]
                    pts.append([p["lat"], p["lon"], round(float(r["risk_score"] / top * wi * len(ids) ** 0.5), 4)])
        return pts

    def stats(self) -> dict:
        return {
            "model_version": self.version,
            "registry_accounts": len(self.registry),
            "observed_cashouts": self.store.n_observed,
            "open_complaints": sum(1 for o in self.open.values() if not o.withdrawn),
            "calibration_alpha": self.alpha,
        }


def nan_to_none(x):
    return None if x is None or (isinstance(x, float) and math.isnan(x)) else x
