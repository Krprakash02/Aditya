"""Synthetic cyber-fraud world used to develop and demonstrate the framework.

No real NCRP/CFCFRMS data is available in this repository, so the generator simulates the
*mechanism* that makes withdrawal locations predictable in the real world:

* Fraud **syndicates** operate from a small number of base districts and cash out there.
* They receive victim money into **mule accounts** opened at branches all over the country.
  Mule accounts of one syndicate share **device fingerprints and phone numbers**, which is
  the signal that links a brand-new account to an existing network.
* Mule accounts are short-lived (they get frozen), so most complaints hit accounts with
  little or no history - the engine has to generalise through the network, not memorise.
* Some syndicates **migrate** their cash-out base mid-way, and some **emerge** late, so the
  data has concept drift that a static "top hotspot" list cannot follow.
* Each complaint has a reporting delay and each cash-out a lag; part of the cash-outs happen
  *after* the complaint is filed - the window in which a prediction is actionable.

The hub weights below are illustrative configuration for the simulation only. They are not
statistics and must not be read as claims about any district; a real deployment learns
everything from data.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from ..geo import DIST_KM, DISTRICTS, INDEX, N_DISTRICTS
from ..taxonomy import BANKS, CATEGORIES, CATEGORY_CODES
from ..timeutil import DAY, HOUR

HUB_WEIGHTS = {
    "JH-JAM": 6, "JH-DEO": 5, "JH-GIR": 4, "HR-NUH": 6, "RJ-BTP": 5, "RJ-ALW": 4,
    "UP-MTR": 4, "BR-NAL": 4, "BR-NAW": 3, "WB-NAD": 2, "JH-DHN": 2,
}
DOW_FACTOR = np.array([1.10, 1.05, 1.00, 1.00, 1.05, 0.85, 0.80])  # Mon..Sun


@dataclass
class SynthConfig:
    days: int = 180
    complaints_per_day: float = 160.0
    n_syndicates: int = 40
    n_legit_accounts: int = 3000
    growth: float = 0.6  # relative growth in daily complaint volume over the horizon
    seed: int = 2026


@dataclass
class Syndicate:
    sid: str
    base: int
    secondary: int
    migrate_at: float | None
    migrate_to: int | None
    active_from: float
    specialties: tuple[str, ...]
    activity: float
    lag_mean_h: float
    hour_profile: np.ndarray
    devices: list[str]
    phones: list[str]
    preferred_points: dict[int, list[str]] = field(default_factory=dict)

    def base_at(self, t: float) -> int:
        if self.migrate_at is not None and t >= self.migrate_at:
            return self.migrate_to  # type: ignore[return-value]
        return self.base


@dataclass
class Account:
    account_no: str
    bank: str
    branch: int
    syndicate: str | None
    devices: tuple[str, ...]
    phones: tuple[str, ...]
    opened_at: float
    closes_at: float


class World:
    def __init__(self, cfg: SynthConfig, start_ts: float):
        self.cfg = cfg
        self.rng = np.random.default_rng(cfg.seed)
        self.start = float(start_ts)
        self.end = self.start + cfg.days * DAY
        self._cseq = 0  # plain ints: itertools.count is not picklable on newer Pythons
        self._wseq = 0
        pop = np.array([d.pop for d in DISTRICTS], dtype=float)
        self._pop = pop / pop.sum()
        self._build_cash_points()
        self._build_syndicates()
        self._build_accounts()

    def _next_id(self, kind: str) -> str:
        if kind == "c":
            self._cseq += 1
            return f"C{self._cseq:08d}"
        self._wseq += 1
        return f"W{self._wseq:09d}"

    # ------------------------------------------------------------------ world building
    def _hexid(self, prefix: str) -> str:
        return f"{prefix}-{int(self.rng.integers(0, 2**32)):08X}"

    def _build_cash_points(self) -> None:
        rng, rows = self.rng, []
        self.points_by_district: dict[int, list[str]] = {}
        for i, d in enumerate(DISTRICTS):
            ids = []
            for j in range(int(5 + d.pop * 2)):
                kind = str(rng.choice(["ATM", "MICRO_ATM", "BRANCH"], p=[0.70, 0.24, 0.06]))
                pid = f"{d.code}-{kind[0]}{j:03d}"
                rows.append({
                    "point_id": pid, "district": d.code, "state": d.state_code,
                    "lat": round(d.lat + rng.normal(0, 0.06), 5), "lon": round(d.lon + rng.normal(0, 0.06), 5),
                    "kind": kind, "bank": BANKS[int(rng.integers(len(BANKS)))][0],
                })
                ids.append(pid)
            self.points_by_district[i] = ids
        self.cash_points = pd.DataFrame(rows)
        self._point_rows = self.cash_points.set_index("point_id").to_dict("index")

    def _build_syndicates(self) -> None:
        rng, cfg = self.rng, self.cfg
        hub_idx = np.array([INDEX[c] for c in HUB_WEIGHTS])
        hub_w = np.array(list(HUB_WEIGHTS.values()), dtype=float)
        hub_w /= hub_w.sum()
        self.syndicates: list[Syndicate] = []
        for k in range(cfg.n_syndicates):
            base = int(rng.choice(hub_idx, p=hub_w)) if rng.random() < 0.75 else int(rng.choice(N_DISTRICTS, p=self._pop))
            order = np.argsort(DIST_KM[base])
            if rng.random() < 0.5:
                secondary = int(rng.choice(order[1:4]))
            else:
                secondary = int(rng.choice(hub_idx, p=hub_w))
                if secondary == base:
                    secondary = int(order[1])
            migrate_at = migrate_to = None
            if rng.random() < 0.35:
                migrate_at = self.start + rng.uniform(0.3, 0.85) * cfg.days * DAY
                migrate_to = int(rng.choice([h for h in hub_idx if h != base]))
            if rng.random() < 0.8:
                active_from = self.start - 30 * DAY
            else:  # emerging syndicate
                active_from = self.start + rng.uniform(0.2, 0.7) * cfg.days * DAY
            prof = np.full(24, 0.05)
            hours = np.arange(24)
            for peak in rng.choice(24, size=2):
                circ = np.minimum(np.abs(hours - peak), 24 - np.abs(hours - peak))
                prof += np.exp(-0.5 * (circ / 2.0) ** 2)
            self.syndicates.append(Syndicate(
                sid=f"SYN-{k:03d}", base=base, secondary=secondary, migrate_at=migrate_at,
                migrate_to=migrate_to, active_from=active_from,
                specialties=tuple(str(c) for c in rng.choice(CATEGORY_CODES, size=2, replace=False)),
                activity=float(rng.lognormal(0.0, 0.6)),
                lag_mean_h=float(rng.choice([2, 4, 8, 16, 30], p=[0.15, 0.25, 0.30, 0.20, 0.10]) * rng.lognormal(0, 0.25)),
                hour_profile=prof / prof.sum(),
                devices=[self._hexid("DV") for _ in range(int(rng.integers(4, 11)))],
                phones=[self._hexid("PH") for _ in range(int(rng.integers(3, 9)))],
            ))
        self._syn_activity = np.array([s.activity for s in self.syndicates])
        self._syn_from = np.array([s.active_from for s in self.syndicates])

    def _account_no(self, bank: str) -> str:
        return f"{bank}{int(self.rng.integers(10**11, 10**12))}"

    def _build_accounts(self) -> None:
        rng = self.rng
        self.accounts: dict[str, Account] = {}
        self._syn_accounts: dict[str, tuple[np.ndarray, np.ndarray, list[str]]] = {}
        by_state: dict[str, list[int]] = {}
        for i, d in enumerate(DISTRICTS):
            by_state.setdefault(d.state_code, []).append(i)
        horizon = self.end + 120 * DAY
        for s in self.syndicates:
            rate = 0.8 * s.activity  # new mule accounts per day
            t = s.active_from
            starts, ends, ids = [], [], []
            while t < horizon:
                t += rng.exponential(DAY / rate)
                bank = BANKS[int(rng.integers(len(BANKS)))][0]
                if rng.random() < 0.5:
                    branch = int(rng.choice(by_state[DISTRICTS[s.base].state_code]))
                else:
                    branch = int(rng.choice(N_DISTRICTS, p=self._pop))
                if rng.random() < 0.15:  # opened on a fresh, unlinked device
                    devices: tuple[str, ...] = (self._hexid("DV"),)
                else:
                    devices = tuple(str(x) for x in rng.choice(s.devices, size=int(rng.integers(1, 3)), replace=False))
                if rng.random() < 0.01:  # rare cross-syndicate link (shared handset / broker)
                    other = self.syndicates[int(rng.integers(len(self.syndicates)))]
                    devices = devices + (str(rng.choice(other.devices)),)
                phones = () if rng.random() < 0.15 else (str(rng.choice(s.phones)),)
                acct = Account(self._account_no(bank), bank, branch, s.sid, devices, phones,
                               t, t + (2 + rng.exponential(6)) * DAY)
                self.accounts[acct.account_no] = acct
                starts.append(acct.opened_at)
                ends.append(acct.closes_at)
                ids.append(acct.account_no)
            self._syn_accounts[s.sid] = (np.array(starts), np.array(ends), ids)
        mule_accounts = [a for a in self.accounts.values()]
        for _ in range(self.cfg.n_legit_accounts):
            bank = BANKS[int(rng.integers(len(BANKS)))][0]
            phones: tuple[str, ...] = (self._hexid("PH"),)
            if rng.random() < 0.01:  # recycled SIM previously used by a mule
                phones = mule_accounts[int(rng.integers(len(mule_accounts)))].phones or phones
            acct = Account(self._account_no(bank), bank, int(rng.choice(N_DISTRICTS, p=self._pop)), None,
                           (self._hexid("DV"),), phones,
                           self.start + rng.uniform(-365, self.cfg.days) * DAY, math.inf)
            self.accounts[acct.account_no] = acct

    # ------------------------------------------------------------------ event generation
    def _pick_syndicate(self, t: float) -> Syndicate:
        w = self._syn_activity * (self._syn_from <= t)
        if w.sum() <= 0:
            w = self._syn_activity
        return self.syndicates[int(self.rng.choice(len(w), p=w / w.sum()))]

    def _pick_account(self, s: Syndicate, t: float) -> Account:
        starts, ends, ids = self._syn_accounts[s.sid]
        active = np.nonzero((starts <= t) & (ends > t))[0]
        if len(active):
            return self.accounts[ids[int(self.rng.choice(active))]]
        prior = np.nonzero(starts <= t)[0]
        return self.accounts[ids[int(prior[-1]) if len(prior) else 0]]

    def _complaint(self, fraud_time: float, complaint_time: float | None = None, time_scale: float = 1.0):
        rng = self.rng
        s = self._pick_syndicate(fraud_time)
        cat = str(rng.choice(s.specialties)) if rng.random() < 0.8 else str(rng.choice(CATEGORY_CODES))
        spec = CATEGORIES[cat]
        if complaint_time is None:
            delay_h = rng.exponential(0.7) if rng.random() < 0.35 else rng.lognormal(math.log(20), 1.1)
            complaint_time = fraud_time + float(np.clip(delay_h, 0.05, 240)) * HOUR
        acct = self._pick_account(s, fraud_time)
        r = rng.random()
        suspect_phone = str(rng.choice(s.phones)) if r < 0.55 else (self._hexid("PH") if r < 0.62 else None)
        victim = DISTRICTS[int(rng.choice(N_DISTRICTS, p=self._pop))]
        c = {
            "complaint_id": self._next_id("c"),
            "fraud_time": float(fraud_time),
            "complaint_time": float(complaint_time),
            "victim_district": victim.code,
            "victim_state": victim.state_code,
            "category": cat,
            "amount": float(max(500.0, round(rng.lognormal(math.log(spec.median_amount), spec.sigma), -1))),
            "payment_mode": str(rng.choice(list(spec.modes), p=list(spec.modes.values()))),
            "beneficiary_account": acct.account_no,
            "beneficiary_bank": acct.bank,
            "suspect_phone": suspect_phone,
            "true_syndicate": s.sid,
        }
        return c, self._cash_out(c, s, acct, time_scale)

    def _cash_out(self, c: dict, s: Syndicate, a: Account, time_scale: float) -> list[dict]:
        rng = self.rng
        if rng.random() < 0.15:  # layered onward / moved to crypto / frozen in time
            return []
        k = 1 + min(int(rng.poisson(0.5)), 3)
        ft, out = c["fraud_time"], []
        for j in range(k):
            lag_h = rng.gamma(2.0, s.lag_mean_h / 2.0) + j * rng.exponential(3.0)
            tw = ft + lag_h * HOUR * time_scale
            if time_scale == 1.0:  # snap to the syndicate's preferred operating hours
                snapped = math.floor(tw / DAY) * DAY + (int(rng.choice(24, p=s.hour_profile)) + rng.random()) * HOUR
                while snapped < ft + 0.25 * HOUR:
                    snapped += DAY
                if snapped - tw > 12 * HOUR and snapped - DAY >= ft + 0.25 * HOUR:
                    snapped -= DAY
                tw = snapped
            r = rng.random()
            if r < 0.62:
                d = s.base_at(tw)
            elif r < 0.77:
                d = s.secondary
            elif r < 0.90:
                d = a.branch
            else:
                d = int(rng.choice(N_DISTRICTS, p=self._pop))
            pts = self.points_by_district[d]
            pref = s.preferred_points.get(d)
            if pref is None:
                pref = [str(p) for p in rng.choice(pts, size=min(3, len(pts)), replace=False)]
                s.preferred_points[d] = pref
            pid = str(rng.choice(pref)) if rng.random() < 0.7 else str(rng.choice(pts))
            p = self._point_rows[pid]
            out.append({
                "withdrawal_id": self._next_id("w"),
                "complaint_id": c["complaint_id"],
                "account_no": a.account_no,
                "point_id": pid,
                "district": p["district"],
                "state": p["state"],
                "lat": p["lat"],
                "lon": p["lon"],
                "channel": p["kind"],
                "amount": float(max(500.0, round(c["amount"] / k * rng.uniform(0.6, 1.0), -2))),
                "withdrawal_time": float(tw),
                "observed_time": float(max(tw, c["complaint_time"]) + rng.exponential(6.0) * HOUR * time_scale),
            })
        return out

    def generate(self, ta: float, tb: float, *, only_reported_by: float | None = None):
        """Complaints whose fraud happened in ``[ta, tb)`` plus their cash-outs.

        ``only_reported_by`` drops complaints filed after that instant (not yet known).
        """
        rng, cfg = self.rng, self.cfg
        complaints, withdrawals = [], []
        day = math.floor(ta / DAY) * DAY
        fraud_hours = np.array([0.3] * 7 + [1.0] * 15 + [0.6] * 2)
        fraud_hours /= fraud_hours.sum()
        while day < tb:
            progress = (day - self.start) / (cfg.days * DAY)
            weekday = int(((day // DAY) + 3) % 7)  # 1970-01-01 was a Thursday
            rate = cfg.complaints_per_day * (1 + cfg.growth * progress) * DOW_FACTOR[weekday] * rng.lognormal(0, 0.08)
            for _ in range(int(rng.poisson(max(rate, 0.0)))):
                ft = day + (int(rng.choice(24, p=fraud_hours)) + rng.random()) * HOUR
                if not (ta <= ft < tb):
                    continue
                c, ws = self._complaint(ft)
                if only_reported_by is not None and c["complaint_time"] > only_reported_by:
                    continue
                complaints.append(c)
                withdrawals.extend(ws)
            day += DAY
        return self._frames(complaints, withdrawals)

    def generate_live(self, now: float, n: int, time_scale: float = 1.0):
        """``n`` complaints filed at ``now`` (for the live demo stream)."""
        complaints, withdrawals = [], []
        for _ in range(n):
            delay_h = self.rng.exponential(0.7) if self.rng.random() < 0.5 else self.rng.lognormal(math.log(6), 0.8)
            ft = now - float(np.clip(delay_h, 0.05, 72)) * HOUR * time_scale
            c, ws = self._complaint(ft, complaint_time=now, time_scale=time_scale)
            complaints.append(c)
            withdrawals.extend(ws)
        return self._frames(complaints, withdrawals)

    @staticmethod
    def _frames(complaints, withdrawals):
        c = pd.DataFrame(complaints)
        w = pd.DataFrame(withdrawals)
        if not len(c):
            c = pd.DataFrame(columns=["complaint_id", "fraud_time", "complaint_time", "victim_district", "victim_state",
                                      "category", "amount", "payment_mode", "beneficiary_account",
                                      "beneficiary_bank", "suspect_phone", "true_syndicate"])
        if not len(w):
            w = pd.DataFrame(columns=["withdrawal_id", "complaint_id", "account_no", "point_id", "district", "state",
                                      "lat", "lon", "channel", "amount", "withdrawal_time", "observed_time"])
        return c.sort_values("complaint_time", ignore_index=True), w.sort_values("observed_time", ignore_index=True)

    def registry(self, until: float) -> pd.DataFrame:
        """Bank-shared KYC / device-fingerprint records for accounts opened by ``until``.

        ``is_mule`` is simulation ground truth and is only used for offline evaluation.
        """
        rows = [{
            "account_no": a.account_no, "bank": a.bank, "branch_district": DISTRICTS[a.branch].code,
            "devices": "|".join(a.devices), "phones": "|".join(a.phones), "opened_at": a.opened_at,
            "is_mule": a.syndicate is not None,
        } for a in self.accounts.values() if a.opened_at <= until]
        return pd.DataFrame(rows)
