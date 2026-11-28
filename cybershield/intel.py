"""Intelligence service: ties the engine, persistence and alerting into the live workflow.

    complaint (NCRP)  ->  predict  ->  persist  ->  alert (dedup, route, deliver)
    cash-out (bank)   ->  learn    ->  persist  ->  close the loop on matching alerts
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone

import numpy as np

from .alerts import rules
from .alerts.service import AlertService, parse_alert
from .config import Settings
from .engine import patterns
from .engine.service import Engine
from .geo import DISTRICTS, INDEX, N_DISTRICTS, nearest_district
from .storage import Database
from .taxonomy import CATEGORIES, PAYMENT_MODES
from .timeutil import DAY, day_index, parse_ts

COMPLAINT_FIELDS = ("complaint_id", "fraud_time", "complaint_time", "victim_district", "victim_state", "category", "amount",
                    "payment_mode", "beneficiary_account", "beneficiary_bank", "suspect_phone")


class ValidationError(ValueError):
    pass


def _vec(v) -> str:
    return json.dumps([round(float(x), 5) for x in v])


class IntelligenceService:
    def __init__(self, settings: Settings, db: Database, engine: Engine, alerts: AlertService, world_bundle: dict | None = None):
        self.settings, self.db, self.engine, self.alerts = settings, db, engine, alerts
        self.world = world_bundle.get("world") if world_bundle else None
        self.pending_feed: list[dict] = list(world_bundle.get("pending", [])) if world_bundle else []
        self._feed_lock = threading.Lock()
        self._pattern_cache: tuple[float, dict] | None = None
        self._catshare_cache: tuple[float, dict] | None = None
        self.demo_stream_enabled = settings.demo_stream

    # ------------------------------------------------------------------ complaints
    def normalise_complaint(self, payload: dict, now: float) -> dict:
        c = {k: payload.get(k) for k in COMPLAINT_FIELDS}
        if not c["beneficiary_account"]:
            raise ValidationError("beneficiary_account is required")
        if c["category"] not in CATEGORIES:
            raise ValidationError(f"unknown category {c['category']!r}")
        if c["victim_district"] not in INDEX:
            raise ValidationError(f"unknown victim_district {c['victim_district']!r}")
        if c["payment_mode"] and c["payment_mode"] not in PAYMENT_MODES:
            raise ValidationError(f"unknown payment_mode {c['payment_mode']!r}")
        try:
            c["amount"] = float(c["amount"])
        except (TypeError, ValueError):
            raise ValidationError("amount must be a number") from None
        if not (0 < c["amount"] < 1e10):
            raise ValidationError("amount out of range")
        c["complaint_time"] = parse_ts(c["complaint_time"]) if c["complaint_time"] is not None else now
        c["fraud_time"] = parse_ts(c["fraud_time"]) if c["fraud_time"] is not None else c["complaint_time"]
        if c["fraud_time"] > c["complaint_time"]:
            raise ValidationError("fraud_time cannot be after complaint_time")
        c["victim_state"] = DISTRICTS[INDEX[c["victim_district"]]].state_code
        c["complaint_id"] = c["complaint_id"] or f"NC-{datetime.fromtimestamp(now, timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8].upper()}"
        info = self.engine.registry.get(c["beneficiary_account"])
        c["beneficiary_bank"] = c["beneficiary_bank"] or (info.bank if info else None)
        if not c["beneficiary_bank"]:
            raise ValidationError("beneficiary_bank is required for accounts unknown to the registry")
        c["beneficiary_branch_district"] = payload.get("beneficiary_branch_district")
        return c

    def ingest_complaint(self, payload: dict, source: str = "api", now: float | None = None, deliver: bool = True) -> dict:
        now = now or time.time()
        c = self.normalise_complaint(payload, now)
        if self.db.scalar("SELECT 1 FROM complaints WHERE complaint_id=?", (c["complaint_id"],)):
            raise ValidationError(f"complaint {c['complaint_id']} already ingested")
        devices, phones = payload.get("beneficiary_devices") or (), payload.get("beneficiary_phones") or ()
        if devices or phones or c["beneficiary_branch_district"] or not self.engine.registry.get(c["beneficiary_account"]):
            self.learn_account(c["beneficiary_account"], c["beneficiary_bank"], c["beneficiary_branch_district"], devices, phones)
        pred = self.engine.predict(c)
        prior, dist = pred.pop("_prior"), pred.pop("_dist")
        self._store_complaint(c, pred, prior, dist, source, now)
        self.engine.register_complaint(c, prior, dist)
        alert, created = self.alerts.raise_alert(rules.forecast_alert(c, pred, now), deliver=deliver)
        return {"complaint": {k: c[k] for k in COMPLAINT_FIELDS}, "prediction": pred,
                "alert": self.alerts.card(alert), "alert_created": created}

    def _store_complaint(self, c: dict, pred: dict | None, prior, dist, source: str, now: float) -> None:
        self.db.insert("complaints", {
            **{k: c.get(k) for k in COMPLAINT_FIELDS},
            "prediction": json.dumps(pred, default=str) if pred else None,
            "prior_vec": _vec(prior) if prior is not None else None,
            "dist_vec": _vec(dist) if dist is not None else None,
            "source": source, "ingested_at": now,
        })

    def learn_account(self, account_no, bank, branch_district=None, devices=(), phones=(), opened_at=None) -> None:
        if branch_district and branch_district not in INDEX:
            raise ValidationError(f"unknown beneficiary_branch_district {branch_district!r}")
        self.engine.learn_account(account_no, bank, branch_district, devices, phones, opened_at)
        info = self.engine.registry.get(account_no)
        self.db.execute(
            "INSERT INTO accounts(account_no, bank, branch_district, devices, phones, opened_at, source) VALUES(?,?,?,?,?,?, 'live') "
            "ON CONFLICT(account_no) DO UPDATE SET devices=excluded.devices, phones=excluded.phones, "
            "branch_district=COALESCE(excluded.branch_district, accounts.branch_district), source='live'",
            (account_no, info.bank, DISTRICTS[info.branch].code if info.branch is not None else None,
             "|".join(info.devices), "|".join(info.phones), info.opened_at))

    # ------------------------------------------------------------------ bank cash-out feedback
    def report_withdrawal(self, payload: dict, source: str = "bank-api", now: float | None = None,
                          bank_scope: str | None = None) -> dict:
        now = now or time.time()
        cid = payload.get("complaint_id")
        c = None
        if cid:
            c = self.db.one("SELECT * FROM complaints WHERE complaint_id=?", (cid,))
        elif payload.get("account_no"):
            c = self.db.one("SELECT * FROM complaints WHERE beneficiary_account=? ORDER BY complaint_time DESC LIMIT 1",
                            (payload["account_no"],))
        if c is None:
            raise ValidationError("no complaint found for this cash-out (give complaint_id or a reported account_no)")
        if bank_scope and c["beneficiary_bank"] != bank_scope:
            raise PermissionError("cash-out belongs to another bank's account")
        pid = payload.get("point_id")
        point = self.engine.points.get(pid) if pid else None
        if point:
            district, lat, lon, channel = point["district"], point["lat"], point["lon"], point["kind"]
        elif payload.get("lat") is not None and payload.get("lon") is not None:
            lat, lon = float(payload["lat"]), float(payload["lon"])
            district, channel = DISTRICTS[nearest_district(lat, lon)].code, payload.get("channel") or "ATM"
        elif payload.get("district") in INDEX:
            d = DISTRICTS[INDEX[payload["district"]]]
            district, lat, lon, channel = d.code, d.lat, d.lon, payload.get("channel") or "ATM"
        else:
            raise ValidationError("give a known point_id, lat/lon, or district code")
        w = {
            "withdrawal_id": payload.get("withdrawal_id") or f"W-{uuid.uuid4().hex[:12].upper()}",
            "complaint_id": c["complaint_id"],
            "account_no": payload.get("account_no") or c["beneficiary_account"],
            "point_id": pid if point else None,
            "district": district, "state": DISTRICTS[INDEX[district]].state_code, "lat": lat, "lon": lon,
            "channel": channel, "amount": float(payload.get("amount") or 0.0),
            "withdrawal_time": parse_ts(payload["withdrawal_time"]) if payload.get("withdrawal_time") is not None else now,
            "observed_time": now, "source": source,
        }
        if self.db.scalar("SELECT 1 FROM withdrawals WHERE withdrawal_id=?", (w["withdrawal_id"],)):
            raise ValidationError(f"withdrawal {w['withdrawal_id']} already reported")
        self.db.insert("withdrawals", w)
        self.engine.observe_withdrawal(w, c)
        feedback = []
        for a in self.db.all("SELECT * FROM alerts WHERE type='WITHDRAWAL_FORECAST' AND complaint_ids LIKE ?",
                             (f"%|{c['complaint_id']}|%",)):
            updated = self.alerts.record_outcome(parse_alert(a), w)
            feedback.append({"alert": updated["ref"], **(updated["outcome"]["observed"][-1])})
        return {"withdrawal": w, "feedback": feedback}

    # ------------------------------------------------------------------ live state
    def rebuild_live_state(self, now: float | None = None) -> dict:
        """Re-derive in-memory live state (daily counts, exposure, open complaints) from the DB."""
        now = now or time.time()
        eng = self.engine
        for a in self.db.all("SELECT * FROM accounts WHERE source='live'"):
            eng.learn_account(a["account_no"], a["bank"], a["branch_district"], a["devices"], a["phones"], a["opened_at"])
        since = (day_index(now) - 35) * DAY
        n_counts = 0
        for w in self.db.all("SELECT withdrawal_time, district FROM withdrawals WHERE withdrawal_time>=?", (since,)):
            eng.daily_counts[day_index(w["withdrawal_time"])][INDEX[w["district"]]] += 1
            n_counts += 1
        cmap: dict[str, dict] = {}
        n_replayed = 0
        for w in self.db.all("SELECT * FROM withdrawals WHERE source!='history' AND observed_time>? ORDER BY observed_time",
                             (eng.snapshot_time,)):
            c = cmap.get(w["complaint_id"]) or self.db.one("SELECT * FROM complaints WHERE complaint_id=?", (w["complaint_id"],))
            cmap[w["complaint_id"]] = c
            if c:
                with eng.lock:
                    eng.store.update(w, c, eng.registry)
                n_replayed += 1
        rows = self.db.all(
            "SELECT c.*, EXISTS(SELECT 1 FROM withdrawals w WHERE w.complaint_id=c.complaint_id) AS withdrawn "
            "FROM complaints c WHERE c.complaint_time>=? AND c.prior_vec IS NOT NULL AND c.dist_vec IS NOT NULL ORDER BY c.complaint_time", (now - 3 * DAY,))
        for c in rows:
            eng.register_complaint(c, np.array(json.loads(c["prior_vec"])), np.array(json.loads(c["dist_vec"])),
                                   bool(c["withdrawn"]))
        return {"daily_counts": n_counts, "replayed_live_cashouts": n_replayed, "open_complaints": len(rows)}

    # ------------------------------------------------------------------ analytics
    def category_share(self, now: float) -> dict[str, np.ndarray]:
        if self._catshare_cache and now - self._catshare_cache[0] < 600:
            return self._catshare_cache[1]
        rows = self.db.all("SELECT w.district, c.category, COUNT(*) n FROM withdrawals w JOIN complaints c "
                           "ON c.complaint_id=w.complaint_id WHERE w.withdrawal_time>=? GROUP BY w.district, c.category",
                           (now - 30 * DAY,))
        tot = np.zeros(N_DISTRICTS)
        per: dict[str, np.ndarray] = {k: np.zeros(N_DISTRICTS) for k in CATEGORIES}
        for r in rows:
            i = INDEX[r["district"]]
            tot[i] += r["n"]
            if r["category"] in per:
                per[r["category"]][i] += r["n"]
        out = {k: v / np.maximum(tot, 1) for k, v in per.items()}
        self._catshare_cache = (now, out)
        return out

    def district_risk(self, now: float, category: str | None = None) -> list[dict]:
        share = self.category_share(now).get(category) if category else None
        return self.engine.district_risk(now, category, share)

    def pattern_snapshot(self, now: float, force: bool = False) -> dict:
        if not force and self._pattern_cache and now - self._pattern_cache[0] < 300:
            return self._pattern_cache[1]
        cba: dict[str, dict] = {}
        for r in self.db.all(
                "SELECT beneficiary_account a, COUNT(*) n, SUM(amount) amount, MIN(complaint_time) first, MAX(complaint_time) last, "
                "SUM(complaint_time>=?) recent7, SUM(complaint_time<? AND complaint_time>=?) prev21, GROUP_CONCAT(category) cats "
                "FROM complaints GROUP BY beneficiary_account", (now - 7 * DAY, now - 7 * DAY, now - 28 * DAY)):
            cba[r["a"]] = {"n": r["n"], "amount": r["amount"] or 0.0, "first": r["first"], "last": r["last"],
                           "recent7": r["recent7"] or 0, "prev21": r["prev21"] or 0,
                           "categories": Counter((r["cats"] or "").split(","))}
        cbo: dict[str, Counter] = {}
        for r in self.db.all("SELECT account_no, district, COUNT(*) n FROM withdrawals GROUP BY account_no, district"):
            cbo.setdefault(r["account_no"], Counter())[r["district"]] = r["n"]
        with self.engine.lock:
            clusters = patterns.build_clusters(self.engine.registry, cba, cbo, now)
            suspects = patterns.suspected_mules(self.engine.registry, cba, now)
        snap = {"generated_at": now, "clusters": clusters, "suspects": suspects}
        self._pattern_cache = (now, snap)
        return snap

    def surges(self, now: float) -> list[dict]:
        last24 = np.zeros(N_DISTRICTS)
        for r in self.db.all("SELECT district, COUNT(*) n FROM withdrawals WHERE withdrawal_time>=? AND withdrawal_time<=? "
                             "GROUP BY district", (now - DAY, now)):
            last24[INDEX[r["district"]]] = r["n"]
        T = day_index(now)
        base = np.vstack([self.engine.daily_counts.get(T - k, np.zeros(N_DISTRICTS)) for k in range(2, 30)])
        z = patterns.surge_scores(last24, base)
        mu = base.mean(axis=0)
        return [{"code": DISTRICTS[i].code, "name": DISTRICTS[i].name, "z": round(float(z[i]), 2),
                 "last24": float(last24[i]), "baseline": round(float(mu[i]), 2)}
                for i in np.argsort(-z) if z[i] >= 3 and last24[i] >= 5]

    def hotspot_scan(self, now: float | None = None, deliver: bool = True) -> list[dict]:
        now = now or time.time()
        day_key = datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%d")
        rows = self.district_risk(now)
        tops = {}
        for r in rows[:15]:
            i = INDEX[r["code"]]
            tops[r["code"]] = [{"point_id": pid, "score": round(s, 3), **{k: self.engine.points[pid][k] for k in ("lat", "lon", "kind")}}
                               for pid, s in self.engine.store.top_points(i, (), self.engine.points_by_district)]
        drafts = rules.hotspot_alerts(rows, tops, now, day_key)
        drafts += [rules.surge_alert(s["code"], s["z"], s["last24"], s["baseline"], now, day_key) for s in self.surges(now)]
        return [self.alerts.card(self.alerts.raise_alert(d, deliver)[0]) for d in drafts]

    def mule_scan(self, now: float | None = None, deliver: bool = True, min_score: float = 0.5) -> list[dict]:
        now = now or time.time()
        day_key = datetime.fromtimestamp(now, timezone.utc).strftime("%Y%m%d")
        by_bank: dict[str, list[dict]] = {}
        for s in self.pattern_snapshot(now, force=True)["suspects"]:
            if s["score"] >= min_score:
                by_bank.setdefault(s["bank"], []).append(s)
        return [self.alerts.card(self.alerts.raise_alert(rules.mule_alert(b, ss, now, day_key), deliver)[0])
                for b, ss in sorted(by_bank.items())]

    def live_metrics(self) -> dict:
        rows = self.db.all("SELECT outcome FROM alerts WHERE type='WITHDRAWAL_FORECAST' AND outcome IS NOT NULL")
        outs = [json.loads(r["outcome"]) for r in rows]
        n = len(outs)
        if not n:
            return {"alerts_with_feedback": 0}
        after = [o for o in outs if not o["observed"][0]["before_alert"]]
        return {
            "alerts_with_feedback": n,
            "top1_hit_rate": round(sum(o.get("top1_hit", False) for o in outs) / n, 4),
            "top3_hit_rate": round(sum(o.get("top3_hit", False) for o in outs) / n, 4),
            "cashouts_after_alert_share": round(len(after) / n, 4),
            "top3_hit_rate_after_alert": round(sum(o.get("top3_hit", False) for o in after) / max(len(after), 1), 4),
        }

    # ------------------------------------------------------------------ demo stream (synthetic only)
    def simulate(self, n: int, now: float | None = None) -> list[dict]:
        if self.world is None:
            raise ValidationError("simulation is unavailable: no synthetic world loaded")
        now = now or time.time()
        cdf, wdf = self.world.generate_live(now, n, time_scale=self.settings.demo_time_scale)
        out, idmap = [], {}
        for c in cdf.to_dict("records"):
            old = c["complaint_id"]
            c["complaint_id"] = f"SIM-{uuid.uuid4().hex[:10].upper()}"
            idmap[old] = c["complaint_id"]
            acct = self.world.accounts.get(c["beneficiary_account"])
            payload = {k: c[k] for k in COMPLAINT_FIELDS}
            if acct is not None:  # bank shares KYC / device bindings on request
                payload.update(beneficiary_devices=list(acct.devices), beneficiary_phones=list(acct.phones),
                               beneficiary_branch_district=DISTRICTS[acct.branch].code)
            out.append(self.ingest_complaint(payload, source="simulated", now=now))
        with self._feed_lock:
            for w in wdf.to_dict("records"):
                w["complaint_id"] = idmap[w["complaint_id"]]
                w["withdrawal_id"] = f"SW-{uuid.uuid4().hex[:12].upper()}"
                self.pending_feed.append(w)
            self.pending_feed.sort(key=lambda r: r["observed_time"])
        return out

    def release_bank_feed(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        with self._feed_lock:
            due = [w for w in self.pending_feed if w["observed_time"] <= now]
            self.pending_feed = [w for w in self.pending_feed if w["observed_time"] > now]
        out = []
        for w in due:
            if not self.db.scalar("SELECT 1 FROM complaints WHERE complaint_id=?", (w["complaint_id"],)):
                continue
            try:
                out.append(self.report_withdrawal({k: w[k] for k in ("withdrawal_id", "complaint_id", "account_no", "point_id",
                                                                     "amount", "withdrawal_time")},
                                                  source="simulated-bank-feed", now=max(now, w["withdrawal_time"])))
            except ValidationError:
                continue
        return out

    def demo_tick(self, now: float | None = None) -> dict:
        now = now or time.time()
        released = self.release_bank_feed(now)
        k = int(np.random.default_rng().poisson(2.0)) + 1
        created = self.simulate(k, now) if self.world is not None else []
        return {"complaints": len(created), "cashouts_released": len(released)}

