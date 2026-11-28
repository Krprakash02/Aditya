"""One-shot pipeline: synthesise history -> train & evaluate -> persist -> seed the database."""

from __future__ import annotations

import dataclasses
import json
import math
import os
import shutil
import time
from collections import Counter

import joblib
import numpy as np

from .alerts import rules
from .alerts.service import AlertService, Broker, parse_alert
from .config import Settings
from .data.synthetic import SynthConfig, World
from .engine import patterns
from .engine.registry import AccountRegistry
from .engine.service import MODEL_VERSION, Engine
from .engine.training import train_all
from .intel import COMPLAINT_FIELDS, IntelligenceService, _vec
from .security import (BANK_OFFICER, DISTRICT_OFFICER, I4C_ADMIN, INGEST_SERVICE, STATE_OFFICER, hash_api_key,
                       hash_password, new_api_key)
from .storage import Database
from .taxonomy import BANKS
from .timeutil import DAY

DEMO_USERS = [
    # username, full name, role, state, district, bank
    ("admin", "I4C National Control Room", I4C_ADMIN, None, None, None),
    ("jh.cyber", "Jharkhand State Cyber Cell", STATE_OFFICER, "JH", None, None),
    ("jamtara.io", "Investigating Officer, Jamtara", DISTRICT_OFFICER, "JH", "JH-JAM", None),
    ("deoghar.io", "Investigating Officer, Deoghar", DISTRICT_OFFICER, "JH", "JH-DEO", None),
    ("rj.cyber", "Rajasthan State Cyber Cell", STATE_OFFICER, "RJ", None, None),
    ("bharatpur.io", "Investigating Officer, Bharatpur", DISTRICT_OFFICER, "RJ", "RJ-BTP", None),
    ("hr.cyber", "Haryana State Cyber Cell", STATE_OFFICER, "HR", None, None),
    ("nuh.io", "Investigating Officer, Nuh", DISTRICT_OFFICER, "HR", "HR-NUH", None),
    ("dl.cyber", "Delhi Police IFSO", STATE_OFFICER, "DL", None, None),
] + [(f"{code.lower()}.nodal", f"{name} - Nodal Officer", BANK_OFFICER, None, None, code) for code, name in BANKS]


def _complaint_stats(complaints, now: float) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in complaints.itertuples(index=False):
        s = out.setdefault(r.beneficiary_account, {"n": 0, "amount": 0.0, "first": math.inf, "last": -math.inf,
                                                    "recent7": 0, "prev21": 0, "categories": Counter()})
        s["n"] += 1
        s["amount"] += r.amount
        s["first"] = min(s["first"], r.complaint_time)
        s["last"] = max(s["last"], r.complaint_time)
        s["recent7"] += r.complaint_time >= now - 7 * DAY
        s["prev21"] += now - 28 * DAY <= r.complaint_time < now - 7 * DAY
        s["categories"][r.category] += 1
    return out


def evaluate_patterns(world: World, registry: AccountRegistry, registry_df, complaints, withdrawals, now: float) -> dict:
    cba = _complaint_stats(complaints, now)
    truth = dict(zip(registry_df["account_no"], registry_df["is_mule"]))
    suspects = patterns.suspected_mules(registry, cba, now, limit=1000)
    prec = {f"precision_at_{k}": round(float(np.mean([truth[s["account_no"]] for s in suspects[:k]])), 4)
            for k in (25, 100, 250) if len(suspects) >= k}
    recent_unreported_mules = [a for a, m in truth.items() if m and a not in cba
                               and (registry.accounts[a].opened_at or 0) >= now - 90 * DAY]
    flagged = {s["account_no"] for s in suspects}
    cbo: dict[str, Counter] = {}
    for r in withdrawals.itertuples(index=False):
        cbo.setdefault(r.account_no, Counter())[r.district] += 1
    clusters = patterns.build_clusters(registry, cba, cbo, now)
    purities, syns = [], set()
    for cl in clusters:
        owners = Counter(world.accounts[a].syndicate or "legit" for a in cl["members"])
        top, n = owners.most_common(1)[0]
        purities.append(n / sum(owners.values()))
        syns.add(top)
    return {
        "suspects_flagged": len(suspects),
        **prec,
        "recall_of_unreported_recent_mules": round(len(flagged & set(recent_unreported_mules)) / max(len(recent_unreported_mules), 1), 4),
        "clusters": len(clusters),
        "mean_cluster_purity": round(float(np.mean(purities)), 4) if purities else None,
        "syndicates_recovered": len(syns - {"legit"}),
        "syndicates_total": len(world.syndicates),
    }


def bootstrap(settings: Settings, log=print, force: bool = False) -> dict:
    settings.ensure_dirs()
    if settings.engine_path.exists() and settings.db_path.exists() and not force:
        return {"skipped": True}
    if force:
        for p in (settings.db_path, settings.engine_path, settings.world_path):
            if p.exists():
                p.unlink()
        for p in settings.data_dir.glob("cybershield.db-*"):
            p.unlink()
        shutil.rmtree(settings.evidence_dir, ignore_errors=True)
        settings.ensure_dirs()
    t0 = time.time()
    now = math.floor(time.time() / 60) * 60
    cfg = SynthConfig(days=settings.synth_days, complaints_per_day=settings.synth_complaints_per_day,
                      n_syndicates=settings.synth_syndicates, n_legit_accounts=settings.synth_legit_accounts,
                      seed=settings.synth_seed)
    log(f"Synthesising {cfg.days} days of complaints (~{cfg.complaints_per_day:.0f}/day, {cfg.n_syndicates} syndicates)...")
    world = World(cfg, now - cfg.days * DAY)
    complaints, withdrawals = world.generate(world.start, now, only_reported_by=now)
    history = withdrawals[withdrawals["observed_time"] <= now].reset_index(drop=True)
    pending = withdrawals[withdrawals["observed_time"] > now]
    registry_df = world.registry(now)
    registry = AccountRegistry.from_frame(registry_df)
    public_complaints = complaints.drop(columns=["true_syndicate"])

    result = train_all(public_complaints, history, registry, now, holdout_days=settings.holdout_days,
                       seed=settings.synth_seed, log=log)
    metrics = result["metrics"]
    log("Evaluating mule-network detection against simulation ground truth...")
    metrics["pattern_detection"] = evaluate_patterns(world, registry, registry_df, public_complaints, history, now)
    metrics["synthetic_config"] = dataclasses.asdict(cfg)
    metrics["model_version"] = MODEL_VERSION

    bundle = {"ranker": result["ranker"], "alpha": result["alpha"], "lag50": result["lag50"], "lag90": result["lag90"],
              "hotspot": result["hotspot"], "store": result["store"], "registry": registry, "metrics": metrics,
              "snapshot_time": now, "version": MODEL_VERSION}
    Engine.save_bundle(settings.engine_path, bundle)
    joblib.dump({"world": world, "pending": pending.to_dict("records")}, settings.world_path, compress=3)
    (settings.artifacts_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, default=float))

    log("Seeding database...")
    db = Database(settings.db_path)
    db.executemany("INSERT INTO cash_points VALUES(?,?,?,?,?,?,?)",
                   world.cash_points[["point_id", "district", "state", "lat", "lon", "kind", "bank"]].itertuples(index=False, name=None))
    db.executemany("INSERT INTO accounts(account_no, bank, branch_district, devices, phones, opened_at, source) VALUES(?,?,?,?,?,?,'history')",
                   registry_df[["account_no", "bank", "branch_district", "devices", "phones", "opened_at"]].itertuples(index=False, name=None))

    engine = Engine(bundle, world.cash_points)
    stream = result["stream"]
    recent_ids = [cid for cid in public_complaints["complaint_id"] if cid in stream.recent_full]
    cmap = public_complaints.set_index("complaint_id", drop=False).to_dict("index")
    preds = {}
    batch = [cmap[c] for c in recent_ids]
    for i in range(0, len(batch), 2000):
        chunk = batch[i:i + 2000]
        out = engine.predict_batch(chunk, [stream.recent_full[c["complaint_id"]][0] for c in chunk],
                                   [stream.recent_full[c["complaint_id"]][1] for c in chunk])
        preds.update({c["complaint_id"]: p for c, p in zip(chunk, out)})

    def crow(c):
        p = preds.get(c["complaint_id"])
        pub = {k: v for k, v in p.items() if not k.startswith("_")} if p else None
        return (*[c[k] for k in COMPLAINT_FIELDS], json.dumps(pub, default=str) if pub else None,
                _vec(stream.priors[c["complaint_id"]]), _vec(p["_dist"]) if p else None, "history", c["complaint_time"])

    db.executemany(f"INSERT INTO complaints({','.join(COMPLAINT_FIELDS)}, prediction, prior_vec, dist_vec, source, ingested_at) "
                   f"VALUES({','.join('?' * (len(COMPLAINT_FIELDS) + 5))})", (crow(c) for c in cmap.values()))
    wcols = ["withdrawal_id", "complaint_id", "account_no", "point_id", "district", "state", "lat", "lon", "channel",
             "amount", "withdrawal_time", "observed_time"]
    db.executemany(f"INSERT INTO withdrawals({','.join(wcols)}, source) VALUES({','.join('?' * len(wcols))}, 'history')",
                   history[wcols].itertuples(index=False, name=None))
    creds = seed_identities(db, settings)

    # Seed the alert queue with the last few hours of complaints, delivered to the outbox.
    seed_settings = dataclasses.replace(settings, dispatch_async=False, webhooks_enabled=False, sms_gateway_url="", smtp_host="")
    alerts = AlertService(db, seed_settings, Broker())
    intel = IntelligenceService(seed_settings, db, engine, alerts, None)
    intel.rebuild_live_state(now)
    seed_from = now - settings.seed_alert_hours * 3600
    seeded = 0
    for cid in recent_ids:
        c = cmap[cid]
        if c["complaint_time"] < seed_from:
            continue
        p = {k: v for k, v in preds[cid].items() if not k.startswith("_")}
        alerts.raise_alert(rules.forecast_alert(c, p, c["complaint_time"]))
        seeded += 1
    seeded_ids = {cid for cid in recent_ids if cmap[cid]["complaint_time"] >= seed_from}
    for w in history[history["complaint_id"].isin(seeded_ids)].sort_values("observed_time").to_dict("records"):
        for a in db.all("SELECT * FROM alerts WHERE type='WITHDRAWAL_FORECAST' AND complaint_ids LIKE ?", (f"%|{w['complaint_id']}|%",)):
            alerts.record_outcome(parse_alert(a), w)
    scans = len(intel.hotspot_scan(now)) + len(intel.mule_scan(now))
    db.set_meta("bootstrapped_at", now)
    db.set_meta("model_version", MODEL_VERSION)
    db.close()
    elapsed = time.time() - t0
    log(f"Bootstrap complete in {elapsed:.0f}s: {len(public_complaints):,} complaints, {len(history):,} cash-outs, "
        f"{seeded} seeded forecast alerts, {scans} hotspot/mule alerts.")
    return {"skipped": False, "seconds": round(elapsed, 1), "metrics": metrics, "credentials": creds}


def seed_identities(db: Database, settings: Settings) -> dict:
    now = time.time()
    pw = hash_password(settings.demo_password)
    for i, (username, name, role, st, di, bk) in enumerate(DEMO_USERS, start=1):
        db.insert("users", {"username": username, "full_name": name, "role": role, "state_code": st, "district_code": di,
                            "bank_code": bk, "phone": f"+91-00000-{i:05d}", "email": f"{username}@cybershield.demo.invalid",
                            "password_hash": pw, "active": 1, "created_at": now})
    for code, _ in BANKS:
        db.insert("org_endpoints", {"org_type": "bank", "org_code": code, "channel": "webhook",
                                    "target": f"https://fi-gateway.{code.lower()}.example.invalid/cybershield/alerts",
                                    "secret": new_api_key(), "min_severity": "MEDIUM", "active": 1})
    for st in ("JH", "RJ", "HR"):
        db.insert("org_endpoints", {"org_type": "state", "org_code": st, "channel": "webhook",
                                    "target": f"https://control-room.{st.lower()}.example.invalid/hooks/cybershield",
                                    "secret": new_api_key(), "min_severity": "HIGH", "active": 1})
    keys = {"ncrp_ingest": (new_api_key(), INGEST_SERVICE, None), "bk01_feed": (new_api_key(), BANK_OFFICER, "BK01")}
    for name, (key, role, bank) in keys.items():
        db.insert("api_keys", {"name": name, "key_hash": hash_api_key(key), "role": role, "bank_code": bank,
                               "active": 1, "created_at": now})
    creds = {"users": [u[0] for u in DEMO_USERS], "password": settings.demo_password,
             "api_keys": {k: v[0] for k, v in keys.items()}}
    path = settings.data_dir / "demo_credentials.json"
    path.write_text(json.dumps(creds, indent=2))
    os.chmod(path, 0o600)
    return creds
