"""Engine-level tests: generator invariants, point-in-time features, pattern detection, model quality."""

import math

import numpy as np
import pytest

from cybershield.data.synthetic import SynthConfig, World
from cybershield.engine import patterns
from cybershield.engine.features import FI, HistoryStore
from cybershield.engine.registry import AccountRegistry
from cybershield.geo import DIST_KM, INDEX, N_DISTRICTS
from cybershield.timeutil import DAY, HOUR


@pytest.fixture(scope="module")
def small_world():
    w = World(SynthConfig(days=20, complaints_per_day=30, n_syndicates=6, n_legit_accounts=100, seed=7), 1_700_000_000.0)
    c, wd = w.generate(w.start, w.end, only_reported_by=w.end)
    return w, c, wd


def test_generator_is_deterministic():
    cfg = SynthConfig(days=5, complaints_per_day=20, n_syndicates=4, n_legit_accounts=10, seed=11)
    a = World(cfg, 1_700_000_000.0).generate(1_700_000_000.0, 1_700_000_000.0 + 5 * DAY)[0]
    b = World(cfg, 1_700_000_000.0).generate(1_700_000_000.0, 1_700_000_000.0 + 5 * DAY)[0]
    assert a.equals(b)


def test_generator_invariants(small_world):
    w, c, wd = small_world
    assert len(c) > 100 and len(wd) > 100
    assert (c["complaint_time"] >= c["fraud_time"]).all()
    assert (c["complaint_time"] <= w.end).all()
    merged = wd.merge(c[["complaint_id", "fraud_time", "complaint_time"]], on="complaint_id")
    assert (merged["withdrawal_time"] > merged["fraud_time"]).all()
    assert (merged["observed_time"] >= merged["complaint_time"]).all()  # banks link cash-outs only after a complaint
    assert set(wd["point_id"]) <= set(w.cash_points["point_id"])
    reg = w.registry(w.start)
    assert (reg["opened_at"] <= w.start).all()


def _complaint(cid, t, account="ACC1", district="DL-NDL"):
    return {"complaint_id": cid, "fraud_time": t - HOUR, "complaint_time": t, "victim_district": district,
            "category": "UPI_FRAUD", "amount": 10_000.0, "payment_mode": "UPI", "beneficiary_account": account,
            "beneficiary_bank": "BK01", "suspect_phone": None}


def _cashout(wid, cid, account, district, t):
    return {"withdrawal_id": wid, "complaint_id": cid, "account_no": account, "point_id": None, "district": district,
            "withdrawal_time": t - 1.0, "observed_time": t}


def test_history_store_is_point_in_time():
    reg = AccountRegistry()
    reg.add("ACC1", "BK01", "DL-NDL", ["DEV-A"], ["PH-A"])
    reg.add("ACC2", "BK01", "MH-MUM", ["DEV-A"], [])  # same device network, never seen before
    store = HistoryStore(N_DISTRICTS)
    t0 = 1_700_000_000.0
    c1 = _complaint("C1", t0)
    X0, aux0 = store.build(c1, reg)
    assert aux0["acct_n"] == 0 and aux0["net_n"] == 0
    store.update(_cashout("W1", "C1", "ACC1", "JH-JAM", t0 + 3 * HOUR), c1, reg)
    # A complaint on a *new* account of the same device network now points at Jamtara.
    c2 = _complaint("C2", t0 + 5 * HOUR, account="ACC2")
    X2, aux2 = store.build(c2, reg)
    j = INDEX["JH-JAM"]
    assert aux2["acct_n"] == 0 and aux2["net_n"] > 0
    assert X2[j, FI["net_share"]] == pytest.approx(1.0)
    assert int(np.argmax(aux2["prior"])) == j
    assert aux2["prior"].sum() == pytest.approx(1.0)
    assert X2[INDEX["MH-MUM"], FI["is_branch"]] == 1.0
    assert X2[j, FI["branch_km"]] == pytest.approx(math.log1p(DIST_KM[INDEX["MH-MUM"], j]), rel=1e-5)


def test_counters_decay_towards_recent_behaviour():
    reg = AccountRegistry()
    reg.add("ACC1", "BK01", None, ["DEV-A"], [])
    store = HistoryStore(N_DISTRICTS)
    t0 = 1_700_000_000.0
    c = _complaint("C1", t0)
    for k in range(5):  # old base: Nuh
        store.update(_cashout(f"Wa{k}", "C1", "ACC1", "HR-NUH", t0 + k * HOUR), c, reg)
    t1 = t0 + 60 * DAY
    for k in range(3):  # syndicate moved: Bharatpur
        store.update(_cashout(f"Wb{k}", "C1", "ACC1", "RJ-BTP", t1 + k * HOUR), c, reg)
    X, _ = store.build(_complaint("C9", t1 + 4 * HOUR), reg)
    assert X[INDEX["RJ-BTP"], FI["net_share"]] > X[INDEX["HR-NUH"], FI["net_share"]]


def test_single_bridging_account_does_not_merge_networks():
    reg = AccountRegistry()
    for i in range(4):  # network A: devices A1/A2 confirmed by several accounts
        reg.add(f"A{i}", "BK01", None, ["A1", "A2"], ["PA"])
    for i in range(4):
        reg.add(f"B{i}", "BK02", None, ["B1", "B2"], ["PB"])
    reg.add("BRIDGE", "BK03", None, ["A1", "B1"], [])  # one shared handset
    reg.add("LEGIT", "BK04", None, ["L1"], ["PA"])     # recycled SIM
    comm = patterns.account_communities(reg)
    assert comm["A0"] == comm["A3"] and comm["B0"] == comm["B3"]
    assert comm["A0"] != comm["B0"]
    assert comm["LEGIT"] != comm["A0"]


def test_suspected_mules_prefers_device_links():
    reg = AccountRegistry()
    reg.add("R1", "BK01", None, ["D1"], ["P1"], opened_at=0.0)
    reg.add("NEW_DEV", "BK01", None, ["D1"], [], opened_at=10.0)
    reg.add("NEW_PH", "BK02", None, ["D9"], ["P1"], opened_at=10.0)
    reg.add("CLEAN", "BK03", None, ["D7"], ["P7"], opened_at=10.0)
    reported = {"R1": {"n": 5}}
    out = patterns.suspected_mules(reg, reported, now=20.0)
    names = [s["account_no"] for s in out]
    assert names[:2] == ["NEW_DEV", "NEW_PH"]
    assert "CLEAN" not in names and "R1" not in names


def test_offline_metrics_beat_baselines(boot):
    m = boot["metrics"]
    rk = m["location_ranker"]
    assert rk["model"]["top3"] >= rk["baselines"]["national_hotspot_list"]["top3"] + 0.15
    assert rk["model"]["top3"] >= rk["baselines"]["bank_history"]["top3"] + 0.15
    assert 0.6 <= m["cashout_timing"]["p90_coverage"] <= 1.0
    assert m["pattern_detection"]["precision_at_25"] >= 0.9
    assert rk["calibration"]["alpha"] > 0
