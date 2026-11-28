"""Offline training and honest evaluation of the predictive engine.

Evaluation protocol
-------------------
* Features come from a chronological replay through ``HistoryStore`` (see features.py), so
  every complaint only sees cash-outs that were known when it was filed.
* The last ``holdout_days`` are a strict temporal holdout; models are fitted on earlier
  complaints only for the reported metrics, then refitted on everything for serving.
* Every model is compared against simple baselines an analyst could compute by hand
  (national hotspot list, bank history, a transparent heuristic blend).
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, HistGradientBoostingRegressor

from ..geo import INDEX, N_DISTRICTS
from ..timeutil import DAY, HOUR, day_index
from . import hotspot as hs
from .features import CATEGORICAL, F, FI, FEATURE_NAMES, LAG_FEATURES, HistoryStore
from .registry import AccountRegistry


@dataclass
class EvalItem:
    complaint_id: str
    X: np.ndarray
    prior: np.ndarray
    pos: set
    first: int | None
    actionable: bool
    segment: str


@dataclass
class StreamResult:
    store: HistoryStore
    rank_X: list = field(default_factory=list)
    rank_y: list = field(default_factory=list)
    rank_test: list = field(default_factory=list)
    lag_X: list = field(default_factory=list)
    lag_y: list = field(default_factory=list)
    lag_test: list = field(default_factory=list)
    holdout: list = field(default_factory=list)          # EvalItem with labels
    recent_full: dict = field(default_factory=dict)      # cid -> (X, aux) for seeding live predictions
    priors: dict = field(default_factory=dict)           # cid -> heuristic prior vector


def _segment(aux: dict) -> str:
    if aux["acct_n"] > 0:
        return "known_account"
    if aux["net_n"] > 0 or aux["phone_n"] > 0:
        return "network_only"
    return "cold_start"


def stream(complaints: pd.DataFrame, withdrawals: pd.DataFrame, registry: AccountRegistry, split_t: float,
           neg_per_pos: int = 12, seed: int = 0, log=print) -> StreamResult:
    rng = np.random.default_rng(seed)
    cmap = {r["complaint_id"]: r for r in complaints.to_dict("records")}
    W = withdrawals.sort_values("observed_time").to_dict("records")
    C = complaints.sort_values("complaint_time").to_dict("records")
    pos_sets: dict[str, set] = {}
    first: dict[str, tuple[int, float]] = {}
    for w in sorted(W, key=lambda r: r["withdrawal_time"]):
        d = INDEX[w["district"]]
        pos_sets.setdefault(w["complaint_id"], set()).add(d)
        first.setdefault(w["complaint_id"], (d, w["withdrawal_time"]))

    res = StreamResult(store=HistoryStore(N_DISTRICTS))
    store, ptr, all_idx = res.store, 0, np.arange(N_DISTRICTS)
    t0 = time.time()
    for i, c in enumerate(C):
        while ptr < len(W) and W[ptr]["observed_time"] <= c["complaint_time"]:
            store.update(W[ptr], cmap[W[ptr]["complaint_id"]], registry)
            ptr += 1
        X, aux = store.build(c, registry)
        cid = c["complaint_id"]
        res.priors[cid] = aux["prior"].astype(np.float32)
        is_test = c["complaint_time"] >= split_t
        if is_test:
            res.recent_full[cid] = (X, aux)
        pos = pos_sets.get(cid)
        if not pos:
            continue
        negatives = np.setdiff1d(all_idx, list(pos))
        hard = negatives[np.argsort(-aux["prior"][negatives])[:4]]
        rest = np.setdiff1d(negatives, hard)
        rand = rng.choice(rest, size=min(len(rest), max(0, neg_per_pos - len(hard))), replace=False)
        idx = np.concatenate([np.array(sorted(pos)), hard, rand]).astype(int)
        y = np.zeros(len(idx), dtype=np.int8)
        y[:len(pos)] = 1
        res.rank_X.append(X[idx])
        res.rank_y.append(y)
        res.rank_test.append(np.full(len(idx), is_test))
        fd, ft = first[cid]
        res.lag_X.append(store.lag_features(c, aux))
        res.lag_y.append(math.log1p(max(0.0, (ft - c["fraud_time"]) / HOUR)))
        res.lag_test.append(is_test)
        if is_test:
            res.holdout.append(EvalItem(cid, X, aux["prior"], pos, fd, ft > c["complaint_time"], _segment(aux)))
        if log and i and i % 10000 == 0:
            log(f"  replayed {i:,}/{len(C):,} complaints ({time.time() - t0:.1f}s)")
    while ptr < len(W):
        store.update(W[ptr], cmap[W[ptr]["complaint_id"]], registry)
        ptr += 1
    return res


# ---------------------------------------------------------------------- models
def make_ranker(seed: int = 0) -> HistGradientBoostingClassifier:
    mask = np.zeros(F, dtype=bool)
    mask[CATEGORICAL] = True
    return HistGradientBoostingClassifier(
        learning_rate=0.08, max_iter=250, max_leaf_nodes=31, min_samples_leaf=40,
        l2_regularization=1.0, categorical_features=mask, early_stopping=False, random_state=seed,
    )


def make_lag_model(q: float, seed: int = 0) -> HistGradientBoostingRegressor:
    mask = np.zeros(len(LAG_FEATURES), dtype=bool)
    mask[[0, 1]] = True
    return HistGradientBoostingRegressor(loss="quantile", quantile=q, learning_rate=0.08, max_iter=200,
                                         min_samples_leaf=40, categorical_features=mask, random_state=seed)


def make_hotspot_model(seed: int = 0) -> HistGradientBoostingRegressor:
    mask = np.zeros(len(hs.HOTSPOT_FEATURES), dtype=bool)
    mask[hs.HOTSPOT_CATEGORICAL] = True
    return HistGradientBoostingRegressor(loss="poisson", learning_rate=0.06, max_iter=300, max_leaf_nodes=15,
                                         min_samples_leaf=20, categorical_features=mask, random_state=seed)


def ranking_metrics(items: list[EvalItem], score_fn) -> dict:
    if not items:
        return {"n": 0}
    hits = {1: 0, 3: 0, 5: 0}
    rr = 0.0
    for it in items:
        order = np.argsort(-score_fn(it))
        for k in hits:
            hits[k] += bool(it.pos.intersection(order[:k].tolist()))
        rr += 1.0 / (int(np.nonzero(order == it.first)[0][0]) + 1)
    n = len(items)
    return {"n": n, "top1": round(hits[1] / n, 4), "top3": round(hits[3] / n, 4), "top5": round(hits[5] / n, 4),
            "mrr": round(rr / n, 4)}


def normalise(scores: np.ndarray, alpha: float) -> np.ndarray:
    """Turn pointwise ranker scores into a calibrated distribution over districts."""
    p = np.clip(scores, 1e-9, 1.0) ** alpha
    return p / p.sum()


def fit_temperature(model, items: list[EvalItem]) -> float:
    """Power-temperature that minimises NLL of the true first cash-out district.

    Needed because negative sampling during training distorts the raw probability scale.
    """
    if len(items) < 50:
        return 1.0
    raw = [np.clip(model.predict_proba(it.X)[:, 1], 1e-9, 1.0) for it in items]
    best_nll, best_alpha = math.inf, 1.0
    for alpha in np.linspace(0.5, 6.0, 45):
        nll = 0.0
        for s, it in zip(raw, items):
            p = s ** alpha
            nll -= math.log(p[it.first] / p.sum() + 1e-12)
        if nll < best_nll:
            best_nll, best_alpha = nll, float(alpha)
    return round(best_alpha, 3)


def calibration_report(model, items: list[EvalItem], alpha: float) -> dict:
    if not items:
        return {}
    conf, hit = [], []
    for it in items:
        p = normalise(model.predict_proba(it.X)[:, 1], alpha)
        top = int(np.argmax(p))
        conf.append(float(p[top]))
        hit.append(float(top == it.first))  # same event the temperature was fitted on
    conf, hit = np.array(conf), np.array(hit)
    bins = np.minimum((conf * 10).astype(int), 9)
    ece = sum(abs(conf[bins == b].mean() - hit[bins == b].mean()) * (bins == b).mean() for b in np.unique(bins))
    return {"n": len(items), "alpha": alpha, "mean_top1_probability": round(float(conf.mean()), 4),
            "observed_top1_accuracy": round(float(hit.mean()), 4), "expected_calibration_error": round(float(ece), 4)}


def evaluate_ranker(model, items: list[EvalItem]) -> dict:
    cache = {it.complaint_id: model.predict_proba(it.X)[:, 1] for it in items}
    model_fn = lambda it: cache[it.complaint_id]  # noqa: E731
    out = {
        "model": ranking_metrics(items, model_fn),
        "baselines": {
            "national_hotspot_list": ranking_metrics(items, lambda it: it.X[:, FI["glob_share"]]),
            "bank_history": ranking_metrics(items, lambda it: it.X[:, FI["bank_share"]] + 1e-6 * it.X[:, FI["glob_share"]]),
            "heuristic_network_blend": ranking_metrics(items, lambda it: it.prior),
        },
        "segments": {},
    }
    for seg in ("known_account", "network_only", "cold_start"):
        sub = [it for it in items if it.segment == seg]
        out["segments"][seg] = {"share": round(len(sub) / max(len(items), 1), 4), **ranking_metrics(sub, model_fn)}
    act = [it for it in items if it.actionable]
    out["actionable"] = {"share": round(len(act) / max(len(items), 1), 4), **ranking_metrics(act, model_fn)}
    return out


def train_all(complaints: pd.DataFrame, withdrawals: pd.DataFrame, registry: AccountRegistry, now: float,
              holdout_days: int = 30, seed: int = 0, log=print) -> dict:
    split_t = now - holdout_days * DAY
    log(f"Replaying {len(complaints):,} complaints and {len(withdrawals):,} cash-outs through the feature store...")
    res = stream(complaints, withdrawals, registry, split_t, seed=seed, log=log)

    X = np.vstack(res.rank_X)
    y = np.concatenate(res.rank_y)
    is_test = np.concatenate(res.rank_test)
    log(f"Training location ranker on {int((~is_test).sum()):,} candidate rows...")
    ranker = make_ranker(seed).fit(X[~is_test], y[~is_test])
    rank_eval = evaluate_ranker(ranker, res.holdout)
    half = len(res.holdout) // 2  # fit temperature on the earlier half, report on the later half
    alpha = fit_temperature(ranker, res.holdout[:half])
    rank_eval["calibration"] = calibration_report(ranker, res.holdout[half:], alpha)
    log(f"  holdout top-1 {rank_eval['model'].get('top1')}  top-3 {rank_eval['model'].get('top3')}  "
        f"(national hotspot list top-3 {rank_eval['baselines']['national_hotspot_list'].get('top3')})")

    LX, Ly, Lt = np.vstack(res.lag_X), np.array(res.lag_y), np.array(res.lag_test)
    lag50 = make_lag_model(0.5, seed).fit(LX[~Lt], Ly[~Lt])
    lag90 = make_lag_model(0.9, seed).fit(LX[~Lt], Ly[~Lt])
    lag_eval = {}
    if Lt.any():
        actual_h = np.expm1(Ly[Lt])
        med_h = np.expm1(lag50.predict(LX[Lt]))
        p90_h = np.expm1(lag90.predict(LX[Lt]))
        base_h = np.full_like(actual_h, float(np.median(np.expm1(Ly[~Lt]))))
        lag_eval = {
            "n": int(Lt.sum()),
            "median_abs_error_h": round(float(np.median(np.abs(med_h - actual_h))), 2),
            "baseline_median_abs_error_h": round(float(np.median(np.abs(base_h - actual_h))), 2),
            "p90_coverage": round(float(np.mean(actual_h <= p90_h)), 4),
        }

    # ------------------------------------------------------------------ hotspot forecaster
    day0 = day_index(float(complaints["fraud_time"].min()))
    n_days = day_index(now) - day0  # complete days only
    cids = complaints["complaint_id"].tolist()
    priors = np.vstack([res.priors[c] for c in cids]) if cids else np.zeros((0, N_DISTRICTS))
    counts, exposure = hs.build_panel(withdrawals, complaints["complaint_time"].to_numpy(), priors, day0, n_days)
    HX, Hy, Ht = hs.training_rows(counts, exposure, day0, hs.MIN_HISTORY_DAYS, n_days)
    test_from = n_days - holdout_days
    h_train = Ht < test_from
    hot = make_hotspot_model(seed).fit(HX[h_train], Hy[h_train])
    hot_eval = {}
    if (~h_train).any():
        pred = hot.predict(HX[~h_train])
        actual = Hy[~h_train]
        roll7 = HX[~h_train, hs.HOTSPOT_FEATURES.index("roll7")]
        lag1 = HX[~h_train, hs.HOTSPOT_FEATURES.index("lag1")]
        days = Ht[~h_train]

        def capture(score):
            got = tot = 0.0
            for d in np.unique(days):
                m = days == d
                top = np.argsort(-score[m])[:10]
                got += actual[m][top].sum()
                tot += actual[m].sum()
            return round(got / max(tot, 1e-9), 4)

        hot_eval = {
            "n_rows": int((~h_train).sum()),
            "mae": round(float(np.mean(np.abs(pred - actual))), 3),
            "baseline_roll7_mae": round(float(np.mean(np.abs(roll7 - actual))), 3),
            "baseline_yesterday_mae": round(float(np.mean(np.abs(lag1 - actual))), 3),
            "top10_capture": capture(pred),
            "baseline_roll7_top10_capture": capture(roll7),
        }
    log(f"  hotspot MAE {hot_eval.get('mae')} vs 7-day-average baseline {hot_eval.get('baseline_roll7_mae')}")

    # ------------------------------------------------------------------ refit on all data for serving
    log("Refitting models on the full history for serving...")
    ranker_final = make_ranker(seed).fit(X, y)
    lag50_final = make_lag_model(0.5, seed).fit(LX, Ly)
    lag90_final = make_lag_model(0.9, seed).fit(LX, Ly)
    hot_final = make_hotspot_model(seed).fit(HX, Hy)

    importances = _ranker_importance(ranker, res.holdout[:400], seed)
    return {
        "ranker": ranker_final,
        "lag50": lag50_final,
        "lag90": lag90_final,
        "hotspot": hot_final,
        "alpha": alpha,
        "store": res.store,
        "stream": res,
        "metrics": {
            "trained_at": now,
            "holdout_days": holdout_days,
            "complaints": int(len(complaints)),
            "cashouts": int(len(withdrawals)),
            "ranker_rows": int(len(y)),
            "location_ranker": rank_eval,
            "cashout_timing": lag_eval,
            "hotspot_forecast": hot_eval,
            "feature_importance": importances,
        },
    }


def _ranker_importance(model, items: list[EvalItem], seed: int) -> list[dict]:
    """Permutation importance on holdout top-3 accuracy (model-agnostic, cheap)."""
    if len(items) < 50:
        return []
    rng = np.random.default_rng(seed)
    base = ranking_metrics(items, lambda it: model.predict_proba(it.X)[:, 1])["top3"]
    pos = {id(it): i for i, it in enumerate(items)}
    out = []
    for j, name in enumerate(FEATURE_NAMES):
        donor = rng.permutation(len(items))  # swap the column between complaints, not within one

        def fn(it, j=j, donor=donor):
            Xp = it.X.copy()
            Xp[:, j] = items[donor[pos[id(it)]]].X[:, j]
            return model.predict_proba(Xp)[:, 1]
        drop = base - ranking_metrics(items, fn)["top3"]
        out.append({"feature": name, "top3_drop": round(float(drop), 4)})
    out.sort(key=lambda r: r["top3_drop"], reverse=True)
    return out
