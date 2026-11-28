"""District x day spatio-temporal panel for next-24h cash-out hotspot forecasting.

The same ``panel_features`` function produces training rows and live serving rows, so the
forecaster cannot drift from the data it was trained on.
"""

from __future__ import annotations

import numpy as np

from ..geo import INDEX, N_DISTRICTS
from ..timeutil import day_index

HOTSPOT_FEATURES = [f"lag{k}" for k in range(1, 8)] + ["roll7", "roll28", "exposure", "dow", "district", "nat_share7"]
HOTSPOT_CATEGORICAL = [HOTSPOT_FEATURES.index("district")]
MIN_HISTORY_DAYS = 28


def weekday(day_idx: int) -> int:
    return int((day_idx + 3) % 7)  # Monday = 0 (1970-01-01 was a Thursday)


def panel_features(counts: np.ndarray, exposure: np.ndarray, t: int, day_idx_t: int) -> np.ndarray:
    """Features for predicting ``counts[t]`` using only rows ``< t``.

    ``counts``/``exposure`` are (days x districts) arrays; ``t`` must be >= MIN_HISTORY_DAYS.
    """
    n = counts.shape[1]
    lags = [counts[t - k] for k in range(1, 8)]
    roll7 = counts[t - 7:t].mean(axis=0)
    roll28 = counts[t - 28:t].mean(axis=0)
    expo = exposure[t - 1] + exposure[t - 2]
    nat = roll7 / max(float(roll7.sum()), 1e-9)
    cols = lags + [roll7, roll28, expo, np.full(n, weekday(day_idx_t)), np.arange(n), nat]
    return np.column_stack(cols).astype(np.float32)


def build_panel(withdrawals, complaint_times: np.ndarray, priors: np.ndarray, day0: int, n_days: int):
    """Daily cash-out counts and complaint exposure (sum of location priors) per district."""
    counts = np.zeros((n_days, N_DISTRICTS))
    exposure = np.zeros((n_days, N_DISTRICTS))
    if len(withdrawals):
        days = (withdrawals["withdrawal_time"].to_numpy() // 86400).astype(int) - day0
        dist = withdrawals["district"].map(INDEX).to_numpy()
        ok = (days >= 0) & (days < n_days)
        np.add.at(counts, (days[ok], dist[ok]), 1.0)
    if len(complaint_times):
        cdays = (np.asarray(complaint_times) // 86400).astype(int) - day0
        ok = (cdays >= 0) & (cdays < n_days)
        np.add.at(exposure, cdays[ok], priors[ok])
    return counts, exposure


def training_rows(counts: np.ndarray, exposure: np.ndarray, day0: int, t_from: int, t_to: int):
    X, y, tt = [], [], []
    for t in range(max(t_from, MIN_HISTORY_DAYS), t_to):
        X.append(panel_features(counts, exposure, t, day0 + t))
        y.append(counts[t])
        tt.append(np.full(counts.shape[1], t))
    if not X:
        return np.empty((0, len(HOTSPOT_FEATURES)), np.float32), np.empty(0), np.empty(0, int)
    return np.vstack(X), np.concatenate(y), np.concatenate(tt)


def today_index(now: float) -> int:
    return day_index(now)
