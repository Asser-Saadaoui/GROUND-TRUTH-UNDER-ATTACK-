"""Supervised training set and models (step 5).

Training rows come from 2022 episodes with injected attacks (3 different attack
draws per episode). Per episode and variable we keep:
- up to 250 changed points per attack event (so long or network-wide events do
  not swamp short ones; spikes keep all their points)
- 5000 random unattacked points
- 1500 unattacked points at stations within 3 km of an attacked station while the
  attack runs. Kriging spreads part of an attack onto neighbours, so the model
  must see these "innocent neighbours" as negatives.

Models, one per variable (T, RH, rain):
- extra_trees: main model
- hist_gb: gradient boosting, for comparison
- isolation: Isolation Forest on unattacked rows only (unsupervised comparison)
- unsupervised: no training; max of the three family scores
"""
from __future__ import annotations

import time

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest
from threadpoolctl import threadpool_limits

from pipeline5.features import INDEX, NAMES

MODELS = ("unsupervised", "extra_trees", "hist_gb", "isolation")
FAMILY_COLS = [INDEX["s_temporal"], INDEX["s_spatial"], INDEX["s_physics"]]


def sample_rows(fs, inj, cfg, ref, rng, season_of_t):
    """Return {v: dict(X, y, family, event, season)} for one attacked episode."""
    tc = cfg["training"]
    T, S, _ = inj.changed.shape
    out = {}
    for v in range(3):
        el = fs.eligible[..., v]
        changed = inj.changed[..., v] & el
        emap = inj.event_map[..., v]
        pos_idx, pos_fam, pos_evt = [], [], []
        for k, e in enumerate(inj.events):
            if v not in e["variables"]:
                continue
            idx = np.flatnonzero((changed & (emap == k)).ravel())
            if not len(idx):
                continue
            take = idx if len(idx) <= tc["positives_per_event"] else rng.choice(idx, tc["positives_per_event"], replace=False)
            pos_idx.append(take)
            pos_fam += [e["family"]] * len(take)
            pos_evt += [e["id"]] * len(take)
        pos_idx = np.concatenate(pos_idx) if pos_idx else np.zeros(0, dtype=int)
        clean = el & ~inj.attempted[..., v]
        neg = np.flatnonzero(clean.ravel())
        neg = rng.choice(neg, min(len(neg), tc["negatives_per_episode"]), replace=False)
        near = np.zeros((T, S), dtype=bool)
        for e in inj.events:
            if v not in e["variables"]:
                continue
            sites = np.asarray(e["sites"])
            ring = (ref.dist[sites] <= tc["neighbour_negative_radius_m"]).any(axis=0)
            near[e["start"]:e["end"], ring] = True
        hard = np.flatnonzero((near & clean).ravel())
        hard = rng.choice(hard, min(len(hard), tc["neighbour_negatives_per_episode"]), replace=False) if len(hard) else hard
        idx = np.concatenate([pos_idx, neg, hard]).astype(np.int64)
        t_idx, s_idx = np.unravel_index(idx, (T, S))
        X = fs.X[t_idx, s_idx, v, :]
        y = np.concatenate([np.ones(len(pos_idx)), np.zeros(len(neg) + len(hard))]).astype(np.int8)
        fam = np.asarray(pos_fam + ["none"] * (len(neg) + len(hard)), dtype=object)
        evt = np.asarray(pos_evt + [""] * (len(neg) + len(hard)), dtype=object)
        kind = np.asarray(["pos"] * len(pos_idx) + ["neg"] * len(neg) + ["neighbour_neg"] * len(hard), dtype=object)
        out[v] = {"X": X.astype(np.float32), "y": y, "family": fam, "event": evt, "kind": kind,
                  "season": season_of_t[t_idx].astype(np.int8)}
    return out


def fit_extra_trees(X, y, cfg, seed, n_estimators=None):
    p = dict(cfg["models"]["extra_trees"])
    if n_estimators:
        p["n_estimators"] = n_estimators
    m = ExtraTreesClassifier(**p, n_jobs=cfg["threads"], random_state=seed)
    with threadpool_limits(cfg["threads"]):
        m.fit(X, y)
    return m


def fit_hist_gb(X, y, cfg, seed):
    # a column with no value at all (e.g. the disc scan for rain) breaks HGB's
    # binning; fill it with 0 for the fit (it is never used for a split)
    empty = ~np.isfinite(X).any(axis=0)
    if empty.any():
        X = X.copy()
        X[:, empty] = 0.0
    m = HistGradientBoostingClassifier(**cfg["models"]["hist_gradient_boosting"], early_stopping=False,
                                       random_state=seed)
    with threadpool_limits(cfg["threads"]):
        m.fit(X, y)
    return m


def fit_isolation(X, cfg, seed):
    p = cfg["models"]["isolation_forest"]
    rng = np.random.default_rng(seed)
    rows = rng.choice(len(X), min(len(X), p["rows"]), replace=False)
    Xf = np.nan_to_num(X[rows], nan=0.0)
    m = IsolationForest(n_estimators=p["n_estimators"], max_samples=p["max_samples"],
                        n_jobs=cfg["threads"], random_state=seed)
    m.fit(Xf)
    return m


def fit_all(rows, cfg):
    """rows: {v: dict(X, y, ...)} concatenated training rows."""
    models, report = {}, []
    for v in range(3):
        X, y = rows[v]["X"], rows[v]["y"]
        for name, fit in (("extra_trees", lambda: fit_extra_trees(X, y, cfg, cfg["seed"] + v)),
                          ("hist_gb", lambda: fit_hist_gb(X, y, cfg, cfg["seed"] + v)),
                          ("isolation", lambda: fit_isolation(X[y == 0], cfg, cfg["seed"] + v))):
            t0 = time.perf_counter()
            models[(name, v)] = fit()
            report.append({"model": name, "variable": v, "rows": int(len(y) if name != "isolation" else (y == 0).sum()),
                           "positives": int(y.sum()) if name != "isolation" else 0,
                           "seconds": round(time.perf_counter() - t0, 1)})
    return models, report


def raw_scores(fs, models, cfg, which=MODELS):
    """Detector scores (higher = more suspicious) for every model: {name: (T, S, 3)}."""
    T, S, _, F = fs.X.shape
    out = {}
    el = fs.eligible
    if "unsupervised" in which:
        u = np.nanmax(np.where(np.isfinite(fs.fam), fs.fam, -np.inf), axis=-1)
        u[~np.isfinite(u)] = np.nan
        u[~el] = np.nan
        out["unsupervised"] = u.astype(np.float32)
    for name in which:
        if name == "unsupervised":
            continue
        s = np.full((T, S, 3), np.nan, dtype=np.float32)
        for v in range(3):
            m = models.get((name, v))
            if m is None:
                continue
            rows = np.flatnonzero(el[..., v].ravel())
            if not len(rows):
                continue
            X = fs.X[..., v, :].reshape(-1, F)[rows]
            with threadpool_limits(cfg["threads"]):
                if name == "isolation":
                    val = -m.score_samples(np.nan_to_num(X, nan=0.0))
                else:
                    val = m.predict_proba(X)[:, 1]
            flat = np.full(T * S, np.nan, dtype=np.float32)
            flat[rows] = val
            s[..., v] = flat.reshape(T, S)
        out[name] = s
    return out


def feature_importance(models, v):
    m = models.get(("extra_trees", v))
    if m is None:
        return None
    return dict(zip(NAMES, m.feature_importances_.tolist()))
