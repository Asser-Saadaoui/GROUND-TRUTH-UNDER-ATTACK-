"""Everything learned from NOMINAL 2022 data (the train split, no attacks).

Pass 1 (`fit_reference`) learns, per variable:
- neighbour graph: 6 nearest stations, and the "far" set (> 8 km)
- static station offsets and the learned 155 x 155 covariance -> kriging matrix Q
- disc definitions for the patch scan and the nominal spread of each disc statistic
- robust per-station scales (nominal 99th percentile) for changes and spatial residuals
- a pooled autoregressive forecast of the 5-min change
- station x month x hour climatology, typical noise level per hour, typical gain ratio
- the T/RH coupling slope (dRH = beta * dT) and its residual scale
- area-median scales for network-wide shifts

Pass 2 (`fit_component_refs`) computes features on nominal 2022 episodes and
stores the 99.9th percentile of every unsupervised component, so that each
component is expressed as "multiples of its own nominal 99.9th percentile".
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from scipy.spatial.distance import cdist

from core.detection import ops
from core.detection.common import log, steps


@dataclass
class Reference:
    site_ids: list
    xy: np.ndarray
    dist: np.ndarray
    nn: np.ndarray                 # (S, k) nearest neighbours
    far: np.ndarray                # (S, S) bool, far reference sets
    per_var: list                  # one dict per variable (T, RH, rain)
    area: dict
    coupling: dict
    attack: dict                   # summaries the attack generator may use
    discs: dict                    # {"members": [...], "station_discs": [...]}
    windows: dict                  # window lengths in steps
    comp_ref: dict | None = None   # pass 2: nominal p99.9 of unsupervised components
    report: dict = field(default_factory=dict)
    network: object = None         # core.detection.network_check.NetworkCheck (external GeoSphere reference)


def _ar_design(x):
    """Regressors for the AR forecast of the 5-min change d1(t)."""
    d1 = x - ops.lag(x, 1)
    cols = [ops.lag(d1, 1), ops.lag(d1, 2), ops.lag(d1, 3),
            (ops.lag(x, 1) - ops.lag(x, 13)) / 12.0,
            ops.lag(x, 288) - ops.lag(x, 289)]
    return d1, np.stack(cols, axis=-1)


def ar_residual(x, coef):
    d1, design = _ar_design(x)
    return d1 - np.einsum("tsk,k->ts", design, coef)


def fit_reference(values, flags, starts, sites, cfg) -> Reference:
    """values: (T, S, 3) float32 for the whole train period (2022)."""
    fc = cfg["features"]
    T, S, _ = values.shape
    x = ops.transform(values)
    xy = sites[["easting_m", "northing_m"]].to_numpy(dtype=float)
    dist = cdist(xy, xy)
    order = np.argsort(dist + np.diag(np.full(S, np.inf)), axis=1, kind="stable")
    nn = order[:, :fc["neighbours"]]
    far = dist > fc["far_reference_m"]
    stride = fc["kriging_fit_stride"]
    stamps = pd.DatetimeIndex(starts)
    month, hour = stamps.month.to_numpy() - 1, stamps.hour.to_numpy()
    w = {"short": steps(cfg, fc["short_minutes"]), "medium": steps(cfg, fc["medium_minutes"]),
         "long": steps(cfg, fc["long_minutes"]), "run_cap": steps(cfg, fc["run_cap_minutes"])}
    per_var = []
    report = {"train_steps": int(T), "stations": int(S)}
    for v in range(3):
        log(f"reference: variable {v}")
        xv = x[..., v]
        rows = np.flatnonzero(np.isfinite(xv).all(axis=1))[::stride]
        y = xv[rows]
        offset = (y - y.mean(axis=1, keepdims=True)).mean(axis=0)
        z = y - offset
        e = z - z.mean(axis=1, keepdims=True)
        sigma = np.cov(e.T)
        sigma = sigma + fc["kriging_ridge"] * np.trace(sigma) / S * np.eye(S)
        Q = ops.ok_precision(sigma)
        r = (z @ Q) / np.diag(Q)
        krig_center, krig_scale = ops.q99_scale(r)
        med = np.median(z[:, nn], axis=2)
        med_center, med_scale = ops.q99_scale(z - med)
        farmed = np.stack([np.median(z[:, far[s]], axis=1) for s in range(S)], axis=1)
        far_center, far_scale = ops.q99_scale(z - farmed)
        d1 = xv - ops.lag(xv, 1)
        d6 = xv - ops.lag(xv, 6)
        _, d1_scale = ops.q99_scale(d1, floor=1e-3)
        _, d6_scale = ops.q99_scale(d6, floor=1e-3)
        # AR forecast of d1, pooled over stations (fitted on every `stride`-th step)
        target, design = _ar_design(xv)
        target, design = target[::stride], design[::stride].astype(np.float32)
        ok = np.isfinite(target) & np.isfinite(design).all(axis=-1)
        A, b = design[ok].astype(np.float64), target[ok]
        coef = np.linalg.solve(A.T @ A + 1e-6 * np.eye(A.shape[1]), A.T @ b)
        ar = target - np.einsum("tsk,k->ts", design.astype(np.float64), coef)
        _, ar_scale = ops.q99_scale(ar, floor=1e-3)
        del target, design, A, b, ar
        # climatology station x month x hour (model space)
        clim_mean = np.full((S, 12, 24), np.nan)
        clim_std = np.full((S, 12, 24), np.nan)
        for m in range(12):
            for h in range(24):
                sel = (month == m) & (hour == h)
                clim_mean[:, m, h] = np.nanmean(xv[sel], axis=0)
                clim_std[:, m, h] = np.nanstd(xv[sel], axis=0)
        clim_std = np.maximum(clim_std, 0.1 if v < 2 else 0.01)
        # typical 1-h variability of the 5-min change, per station and hour
        std1h = ops.roll(d1, w["short"], "std")
        noise_ref = np.stack([np.nanmedian(std1h[hour == h], axis=0) for h in range(24)], axis=1)
        # typical gain ratio: 6-h std own vs 6-h std neighbour median
        nbmed_full = np.full_like(xv, np.nan)
        for lo in range(0, T, 20000):
            chunk = xv[lo:lo + 20000] - offset
            nbmed_full[lo:lo + 20000] = np.median(chunk[:, nn], axis=2) + 0.0
        ratio = ops.rolling_slope_ratio(xv - offset, nbmed_full, w["medium"])
        gain_center = np.nanmedian(ratio, axis=0)
        del ratio, nbmed_full, std1h
        # unchanged runs: tolerance = exact repeat
        exclude = None
        if v == 1:
            exclude = values[..., 1] >= fc["rh_saturation"]
        if v == 2:
            exclude = values[..., 2] <= fc["neighbour_wet_mm"]
        run = ops.unchanged_run(xv, 1e-6, exclude, w["run_cap"])
        run_q999 = float(np.nanpercentile(run, 99.9))
        per_var.append({
            "offset": offset, "sigma": sigma, "Q": Q,
            "krig_center": krig_center, "krig_scale": krig_scale,
            "med_center": med_center, "med_scale": med_scale,
            "far_center": far_center, "far_scale": far_scale,
            "d1_scale": d1_scale, "d6_scale": d6_scale,
            "ar_coef": coef, "ar_scale": ar_scale,
            "clim_mean": clim_mean, "clim_std": clim_std,
            "noise_ref": np.maximum(np.nan_to_num(noise_ref, nan=1e-3), 1e-3),
            "gain_center": np.nan_to_num(gain_center),
            "run_q999": max(run_q999, 2.0),
            "raw_mean": np.nanmean(values[..., v], axis=0),
            "raw_std": np.nanstd(values[..., v], axis=0),
        })
        report[f"var{v}"] = {"ar_coef": coef.tolist(), "krig_scale_median": float(np.median(krig_scale)),
                             "med_scale_median": float(np.median(med_scale)),
                             "far_scale_median": float(np.median(far_scale)),
                             "d1_scale_median": float(np.median(d1_scale)), "run_q999": run_q999}
    # discs for the patch scan (T and RH)
    members, seen = [], set()
    for radius in fc["scan_radii_m"]:
        for c in range(S):
            m = tuple(np.flatnonzero(dist[c] <= radius + 1.0))
            if len(m) >= 3 and m not in seen:
                seen.add(m)
                members.append(np.asarray(m))
    station_discs = [np.asarray([d for d, m in enumerate(members) if s in m]) for s in range(S)]
    for v in (0, 1):
        pv = per_var[v]
        M = np.zeros((len(members), S))
        for d, m in enumerate(members):
            M[d, m] = 1.0
        qd = np.einsum("ij,jk,ik->i", M, pv["Q"], M)
        W = (pv["Q"] @ M.T) / np.sqrt(qd)
        xv = x[..., v]
        rows = np.flatnonzero(np.isfinite(xv).all(axis=1))[::stride]
        stat = (xv[rows] - pv["offset"]) @ W
        pv["disc_W"] = W
        pv["disc_sd"] = np.maximum(stat.std(axis=0), 1e-9)
    discs = {"members": members, "station_discs": station_discs}
    report["discs"] = len(members)
    # area median (network-wide behaviour)
    area = {}
    for v in range(3):
        a = np.nanmedian(x[..., v], axis=1)
        da = a - ops.lag(a[:, None], 1)[:, 0]
        lvl = a - ops.roll(a[:, None], w["long"], "median", past=True)[:, 0]
        area[f"d1_scale_{v}"] = float(np.nanpercentile(np.abs(da), 99))
        area[f"lvl_scale_{v}"] = float(np.nanpercentile(np.abs(lvl), 99))
    # T/RH coupling
    coupling = {}
    sat = (values[..., 1] >= fc["rh_saturation"])
    for k in (6, 12):
        dT = x[..., 0] - ops.lag(x[..., 0], k)
        dR = x[..., 1] - ops.lag(x[..., 1], k)
        ok = np.isfinite(dT) & np.isfinite(dR) & ~sat & ~ops.lag(sat.astype(float), k).astype(bool)
        beta = float(np.sum(dT[ok] * dR[ok]) / np.sum(dT[ok] ** 2))
        resid = np.where(ok, dR - beta * dT, np.nan)
        _, scale = ops.q99_scale(resid, floor=1e-2)
        coupling[f"beta_{k}"] = beta
        coupling[f"scale_{k}"] = scale
        coupling[f"corr_{k}"] = float(np.corrcoef(dT[ok], dR[ok])[0, 1])
    report["coupling"] = {k: v for k, v in coupling.items() if not isinstance(v, np.ndarray)}
    paired = np.isfinite(values[..., 0]) & np.isfinite(values[..., 1])
    tx, rh = values[..., 0][paired], values[..., 1][paired]
    attack = {"rh_per_degc": float(np.cov(tx, rh)[0, 1] / np.var(tx))}
    report["attack"] = attack
    return Reference(list(sites.site_id), xy, dist, nn, far, per_var, area, coupling, attack,
                     discs, w, None, report)
