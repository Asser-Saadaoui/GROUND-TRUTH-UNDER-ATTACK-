"""Causal feature tensor and unsupervised detector scores.

`build(values, flags, starts, ref, cfg)` returns, for one episode:

- X     (T, S, 3, F) float32 features, F = len(FEATURES); one row per station,
        time step and variable (T, RH, rain). NaN = not available.
- comp  (T, S, 3, C) float32 unsupervised components, each divided by its own
        nominal 2022 99.9th percentile (so 1.0 = "as extreme as 1 in 1000").
- fam   (T, S, 3, 3) float32 family scores = max of the components of each
        family: temporal, spatial, physics.
- eligible (T, S, 3) bool: after the 24-h warmup and the observed value exists.

Only the current snapshot and the past are used: rolling windows end at t
(or t-1 for "previous" baselines), kriging uses the other stations at the same
time step, and nothing reads t+1 or later. tests/test_detection.py checks this.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from core.detection import ops
from core.detection.reference import Reference, ar_residual

# name, group, meaning, why (EDA section)
FEATURES = [
    ("value", "context", "observed value in model space (T degC, RH %, log1p rain)", "levels differ by variable and season (2.1)"),
    ("d1", "temporal", "5-min change", "5-min changes are narrow: T p99 0.62 degC (3.4)"),
    ("z_d1", "temporal", "5-min change / station nominal p99", "spikes and onsets (3.4, 3.7)"),
    ("z_d6", "temporal", "30-min change / station nominal p99", "slower steps (3.4)"),
    ("z_ar", "temporal", "autoregressive forecast residual of the 5-min change / p99", "T and RH are persistent (3.5)"),
    ("lvl_1h", "temporal", "value minus median of the previous hour", "level shift against the recent past"),
    ("lvl_24h", "temporal", "value minus median of the previous 24 h", "level shift against yesterday"),
    ("std_1h", "temporal", "std of the 5-min changes over the last hour", "noise and flatline attacks"),
    ("z_noise", "temporal", "log(std_1h / typical std at this station and hour)", "variability depends on hour (3.2)"),
    ("run", "temporal", "unchanged-run length in steps, capped at 24 h; RH saturation and dry rain excluded", "natural T runs <= 45 min, RH saturation runs last days (3.6)"),
    ("z_clim", "temporal", "(value - station x month x hour mean) / std, learned on 2022", "normal depends on month and hour (3.2, 3.3)"),
    ("z_krig", "spatial", "leave-one-out kriging residual / station p99", "learned-covariance kriging is 2-3x more sensitive than the 6-NN median"),
    ("z_med6", "spatial", "value minus median of the 6 nearest / station p99", "robust: leaks only 0.09 of an attack to neighbours"),
    ("z_far", "spatial", "value minus median of stations > 8 km away / station p99", "reference that a local patch cannot corrupt"),
    ("scan", "spatial", "strongest disc-scan statistic among the discs containing the station (T, RH)", "patch edges: 0.8-1.1 degC detectable vs 2.8-3.4 for far reference"),
    ("krig_1h", "spatial", "mean of z_krig over the last hour", "accumulates a persistent offset"),
    ("krig_6h", "spatial", "mean of z_krig over the last 6 h", "accumulates a persistent offset / drift"),
    ("krig_24h", "spatial", "mean of z_krig over the last 24 h", "slow drift"),
    ("krig_jump", "spatial", "z_krig minus its mean over the previous hour", "onset of a spatial departure"),
    ("med6_6h", "spatial", "mean of z_med6 over the last 6 h", "robust accumulated offset"),
    ("nb_d1", "spatial", "5-min change of the 6-neighbour median", "did the neighbours change too?"),
    ("d1_vs_nb", "spatial", "(own 5-min change - neighbour change) / p99", "spikes that neighbours do not share"),
    ("nb_spread", "spatial", "std across the 6 neighbours", "local heterogeneity (fronts, showers)"),
    ("gain", "spatial", "log(6-h std own / 6-h std neighbour median) minus its typical value", "gain attacks scale variability"),
    ("area_d1", "network", "5-min change of the area median / p99", "network-wide step: area p99.9 is 0.56 degC"),
    ("area_lvl", "network", "area median minus its previous-24-h median / p99", "network-wide level shift"),
    ("couple_30m", "cross", "(dRH - beta dT) over 30 min / p99", "dT and dRH are anti-correlated (4.4)"),
    ("couple_1h", "cross", "(dRH - beta dT) over 1 h / p99", "hourly r = -0.82 (4.4)"),
    ("wet", "context", "rain > 0 at the station", "rain explains T drops and RH jumps (1.4)"),
    ("nb_wet", "context", "fraction of the 6 neighbours with rain", "rain is spatially coherent (4.2)"),
    ("rh", "context", "relative humidity at the station", "RH saturation while raining (4.4)"),
    ("rh_sat", "context", "RH >= 99.5", "saturation runs are natural (3.6)"),
    ("hour_sin", "context", "time of day (sin)", "daily cycle (3.2)"),
    ("hour_cos", "context", "time of day (cos)", "daily cycle (3.2)"),
    ("doy_sin", "context", "day of year (sin)", "seasonal cycle (3.1)"),
    ("doy_cos", "context", "day of year (cos)", "seasonal cycle (3.1)"),
    ("flag", "quality", "QGrid of this variable (0-2)", "flagged values disagree 1.5-3x more (5.2)"),
    ("nb_flag", "quality", "fraction of the 6 neighbours with QGrid > 0", "regional quality problems (5.1)"),
    ("rain_log", "rain", "log1p rain at the station", "zero-inflated, heavy-tailed (2.4)"),
    ("rain_nb", "rain", "median log1p rain of the 6 neighbours", "neighbour rain"),
    ("rain_1h_ratio", "rain", "log1p(1-h rain) minus the neighbours' median of the same", "rain_scale"),
    ("rain_inject_cue", "rain", "log rain if wet while all neighbours are dry and RH < 90, else 0", "rain almost always comes with RH >= 99 (4.4)"),
    ("rain_suppress_cue", "rain", "neighbour log rain if dry while >= half the neighbours are wet, else 0", "rain_suppress"),
    ("range_excess", "physics", "distance outside the physical range", "invalid values"),
    ("s_temporal", "family", "unsupervised temporal score", "unsupervised baseline"),
    ("s_spatial", "family", "unsupervised spatial score", "unsupervised baseline"),
    ("s_physics", "family", "unsupervised physics score", "unsupervised baseline"),
]
NAMES = [f[0] for f in FEATURES]
INDEX = {n: i for i, n in enumerate(NAMES)}

# unsupervised components -> family
COMPONENTS = [
    ("ar", "temporal"), ("noise", "temporal"),
    ("krig", "spatial"), ("med6", "spatial"), ("far", "spatial"), ("scan", "spatial"),
    ("krig_1h", "spatial"), ("krig_6h", "spatial"), ("krig_24h", "spatial"),
    ("rate", "physics"), ("run", "physics"), ("couple", "physics"), ("range", "physics"),
    ("rain_inject", "physics"), ("rain_suppress", "physics"),
]
COMP_NAMES = [c[0] for c in COMPONENTS]
FAMILY_NAMES = ("temporal", "spatial", "physics")
PHYSICAL_RANGE = [(-35.0, 45.0), (0.0, 100.0), (0.0, np.inf)]


@dataclass
class FeatureSet:
    X: np.ndarray
    comp: np.ndarray
    fam: np.ndarray
    eligible: np.ndarray


def calendar(starts):
    ts = pd.DatetimeIndex(starts)
    hour = (ts.hour.to_numpy() + ts.minute.to_numpy() / 60.0) * 2 * np.pi / 24
    doy = (ts.dayofyear.to_numpy() - 1) * 2 * np.pi / 365.25
    return np.sin(hour), np.cos(hour), np.sin(doy), np.cos(doy), ts.month.to_numpy() - 1, ts.hour.to_numpy()


def build(values, flags, starts, ref: Reference, cfg, warmup_steps=None) -> FeatureSet:
    fc = cfg["features"]
    w = ref.windows
    values = np.asarray(values, dtype=np.float64)
    flags = np.asarray(flags, dtype=np.float64)
    T, S, _ = values.shape
    F, C = len(NAMES), len(COMP_NAMES)
    x = ops.transform(values)
    X = np.full((T, S, 3, F), np.nan, dtype=np.float32)
    comp = np.full((T, S, 3, C), np.nan, dtype=np.float32)
    nn = ref.nn
    hs, hc, ds, dc, month, hour = calendar(starts)

    # ---- context shared by the three variables ----
    rain = values[..., 2]
    wet = np.where(np.isfinite(rain), (rain > fc["neighbour_wet_mm"]).astype(float), np.nan)
    nb_wet = np.nanmean(wet[:, nn], axis=2)
    rh = values[..., 1]
    rh_sat = np.where(np.isfinite(rh), (rh >= fc["rh_saturation"]).astype(float), np.nan)
    rain_log = x[..., 2]
    rain_nb = np.median(rain_log[:, nn], axis=2)
    rain_1h = np.log1p(np.maximum(ops.roll_sum_full(rain, w["short"]), 0))
    rain_1h_ratio = rain_1h - np.median(rain_1h[:, nn], axis=2)
    inject_cue = np.where((wet == 1) & (nb_wet == 0) & (rh < 90), rain_log, 0.0)
    suppress_cue = np.where((wet == 0) & (nb_wet >= 0.5), rain_nb, 0.0)
    for arr, name in ((inject_cue, "rain_inject_cue"), (suppress_cue, "rain_suppress_cue")):
        arr[~np.isfinite(rain_log)] = np.nan
    co = ref.coupling
    couples = {}
    for k, name in ((6, "couple_30m"), (12, "couple_1h")):
        dT = x[..., 0] - ops.lag(x[..., 0], k)
        dR = x[..., 1] - ops.lag(x[..., 1], k)
        sat_now = rh_sat == 1
        sat_then = ops.lag(rh_sat, k) == 1
        c = (dR - co[f"beta_{k}"] * dT) / co[f"scale_{k}"]
        c[sat_now | sat_then] = 0.0      # coupling is meaningless at saturation
        couples[name] = c
    shared = {
        "wet": wet, "nb_wet": nb_wet, "rh": rh, "rh_sat": rh_sat,
        "hour_sin": np.broadcast_to(hs[:, None], (T, S)), "hour_cos": np.broadcast_to(hc[:, None], (T, S)),
        "doy_sin": np.broadcast_to(ds[:, None], (T, S)), "doy_cos": np.broadcast_to(dc[:, None], (T, S)),
        "rain_log": rain_log, "rain_nb": rain_nb, "rain_1h_ratio": rain_1h_ratio,
        "rain_inject_cue": inject_cue, "rain_suppress_cue": suppress_cue, **couples,
    }
    for name, arr in shared.items():
        X[..., INDEX[name]] = np.asarray(arr, dtype=np.float32)[..., None]

    # ---- per variable ----
    for v in range(3):
        pv = ref.per_var[v]
        xv = x[..., v]
        z = xv - pv["offset"]
        put = lambda name, arr: X[..., v, INDEX[name]].__setitem__(Ellipsis, arr)
        put("value", xv)
        d1 = xv - ops.lag(xv, 1)
        put("d1", d1)
        z_d1 = d1 / pv["d1_scale"]
        put("z_d1", z_d1)
        put("z_d6", (xv - ops.lag(xv, 6)) / pv["d6_scale"])
        z_ar = ar_residual(xv, pv["ar_coef"]) / pv["ar_scale"]
        put("z_ar", z_ar)
        put("lvl_1h", xv - ops.roll(xv, w["short"], "median", past=True))
        put("lvl_24h", xv - ops.roll(xv, w["long"], "median", past=True))
        std1h = ops.roll(d1, w["short"], "std")
        put("std_1h", std1h)
        z_noise = np.log((std1h + 1e-3) / (pv["noise_ref"][:, hour].T + 1e-3))
        put("z_noise", z_noise)
        exclude = None
        if v == 1:
            exclude = values[..., 1] >= fc["rh_saturation"]
        if v == 2:
            exclude = values[..., 2] <= fc["neighbour_wet_mm"]
        run = ops.unchanged_run(xv, 1e-6, exclude, w["run_cap"])
        put("run", run)
        cm = pv["clim_mean"][:, month, hour].T
        cs = pv["clim_std"][:, month, hour].T
        put("z_clim", (xv - cm) / cs)
        # spatial
        r = ops.kriging_loo(z, pv["Q"], pv["sigma"])
        z_scan = z
        rk = fc.get("robust_kriging")
        if rk and v in rk["variables"]:
            # impossible values and gross residuals do not enter the other
            # stations' predictions or the disc scan (they keep their own residual)
            lo, hi = PHYSICAL_RANGE[v]
            raw = values[..., v]
            gross = np.isfinite(z) & ((np.abs((r - pv["krig_center"]) / pv["krig_scale"]) > rk["z_max"])
                                      | (raw < lo) | (raw > hi))
            if gross.any():
                r, z_scan = ops.kriging_robust(z, r, gross, pv["Q"], pv["sigma"])
        z_krig = (r - pv["krig_center"]) / pv["krig_scale"]
        put("z_krig", z_krig)
        nbmed = np.median(z[:, nn], axis=2)
        z_med6 = (z - nbmed - pv["med_center"]) / pv["med_scale"]
        put("z_med6", z_med6)
        farmed = np.stack([np.nanmedian(z[:, ref.far[s]], axis=1) for s in range(S)], axis=1) \
            if np.isnan(z).any() else np.stack([np.median(z[:, ref.far[s]], axis=1) for s in range(S)], axis=1)
        z_far = (z - farmed - pv["far_center"]) / pv["far_scale"]
        put("z_far", z_far)
        scan = np.full((T, S), np.nan)
        if v < 2:
            full = np.isfinite(z).all(axis=1)
            stat = np.abs(z_scan[full] @ pv["disc_W"]) / pv["disc_sd"]
            sd = ref.discs["station_discs"]
            scan[full] = np.stack([stat[:, sd[s]].max(axis=1) if len(sd[s]) else np.zeros(full.sum())
                                   for s in range(S)], axis=1)
        put("scan", scan)
        k1 = ops.roll(z_krig, w["short"], "mean")
        k6 = ops.roll(z_krig, w["medium"], "mean")
        k24 = ops.roll(z_krig, w["long"], "mean")
        put("krig_1h", k1)
        put("krig_6h", k6)
        put("krig_24h", k24)
        put("krig_jump", z_krig - ops.roll(z_krig, w["short"], "mean", past=True))
        put("med6_6h", ops.roll(z_med6, w["medium"], "mean"))
        nb_d1 = nbmed - ops.lag(nbmed, 1)
        put("nb_d1", nb_d1)
        put("d1_vs_nb", (d1 - nb_d1) / pv["d1_scale"])
        put("nb_spread", np.std(x[:, nn, v], axis=2))
        put("gain", ops.rolling_slope_ratio(z, nbmed, w["medium"]) - pv["gain_center"])
        # network
        area = np.nanmedian(xv, axis=1) if np.isnan(xv).any() else np.median(xv, axis=1)
        a_d1 = (area - ops.lag(area[:, None], 1)[:, 0]) / ref.area[f"d1_scale_{v}"]
        a_lvl = (area - ops.roll(area[:, None], w["long"], "median", past=True)[:, 0]) / ref.area[f"lvl_scale_{v}"]
        put("area_d1", a_d1[:, None])
        put("area_lvl", a_lvl[:, None])
        # quality
        fl = flags[..., v]
        put("flag", fl)
        put("nb_flag", np.nanmean((fl[:, nn] > 0).astype(float), axis=2))
        lo, hi = PHYSICAL_RANGE[v]
        raw = values[..., v]
        excess = np.maximum(np.maximum(lo - raw, 0), np.maximum(raw - hi, 0))
        excess[~np.isfinite(raw)] = np.nan
        put("range_excess", excess)
        # unsupervised components (absolute values; divided by nominal p99.9 below)
        cvals = {
            "ar": np.abs(z_ar), "noise": np.abs(z_noise),
            "krig": np.abs(z_krig), "med6": np.abs(z_med6), "far": np.abs(z_far), "scan": scan,
            "krig_1h": np.abs(k1), "krig_6h": np.abs(k6), "krig_24h": np.abs(k24),
            "rate": np.abs(z_d1), "run": run,
            "couple": np.abs(couples["couple_1h"]) if v < 2 else np.full((T, S), np.nan),
            "range": excess,
            "rain_inject": inject_cue if v == 2 else np.full((T, S), np.nan),
            "rain_suppress": suppress_cue if v == 2 else np.full((T, S), np.nan),
        }
        for c, name in enumerate(COMP_NAMES):
            comp[:, :, v, c] = cvals[name]
    comp_raw = comp
    if ref.comp_ref is not None:
        comp = comp_raw / ref.comp_ref["q999"][None, None]
        # any physical-range violation is decisive
        rng = COMP_NAMES.index("range")
        comp[..., rng] = np.where(comp_raw[..., rng] > 0, 1e3, 0)
        comp[..., rng][~np.isfinite(comp_raw[..., rng])] = np.nan
    fam = np.full((T, S, 3, 3), np.nan, dtype=np.float32)
    if ref.comp_ref is not None:
        for f, family in enumerate(FAMILY_NAMES):
            cols = [i for i, (_, fam_name) in enumerate(COMPONENTS) if fam_name == family]
            block = comp[..., cols]
            with np.errstate(all="ignore"):
                fam[..., f] = np.where(np.isfinite(block).any(axis=-1), np.nanmax(np.where(np.isfinite(block), block, -np.inf), axis=-1), np.nan)
        for f, name in enumerate(("s_temporal", "s_spatial", "s_physics")):
            X[..., INDEX[name]] = fam[..., f]
    warm = cfg_warmup(cfg) if warmup_steps is None else warmup_steps
    eligible = np.isfinite(values) & (np.arange(T) >= warm)[:, None, None]
    return FeatureSet(X, comp.astype(np.float32), fam, eligible)


def cfg_warmup(cfg):
    return int(round(cfg["warmup_minutes"] / cfg["step_minutes"]))


def fit_component_refs(feature_sets) -> dict:
    """99.9th percentile of each raw component on nominal eligible rows."""
    q = np.ones((3, len(COMP_NAMES)))
    for v in range(3):
        for c, name in enumerate(COMP_NAMES):
            vals = np.concatenate([fs.comp[..., v, c][fs.eligible[..., v]] for fs in feature_sets])
            vals = vals[np.isfinite(vals)]
            if name in ("rain_inject", "rain_suppress"):
                vals = vals[vals > 0] if (vals > 0).any() else vals
            if len(vals):
                q[v, c] = max(float(np.percentile(vals, 99.9)), 1e-6)
    return {"q999": q.astype(np.float32), "names": COMP_NAMES}
