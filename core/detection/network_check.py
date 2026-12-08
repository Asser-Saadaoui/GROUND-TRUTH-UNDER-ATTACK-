"""Network check: an external reference for network-wide bias.

A network-wide bias shifts all 155 WegenerNet stations together. Every reference
built from WegenerNet itself (kriging, neighbour medians, far reference, area
median) moves with it, so the station detectors alone cannot see it.

GeoSphere Austria runs its own stations next to the network (Feldbach and Bad
Gleichenberg inside the area, Fürstenfeld, Gleisdorf and Bad Radkersburg within
30 km). An attacker who controls the WegenerNet feed cannot shift them.

Check, per variable (T, RH):

    m(t)  = median of all WegenerNet stations (robust to local attacks)
    r(t)  = m(t) - linear prediction of m(t) from the 5 GeoSphere stations
            (their values and 1-h changes, hour-of-day and day-of-year terms;
            least squares on 2022)
    e(t)  = r(t) - b, b = median of r over the 28 days before the episode
            (absorbs slow sensor drift: RH WegenerNet - GeoSphere moved +1.2 %
            from 2022 to 2023)
    score = max over 1 h, 6 h, 24 h of |mean of e over the window| / its 2022 sd

The alarm (score >= threshold, chosen on nominal 2023 data for a false-alarm
budget) flags every station of that variable at that time.

Timing: a GeoSphere value stamped t is used from the WegenerNet interval that ends
at or after t (the 10-min changes correlate best at that alignment), so the check
is causal. Rain is not checked (network_bias attacks T and RH only).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from core.detection import ops
from core.detection.common import ROOT, WORK

GEO_DIR = ROOT / "data" / "external" / "geosphere"
GEO_COLUMNS = {0: "tl", 1: "rf"}          # T degC, RH %
_GEO = None


def geosphere():
    """{v: DataFrame (time x station)} of all downloaded GeoSphere 10-min data."""
    global _GEO
    if _GEO is None:
        files = sorted(GEO_DIR.glob("klima-v2-10min_*.csv.gz"))
        if not files:
            raise FileNotFoundError(f"no GeoSphere files in {GEO_DIR}: run scripts/fetch_geosphere.py")
        d = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
        d["time"] = pd.to_datetime(d["time"], utc=True).dt.tz_convert(None)
        _GEO = {v: d.pivot_table(index="time", columns="station", values=c).sort_index()
                for v, c in GEO_COLUMNS.items()}
    return _GEO


def _aligned(starts, v, lag_minutes=0):
    """GeoSphere values for each WegenerNet interval: the last stamp <= interval end."""
    g = geosphere()[v]
    end = pd.DatetimeIndex(starts) + pd.Timedelta(minutes=5 - lag_minutes)
    return g.reindex(end, method="ffill", tolerance=pd.Timedelta(minutes=20)).to_numpy(dtype=np.float64)


def _design(starts, v):
    g = _aligned(starts, v)
    g1h = g - _aligned(starts, v, 60)
    ts = pd.DatetimeIndex(starts)
    h = (ts.hour.to_numpy() + ts.minute.to_numpy() / 60.0) * 2 * np.pi / 24
    d = (ts.day_of_year.to_numpy() - 1) * 2 * np.pi / 365.25
    cal = np.c_[np.ones(len(ts)), np.sin(h), np.cos(h), np.sin(2 * h), np.cos(2 * h), np.sin(d), np.cos(d)]
    return np.hstack([g, g1h, cal])


def network_median(values, v, min_share=0.5):
    x = np.asarray(values[..., v], dtype=np.float64)
    ok = np.isfinite(x).sum(axis=1) >= min_share * x.shape[1]
    out = np.full(len(x), np.nan)
    if ok.any():
        out[ok] = np.nanmedian(x[ok], axis=1)
    return out


@dataclass
class NetworkCheck:
    windows: tuple                       # window lengths in 5-min steps
    beta: dict = field(default_factory=dict)       # v -> regression coefficients
    sd: dict = field(default_factory=dict)         # v -> sd of the window means (2022)
    report: dict = field(default_factory=dict)
    baseline_days: int = 28

    @classmethod
    def fit(cls, starts, values, cfg):
        nc = cfg["network_check"]
        obj = cls(tuple(int(round(m / cfg["step_minutes"])) for m in nc["window_minutes"]),
                  baseline_days=nc["baseline_days"])
        for v in GEO_COLUMNS:
            X, y = _design(starts, v), network_median(values, v)
            ok = np.isfinite(X).all(axis=1) & np.isfinite(y)
            obj.beta[v] = np.linalg.lstsq(X[ok], y[ok], rcond=None)[0]
            r = y - X @ obj.beta[v]
            obj.sd[v] = [float(np.nanstd(ops.roll(r[:, None], w, "mean")[:, 0])) for w in obj.windows]
            obj.report[v] = {"rows": int(ok.sum()), "residual_sd": float(np.nanstd(r)),
                             "window_sd": dict(zip(map(str, nc["window_minutes"]), obj.sd[v]))}
        return obj

    def fingerprint(self):
        h = hashlib.sha256()
        for v in sorted(self.beta):
            h.update(np.asarray(self.beta[v]).tobytes())
        return h.hexdigest()[:16]

    def residual(self, starts, values, v):
        return network_median(values, v) - _design(starts, v) @ self.beta[v]

    def baseline_for(self, start, cfg=None):
        """{v: median residual over the `baseline_days` before `start`} from nominal data.

        Cached on disk: the recalibration that runs every 14 days in operation.
        """
        from core.detection.data import load_period
        start = np.datetime64(start, "D")
        path = WORK / "network_baselines.json"
        cache = json.loads(path.read_text()) if path.exists() else {}
        key = f"{start}|{self.fingerprint()}"
        if key not in cache:
            lo = start - np.timedelta64(self.baseline_days, "D")
            _, st, values, _, _ = load_period(str(lo), str(start))
            base = {}
            for v in GEO_COLUMNS:
                r = self.residual(st, values, v)
                if np.isfinite(r).sum() < 288 * 7:
                    raise ValueError(f"network baseline before {start}: fewer than 7 days of data")
                base[str(v)] = float(np.nanmedian(r))
            cache[key] = base
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(cache, indent=1))
        return {int(k): b for k, b in cache[key].items()}

    def scores(self, starts, values, baseline):
        """(T, 3) score per step (NaN for rain and where GeoSphere or the network is missing)."""
        out = np.full((len(starts), 3), np.nan)
        for v in GEO_COLUMNS:
            e = self.residual(starts, values, v) - baseline[v]
            z = [np.abs(ops.roll(e[:, None], w, "mean")[:, 0]) / sd for w, sd in zip(self.windows, self.sd[v])]
            z = np.stack(z, axis=1)
            ok = np.isfinite(z).any(axis=1)
            out[ok, v] = np.nanmax(z[ok], axis=1)
        return out


def false_alarms(scores, valid, threshold):
    """Alarm episodes (runs of score >= threshold) on nominal data; scores, valid: (T,)."""
    a = valid & np.isfinite(scores) & (scores >= threshold)
    start = a.copy()
    start[1:] &= ~a[:-1]
    return int(start.sum())
