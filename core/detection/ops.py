"""Low-level causal operations on (time, station) arrays.

Every function here only looks at the current row and earlier rows, unless its
name says "past" (strictly earlier rows). The live scorer re-uses the same
functions on a 25-hour buffer, so batch and live scores are identical.
"""
from __future__ import annotations

import numpy as np
import pandas as pd


def transform(values):
    """Model space: T in degC, RH in %, rain as log1p(mm)."""
    out = np.asarray(values, dtype=np.float64).copy()
    out[..., 2] = np.log1p(np.maximum(out[..., 2], 0))
    return out


def lag(x, k):
    out = np.full_like(x, np.nan, dtype=np.float64)
    if k < len(x):
        out[k:] = x[:len(x) - k]
    return out


def _min_periods(window):
    return max(1, int(np.ceil(0.8 * window)))


def roll(x, window, how, past=False):
    """Rolling statistic over `window` rows ending at t (or at t-1 if past)."""
    frame = pd.DataFrame(np.asarray(x, dtype=np.float64))
    if past:
        frame = frame.shift(1)
    r = frame.rolling(window, min_periods=_min_periods(window))
    return getattr(r, how)().to_numpy()


def roll_sum_full(x, window):
    """Sum over the last `window` rows including t (NaN counted as 0 if >=80% present)."""
    return roll(x, window, "mean") * window


def unchanged_run(x, tolerance, exclude=None, cap=288):
    """Number of consecutive previous steps with an unchanged value, capped.

    exclude: boolean mask where runs are natural (RH saturation, dry rain); the
    run is reset to 0 there.
    """
    x = np.asarray(x, dtype=np.float64)
    same = np.zeros(x.shape, dtype=bool)
    same[1:] = np.isfinite(x[1:]) & np.isfinite(x[:-1]) & (np.abs(x[1:] - x[:-1]) <= tolerance)
    if exclude is not None:
        same &= ~exclude
    idx = np.arange(len(x))[:, None]
    last_reset = np.maximum.accumulate(np.where(~same, idx, 0), axis=0)
    run = (idx - last_reset).astype(np.float64)
    run[~np.isfinite(x)] = np.nan
    return np.minimum(run, cap)


def ok_precision(sigma):
    """Ordinary-kriging matrix Q for an unknown constant mean.

    For a field z with covariance sigma and unknown mean, the leave-one-out
    residual of station i is (Q z)_i / Q_ii and its variance is 1 / Q_ii.
    """
    inv = np.linalg.inv(sigma)
    a = inv.sum(axis=1)
    return inv - np.outer(a, a) / a.sum()


def kriging_loo(z, Q, sigma):
    """Leave-one-out kriging residuals for every station and time step.

    Rows with missing stations are solved on the available stations only.
    A station never enters its own prediction.
    """
    z = np.asarray(z, dtype=np.float64)
    out = np.full(z.shape, np.nan)
    finite = np.isfinite(z)
    full = finite.all(axis=1)
    if full.any():
        out[full] = (z[full] @ Q) / np.diag(Q)
    partial = np.flatnonzero(~full & (finite.sum(axis=1) >= 10))
    if len(partial):
        patterns = {}
        for t in partial:
            patterns.setdefault(finite[t].tobytes(), []).append(t)
        for key, rows in patterns.items():
            m = np.frombuffer(key, dtype=bool)
            Qm = ok_precision(sigma[np.ix_(m, m)])
            rows = np.asarray(rows)
            out[np.ix_(rows, np.flatnonzero(m))] = (z[np.ix_(rows, np.flatnonzero(m))] @ Qm) / np.diag(Qm)
    return out


def kriging_robust(z, r, outlier, Q, sigma, min_stations=10):
    """Leave-one-out kriging residuals computed WITHOUT gross outliers.

    z: (T, S) field; r: (T, S) plain residuals from `kriging_loo`; outlier: (T, S) bool.
    Linear kriging spreads every input value over the whole network: one RH reading at
    +110 % shifts the prediction, and so the residual, of every other station. Here, at
    each time step with outliers R (K = the other available stations), Q being the
    kriging matrix of the available stations:

        e_R = Q_RR^-1 (Qz)_R                      each outlier predicted from K only
        e_K = ((Qz)_K - Q_KR e_R) / Q'_kk,        Q' = Q_KK - Q_KR Q_RR^-1 Q_RK

    Q' is the kriging matrix of K alone (Schur complement), so every station is
    predicted without the outliers; no new matrix inverse of size S is needed.
    Residuals are rescaled to the variance they have with all stations present, so the
    nominal per-station scales still apply.

    Returns (residuals, z_clean): z_clean has each outlier replaced by its prediction
    from K (used by the disc scan, so an outlier cannot light up distant discs).
    """
    z = np.asarray(z, dtype=np.float64)
    out = np.array(r, dtype=np.float64, copy=True)
    z_clean = z.copy()
    finite = np.isfinite(z)
    outlier = outlier & finite
    rows = np.flatnonzero(outlier.any(axis=1) & (finite.sum(axis=1) >= min_stations))
    if not len(rows):
        return out, z_clean
    groups = {}
    for t in rows:
        groups.setdefault((finite[t].tobytes(), outlier[t].tobytes()), []).append(t)
    q_cache = {}
    for (fkey, okey), ts in groups.items():
        m = np.frombuffer(fkey, dtype=bool)
        o = np.frombuffer(okey, dtype=bool)
        if fkey not in q_cache:
            q_cache[fkey] = Q if m.all() else ok_precision(sigma[np.ix_(m, m)])
        Qm = q_cache[fkey]
        idx = np.flatnonzero(m)
        R = np.flatnonzero(o[idx])
        K = np.flatnonzero(~o[idx])
        if len(K) < min_stations:
            continue                       # too few clean stations left: keep the plain residuals
        ts = np.asarray(ts)
        Z = z[np.ix_(ts, idx)]
        U = Z @ Qm
        Rinv = np.linalg.inv(Qm[np.ix_(R, R)])
        eR = U[:, R] @ Rinv
        QKR = Qm[np.ix_(K, R)]
        dK = np.diag(Qm)[K] - np.einsum("kr,kr->k", QKR @ Rinv, QKR)
        eK = (U[:, K] - eR @ QKR.T) / dK
        out[np.ix_(ts, idx[K])] = eK * np.sqrt(dK / np.diag(Qm)[K])
        out[np.ix_(ts, idx[R])] = eR / np.sqrt(np.diag(Qm)[R] * np.diag(Rinv))
        z_clean[np.ix_(ts, idx[R])] = Z[:, R] - eR
    return out, z_clean


def rolling_slope_ratio(a, b, window):
    """log(std_window(a) / std_window(b)) including t (gain cue)."""
    sa = roll(a, window, "std")
    sb = roll(b, window, "std")
    return np.log((sa + 1e-3) / (sb + 1e-3))


def q99_scale(values, axis=0, floor=1e-3, q=99.0):
    """Robust per-column scale: the q-th percentile of |x - median|."""
    v = np.asarray(values, dtype=np.float64)
    med = np.nanmedian(v, axis=axis)
    dev = np.abs(v - np.expand_dims(med, axis))
    return med, np.maximum(np.nan_to_num(np.nanpercentile(dev, q, axis=axis), nan=floor), floor)
