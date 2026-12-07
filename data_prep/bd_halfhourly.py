"""Half-hourly detector inputs from WegenerNet 5-minute grid files (``WN_L2_BD_v8_UTM_TF1_UTC_*``).

The Layer 3 detector was trained on WegenerNet's half-hourly product (``T_z300m_HHM``, ``RH_HHM``,
``Precip_HHS`` with ``Flagged_*`` percentages). The base-data (BD) download holds the 5-minute fields it
is derived from, so this module rebuilds the half-hourly values for chosen grid cells:

* a half hour labelled ``L`` (interval end, like the HHD product) covers the six 5-minute values labelled
  ``L-25min .. L``; it is only formed when all six labels are present (no gap filling);
* ``T_z300m_HHM`` and ``RH_HHM`` are the mean, ``Precip_HHS`` the sum of the six values; any missing
  5-minute value makes the half-hour value missing;
* ``flag_percent`` is the percentage of the six 5-minute values whose ``QGrid_*`` quality is not 0.
  **Approximation:** WegenerNet documents ``Flagged_*`` only as "percentage of flagged source data", so
  "flagged" is taken here as a non-zero 5-minute quality grid. Values are exact; flags may differ from
  the official half-hourly product.

Every file is checked for EPSG:32633, the expected 100 m grid origin and units, 5-minute interval-end
bounds and consistent grids between files.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

import numpy as np
from netCDF4 import Dataset

EPOCH = np.datetime64("2007-01-01T00:00", "m")
STEP = np.timedelta64(5, "m")
HALF = np.timedelta64(30, "m")
GRID_ORIGIN = (556650.0, 5189850.0)          # X[0], Y[0] (cell centres), core.response.geo
SOURCES = {                                   # quantity -> (5-min variable, quality grid, unit, aggregation)
    "T_z300m_HHM": ("T_z300m", "QGrid_T", "K", "mean"),
    "RH_HHM": ("RH", "QGrid_RH", "%", "mean"),
    "Precip_HHS": ("Precip", "QGrid_Precip", "mm", "sum"),
}


@dataclass
class HalfHours:
    times: np.ndarray            # datetime64[m] interval-end labels, shape [T]
    values: np.ndarray           # float64 [T, S, 3] in source units (K, %, mm), SOURCES order
    flags: np.ndarray            # float64 [T, S, 3] flagged percentage (NaN where the value is missing)
    files: list                  # source files read
    quantities: tuple = tuple(SOURCES)
    units: tuple = tuple(spec[2] for spec in SOURCES.values())


def day_files(folders, start, end):
    """BD files for labels from ``start`` 00:30 to the midnight after ``end`` (days ``start-1 .. end+1``)."""
    wanted = {(start - timedelta(days=1) + timedelta(days=i)).isoformat()
              for i in range((end - start).days + 3)}
    files = sorted(p for folder in folders for p in Path(folder).glob("WN_L2_BD_v8_UTM_TF1_UTC_*.nc")
                   if p.stem[-10:] in wanted)
    return files


def _check(ds, path):
    if str(getattr(ds["UTM33N"], "epsg_code", "")) != "EPSG:32633":
        raise ValueError(f"{path.name}: not EPSG:32633")
    x, y = ds["X"][:], ds["Y"][:]
    if (float(x[0]), float(y[0])) != GRID_ORIGIN or not (np.allclose(np.diff(x), 100) and np.allclose(np.diff(y), 100)):
        raise ValueError(f"{path.name}: unexpected grid (origin {float(x[0])}, {float(y[0])})")
    for var, qgrid, unit, _ in SOURCES.values():
        if ds[var].units != unit:
            raise ValueError(f"{path.name}: {var} in {ds[var].units!r}, expected {unit!r}")
    if ds["time"].units != "minutes since 2007-01-01 00:00:00+00":
        raise ValueError(f"{path.name}: unexpected time units")
    t = ds["time"][:].astype("int64")
    b = ds["time_bnds"][:].astype("int64")
    if not (np.array_equal(b[:, 1], t) and np.all(b[:, 1] - b[:, 0] == 5)):
        raise ValueError(f"{path.name}: expected 5-minute interval-end timestamps")
    return EPOCH + t.astype("timedelta64[m]")


def read(folders, cells, start, end):
    """Half-hourly values at ``cells`` (``[(y, x), ...]``) for labels in ``(start, end]`` (dates, UTC)."""
    files = day_files(folders, start, end)
    if not files:
        raise FileNotFoundError(f"No WegenerNet BD files for {start}..{end} in {', '.join(map(str, folders))}")
    ys = sorted({y for y, _ in cells})
    xs = sorted({x for _, x in cells})
    yi = np.array([ys.index(y) for y, _ in cells])
    xi = np.array([xs.index(x) for _, x in cells])
    times, values, quality = [], [], []
    for path in files:
        with Dataset(path) as ds:
            t = _check(ds, path)
            v, q = [], []
            for var, qgrid, _, _ in SOURCES.values():
                # Orthogonal selection of the needed rows/columns, then the (y, x) pairs.
                v.append(np.ma.filled(ds[var][:, ys, xs], np.nan)[:, yi, xi].astype(np.float64))
                q.append(np.ma.filled(ds[qgrid][:, ys, xs], np.nan)[:, yi, xi].astype(np.float64))
        times.append(t)
        values.append(np.stack(v, axis=-1))
        quality.append(np.stack(q, axis=-1))
    t5 = np.concatenate(times)
    order = np.argsort(t5, kind="stable")
    t5, v5, q5 = t5[order], np.concatenate(values)[order], np.concatenate(quality)[order]
    if np.any(np.diff(t5) <= np.timedelta64(0, "m")):
        raise ValueError("Duplicate 5-minute timestamps across files")
    lo, hi = np.datetime64(start.isoformat(), "m"), np.datetime64(end.isoformat(), "m") + np.timedelta64(1, "D")
    labels, rows = [], []
    for i in np.nonzero((t5.astype("int64") % 30 == 0) & (t5 > lo) & (t5 <= hi))[0]:
        if i >= 5 and t5[i] - t5[i - 5] == 5 * STEP:          # all six 5-minute values present
            labels.append(t5[i])
            rows.append(slice(i - 5, i + 1))
    if not labels:
        raise ValueError("No complete half hour in the requested period")
    out_v = np.empty((len(rows), len(cells), 3))
    out_q = np.empty_like(out_v)
    for k, sl in enumerate(rows):
        block, qual = v5[sl], q5[sl]
        for j, (_, _, _, how) in enumerate(SOURCES.values()):
            out_v[k, :, j] = block[:, :, j].mean(axis=0) if how == "mean" else block[:, :, j].sum(axis=0)
            flagged = (qual[:, :, j] != 0) | ~np.isfinite(qual[:, :, j])
            out_q[k, :, j] = 100.0 * flagged.mean(axis=0)
    out_q[~np.isfinite(out_v)] = np.nan
    return HalfHours(np.array(labels, dtype="datetime64[m]"), out_v, out_q, [str(p) for p in files])


def contiguous_runs(times):
    """Split label indices into runs without a gap (the detector needs regular 30-minute steps)."""
    if len(times) == 0:
        return []
    breaks = np.nonzero(np.diff(times) != HALF)[0] + 1
    return [r for r in np.split(np.arange(len(times)), breaks) if len(r)]


def parse_date(text):
    return date.fromisoformat(text)
