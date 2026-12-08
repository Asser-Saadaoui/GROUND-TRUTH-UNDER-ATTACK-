"""WegenerNet Level 2 BD (5-minute, daily files) -> virtual-station streams.

One pass over the daily NetCDF files keeps a regular grid of pixels (`stride`)
and stores, per day, the three variables and their QGrid quality values.
Missing days are filled with NaN so the time axis stays regular (288 steps/day).
Stations are selected on the training period only: a pixel is kept when every
variable has QGrid == 0 for at least `min_clean_share` of training steps.
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import xarray as xr

from core.utils import ROOT, config, sha256, write_json

STEP = np.timedelta64(5, "m")
STEPS_PER_DAY = 288


@dataclass
class StreamData:
    times: np.ndarray    # interval end (WegenerNet convention)
    starts: np.ndarray   # interval start
    values: np.ndarray   # time, site, variable; physical units (T in degC)
    flags: np.ndarray    # time, site, variable; QGrid (0 = clean)
    sites: pd.DataFrame

    def slice(self, start, stop):
        return StreamData(self.times[start:stop], self.starts[start:stop],
                          self.values[start:stop], self.flags[start:stop], self.sites)

    def with_values(self, values):
        if values.shape != self.values.shape:
            raise ValueError("Observable snapshot shape mismatch")
        return StreamData(self.times, self.starts, values, self.flags, self.sites)


def _day_of(path):
    return np.datetime64(Path(path).stem.split("_")[-1], "D")


def _grid(cfg, path):
    with xr.open_dataset(path, engine="h5netcdf", decode_times=False) as ds:
        y, x = np.meshgrid(np.arange(cfg["margin"], ds.sizes["Y"], cfg["stride"]),
                           np.arange(cfg["margin"], ds.sizes["X"], cfg["stride"]), indexing="ij")
        yi, xi = y.ravel(), x.ravel()
        sites = pd.DataFrame({"site_id": [f"grid_y{a:03d}_x{b:03d}" for a, b in zip(yi, xi)],
                              "y_index": yi, "x_index": xi,
                              "easting_m": ds.X.values[xi], "northing_m": ds.Y.values[yi]})
        return sites, ds.X.values.copy(), ds.Y.values.copy()


EPOCH = np.datetime64("2007-01-01T00:00", "m")
TIME_UNITS = "minutes since 2007-01-01 00:00:00+00"


def _read_day(args):
    """Raw integer time axis (one archive file, 2023-03-11, holds corrupt timestamps).
    Steps are placed on the expected 5-min grid; steps that do not match stay NaN."""
    path, cfg, yi, xi, grid_x, grid_y = args
    day = _day_of(path)
    expected = (day + np.arange(STEPS_PER_DAY) * STEP).astype("datetime64[ns]")
    with xr.open_dataset(path, engine="h5netcdf", decode_times=False) as ds:
        if not (np.array_equal(ds.X.values, grid_x) and np.array_equal(ds.Y.values, grid_y)):
            raise ValueError(f"{path.name}: grid changed")
        if ds.time.attrs.get("units") != TIME_UNITS:
            raise ValueError(f"{path.name}: time units {ds.time.attrs.get('units')}")
        raw = ds.time.values.astype("int64")
        bnds = ds.time_bnds.values.astype("int64")
        good = (bnds[:, 1] == raw) & (raw - bnds[:, 0] == 5)
        idx = (raw - (day - EPOCH).astype("int64")) // 5
        good &= (idx >= 0) & (idx < STEPS_PER_DAY) & ((raw - (day - EPOCH).astype("int64")) % 5 == 0)
        n_var = len(cfg["variables"])
        v = np.full((STEPS_PER_DAY, len(yi), n_var), np.nan, np.float32)
        q = np.full_like(v, np.nan)
        rows = np.flatnonzero(good)
        for j, (name, spec) in enumerate(cfg["variables"].items()):
            src = ds[spec["source"]]
            if src.attrs.get("units") != spec["source_units"]:
                raise ValueError(f"{path.name}: {spec['source']} units {src.attrs.get('units')}")
            arr = src.values[:, yi, xi].astype("float32")
            if spec["source_units"] == "K":
                arr -= np.float32(273.15)
            v[idx[rows], :, j] = arr[rows]
            q[idx[rows], :, j] = ds[spec["quality"]].values[:, yi, xi].astype("float32")[rows]
    bad_steps = STEPS_PER_DAY - len(np.unique(idx[rows]))
    return path, expected, expected - STEP.astype("timedelta64[ns]"), v, q, bad_steps


def extract(config_path="config/data.yaml", force=False, workers=6):
    cfg = config(config_path)
    cache = ROOT / cfg["cache"]
    manifest_path = cache / "manifest.json"
    if manifest_path.exists() and not force:
        manifest = json.loads(manifest_path.read_text())
        if manifest["configuration"] != cfg:
            raise ValueError("Extraction config changed; use force=True to rebuild")
        return manifest
    sources = sorted(ROOT.glob(cfg["source_glob"]))
    if not sources:
        raise FileNotFoundError(cfg["source_glob"])
    cache.mkdir(parents=True, exist_ok=True)
    begin = time.perf_counter()
    sites, grid_x, grid_y = _grid(cfg, sources[0])
    yi, xi = sites.y_index.to_numpy(), sites.x_index.to_numpy()

    present = {_day_of(p): p for p in sources}
    first, last = min(present), max(present)
    all_days = np.arange(first, last + 1, dtype="datetime64[D]")
    missing = [d for d in all_days if d not in present]

    n_var = len(cfg["variables"])
    train_lo, train_hi = map(np.datetime64, cfg["split"]["train"])
    clean = np.zeros((len(sites), n_var), dtype=np.int64)
    train_steps = 0
    bad_steps = {}
    records = []
    jobs = [(p, cfg, yi, xi, grid_x, grid_y) for p in sources]
    with ProcessPoolExecutor(workers) as pool:
        for i, (path, times, starts, v, q, bad) in enumerate(pool.map(_read_day, jobs, chunksize=4)):
            np.savez(cache / f"{_day_of(path)}.npz", times=times, starts=starts, values=v, flags=q)
            day = _day_of(path)
            if bad:
                bad_steps[str(day)] = bad
            if train_lo <= day < train_hi:
                ok = np.isfinite(q)
                clean += (q == 0).sum(0)
                train_steps += ok[:, 0, 0].sum()
            records.append({"path": str(path.relative_to(ROOT)), "size": path.stat().st_size})
            if i % 50 == 0:
                print(f"{i + 1}/{len(sources)} {path.name}", flush=True)

    share = clean / max(train_steps, 1)
    sites["clean_share_min"] = share.min(1)
    for j, name in enumerate(cfg["variables"]):
        sites[f"clean_share_{name}"] = share[:, j]
    sites["selected"] = sites.clean_share_min >= cfg["min_clean_share"]
    sites.to_parquet(cache / "selection.parquet", index=False)
    manifest = {"schema": 2, "configuration": cfg, "sources": records,
                "variables": list(cfg["variables"]), "interval_minutes": 5,
                "first_day": str(first), "last_day": str(last),
                "missing_days": [str(d) for d in missing],
                "days_with_bad_steps": bad_steps,
                "candidate_sites": len(sites), "selected_sites": int(sites.selected.sum()),
                "training_steps": int(train_steps), "selection_sha256": sha256(cache / "selection.parquet"),
                "interval_ownership": "interval_end", "spacing_m": cfg["stride"] * 100,
                "dataset": "WegenerNet Level 2 BD v8.0 2025.1; CC BY 4.0",
                "extraction_seconds": time.perf_counter() - begin}
    write_json(manifest_path, manifest)
    return manifest


def load_range(lo, hi, config_path="config/data.yaml", selected_only=True):
    """Regular 5-min stream for [lo, hi); missing days are NaN rows."""
    cfg = config(config_path)
    cache = ROOT / cfg["cache"]
    manifest = json.loads((cache / "manifest.json").read_text())
    if cfg != manifest["configuration"]:
        raise ValueError("Cache configuration mismatch")
    sites = pd.read_parquet(cache / "selection.parquet")
    keep = sites.selected.to_numpy() if selected_only else np.ones(len(sites), bool)
    sites = sites.loc[keep].reset_index(drop=True)
    lo, hi = np.datetime64(lo, "D"), np.datetime64(hi, "D")
    days = np.arange(max(lo, np.datetime64(manifest["first_day"])),
                     min(hi, np.datetime64(manifest["last_day"], "D") + np.timedelta64(1, "D")), dtype="datetime64[D]")
    n_var = len(cfg["variables"])
    T, S = len(days) * STEPS_PER_DAY, int(keep.sum())
    values = np.full((T, S, n_var), np.nan, np.float32)
    flags = np.full((T, S, n_var), np.nan, np.float32)
    offsets = np.arange(STEPS_PER_DAY) * STEP
    times = (days[:, None] + offsets[None]).ravel().astype("datetime64[ns]")
    for k, day in enumerate(days):
        p = cache / f"{day}.npz"
        if p.exists():
            with np.load(p) as z:
                sl = slice(k * STEPS_PER_DAY, (k + 1) * STEPS_PER_DAY)
                values[sl], flags[sl] = z["values"][:, keep], z["flags"][:, keep]
    return StreamData(times, times - STEP.astype("timedelta64[ns]"), values, flags, sites)


def load_partition(partition, config_path="config/data.yaml"):
    cfg = config(config_path)
    if partition not in cfg["split"]:
        raise ValueError(f"Unknown partition {partition}")
    return load_range(*cfg["split"][partition], config_path=config_path)
