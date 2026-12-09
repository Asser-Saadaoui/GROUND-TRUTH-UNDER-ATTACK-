"""5-minute WegenerNet BD readings as station records: the input of Layer 1.

Every station selected by the extraction (config/data.yaml, data/cache_bd/selection.parquet: 155 grid
pixels 1.5 km apart) acts as one sensor, with the id the detector uses (``grid_y008_x023``). Each
5-minute interval gives three readings per station: ``T_z300m`` (K), ``RH`` (%) and ``Precip`` (mm),
in source units and with the exact float32 value of the daily NetCDF file. The evidence of a reading
names the file (SHA-256), its row and the grid cell, and carries the pixel's QGrid value (0-2,
0 = clean). QGrid is signed with the reading (``SignedReading.quality``) and also kept in the evidence.

Timestamps are interval ends, as in WegenerNet: the file of day D holds the intervals ending at
D 00:00 ... D 23:55. A missing day, or an interval whose time stamps are corrupt (one archive file,
2023-03-11), gives an empty snapshot, so the time axis stays regular. This is the convention of the
cache the detector is trained on (adapters/wegenernet.py).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import xarray as xr

from adapters.dataset import Measurement
from adapters.wegenernet import EPOCH, STEPS_PER_DAY, TIME_UNITS, _day_of
from core.contracts import Location
from core.utils import ROOT, config, sha256

SOURCE_ID = "wegenernet_bd_v8"
DATA_CONFIG = "config/data.yaml"
STEP = timedelta(minutes=5)


def quantities(cfg=None):
    """``{source quantity: (unit, QGrid field, detector variable)}`` in the detector's variable order."""
    cfg = cfg or config(DATA_CONFIG)
    return {s["source"]: (s["source_units"], s["quality"], name) for name, s in cfg["variables"].items()}


def stations(cfg=None):
    """The selected stations: ``site_id, y_index, x_index, easting_m, northing_m`` (UTM 33N)."""
    cfg = cfg or config(DATA_CONFIG)
    sites = pd.read_parquet(ROOT / cfg["cache"] / "selection.parquet")
    columns = ["site_id", "y_index", "x_index", "easting_m", "northing_m"]
    return sites.loc[sites.selected, columns].reset_index(drop=True)


def locations(sites):
    """``{site_id: Location}`` (WGS 84) from the UTM 33N coordinates."""
    from pyproj import Transformer
    lon, lat = Transformer.from_crs(32633, 4326, always_xy=True).transform(
        sites.easting_m.to_numpy(float), sites.northing_m.to_numpy(float))
    return {s: Location(latitude=float(b), longitude=float(a)) for s, a, b in zip(sites.site_id, lon, lat)}


def nearest(sites, k=6):
    """``{site_id: [the k nearest other stations, closest first]}``: the detector's neighbour rule."""
    from scipy.spatial.distance import cdist
    xy = sites[["easting_m", "northing_m"]].to_numpy(dtype=float)
    dist = cdist(xy, xy)
    order = np.argsort(dist + np.diag(np.full(len(xy), np.inf)), axis=1, kind="stable")[:, :k]
    ids = list(sites.site_id)
    return {ids[i]: [ids[j] for j in row] for i, row in enumerate(order)}


def observation_id(digest, quantity, end, y, x):
    """Stable id of one source value: file, quantity, interval end and grid cell."""
    text = f"wegenernet-bd-observation|{digest}|{quantity}|{end.isoformat()}|{y}|{x}"
    return hashlib.sha256(text.encode()).hexdigest()


def day_files(lo, hi, cfg=None):
    """``{day: path or None}`` for the days in ``[lo, hi)``."""
    cfg = cfg or config(DATA_CONFIG)
    present = {_day_of(p): p for p in ROOT.glob(cfg["source_glob"])}
    days = np.arange(np.datetime64(lo, "D"), np.datetime64(hi, "D"), dtype="datetime64[D]")
    return {d: present.get(d) for d in days}


def read_day(path, sites, names):
    """Values and QGrid of one day file for ``sites``, placed on the 288 interval slots.

    Returns ``values`` and ``quality`` (``{quantity: (288, S) float32}``, NaN where absent) and
    ``rows`` (288,), the file row of each slot or -1. Raises if the grid or the units changed.
    """
    day = _day_of(path)
    yi, xi = sites.y_index.to_numpy(), sites.x_index.to_numpy()
    with xr.open_dataset(path, engine="h5netcdf", decode_times=False) as ds:
        if not (np.array_equal(ds.X.values[xi], sites.easting_m.to_numpy(ds.X.dtype))
                and np.array_equal(ds.Y.values[yi], sites.northing_m.to_numpy(ds.Y.dtype))):
            raise ValueError(f"{path.name}: station grid changed")
        if ds.time.attrs.get("units") != TIME_UNITS:
            raise ValueError(f"{path.name}: time units {ds.time.attrs.get('units')}")
        raw = ds.time.values.astype("int64")
        bounds = ds.time_bnds.values.astype("int64")
        offset = raw - (day - EPOCH).astype("int64")
        good = (bounds[:, 1] == raw) & (raw - bounds[:, 0] == 5) & (offset % 5 == 0)
        slot = offset // 5
        good &= (slot >= 0) & (slot < STEPS_PER_DAY)
        file_rows = np.flatnonzero(good)
        rows = np.full(STEPS_PER_DAY, -1, dtype=np.int64)
        rows[slot[file_rows]] = file_rows
        values, quality = {}, {}
        for name, (unit, flag, _) in names.items():
            src = ds[name]
            if src.attrs.get("units") != unit:
                raise ValueError(f"{path.name}: {name} units {src.attrs.get('units')}")
            for out, field in ((values, name), (quality, flag)):
                a = np.full((STEPS_PER_DAY, len(sites)), np.nan, np.float32)
                a[slot[file_rows]] = ds[field].values[:, yi, xi].astype("float32")[file_rows]
                out[name] = a
    return values, quality, rows


def file_name(path):
    """Path as recorded in evidence: relative to the repository when inside it."""
    path = Path(path).resolve()
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


class StationSource:
    """Station snapshots for the day files in ``[lo, hi)``, one per 5-minute interval end.

    ``sites`` and ``files`` default to the extraction cache's stations and the configured source
    files; tests pass their own."""

    def __init__(self, lo, hi, cfg=None, *, sites=None, files=None):
        self.cfg = cfg or config(DATA_CONFIG)
        self.sites = (stations(self.cfg) if sites is None else sites).reset_index(drop=True)
        self.site_ids = list(self.sites.site_id)
        self.quantities = quantities(self.cfg)
        self.locations = locations(self.sites)
        days = np.arange(np.datetime64(lo, "D"), np.datetime64(hi, "D"), dtype="datetime64[D]")
        self.files = (day_files(lo, hi, self.cfg) if files is None
                      else {d: files.get(d) for d in days})
        if not any(p is not None for p in self.files.values()):
            raise FileNotFoundError(f"no source file for {lo} .. {hi} ({self.cfg['source_glob']})")

    def snapshots(self):
        """Yield ``(end, samples, evidence)`` for every interval, in time order.

        ``samples`` are ``Measurement`` objects (one per station and quantity, a missing value is
        ``None``); ``evidence`` holds, per sample, the source lineage and the QGrid value.
        """
        yi, xi = self.sites.y_index.to_numpy(), self.sites.x_index.to_numpy()
        for day, path in self.files.items():
            first = datetime.fromisoformat(str(day)).replace(tzinfo=timezone.utc)
            ends = [first + k * STEP for k in range(STEPS_PER_DAY)]
            if path is None:
                for end in ends:
                    yield end, [], []
                continue
            digest = sha256(path)
            name = file_name(path)
            values, quality, rows = read_day(path, self.sites, self.quantities)
            for k, end in enumerate(ends):
                if rows[k] < 0:
                    yield end, [], []
                    continue
                samples, evidence = [], []
                for s, sid in enumerate(self.site_ids):
                    for q, (unit, field, _) in self.quantities.items():
                        v, flag = values[q][k, s], quality[q][k, s]
                        value = float(v) if np.isfinite(v) else None
                        oid = observation_id(digest, q, end, int(yi[s]), int(xi[s]))
                        quality_value = float(flag) if np.isfinite(flag) else None
                        samples.append(Measurement(sensor_id=sid, observed_at=end, quantity=q, value=value, unit=unit,
                                                   location=self.locations[sid], quality=quality_value,
                                                   source_id=SOURCE_ID, source_record_id=oid))
                        evidence.append({"observation_id": oid, "source_id": SOURCE_ID, "file": name,
                                         "file_sha256": digest, "file_row": int(rows[k]), "y": int(yi[s]),
                                         "x": int(xi[s]), "timestamp": end.isoformat(), "sensor_id": sid,
                                         "quantity": q, "raw_value": value, "unit": unit, "quality_field": field,
                                         "quality": quality_value})
                yield end, samples, evidence
