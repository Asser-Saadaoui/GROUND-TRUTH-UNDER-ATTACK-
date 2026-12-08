"""14-day episodes and the train / calibration / validation / test split.

Interval ownership: WegenerNet stamps each 5-min value with the END of its
interval. We own every value by its interval START, so 2022 means starts from
2022-01-01 00:00 to 2022-12-31 23:55. To get the first interval of a block we
load one extra day file and slice by start time.

Split (config/detection.yaml):
- train        2022, 26 episodes          -> fit references, supervised training
- calibration  2023 blocks 0, 2, 4, ...   -> nominal score distributions (p-values)
- validation   2023 blocks 1, 3, 5, ...   -> model, threshold and policy selection
- test         2024, 26 episodes          -> run once after freezing

Alternating 2-week blocks give calibration and validation the same seasons
(a Jan-Jun / Jul-Dec split would calibrate on winter and spring and validate
on summer storms).
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from adapters.wegenernet import load_range
from core.detection.common import load_config, steps

ONE_DAY = np.timedelta64(1, "D")


@dataclass
class Episode:
    key: str            # e.g. "validation-03"
    split: str          # train / calibration / validation / test
    index: int          # block number inside its period (0..25)
    times: np.ndarray   # interval end, datetime64[ns]
    starts: np.ndarray  # interval start, datetime64[ns]
    values: np.ndarray  # (T, S, 3) float32: T degC, RH %, precip mm/5min
    flags: np.ndarray   # (T, S, 3) float32 QGrid
    sites: pd.DataFrame

    def with_values(self, values):
        return Episode(self.key, self.split, self.index, self.times, self.starts,
                       np.asarray(values, np.float32), self.flags, self.sites)

    @property
    def months(self):
        return pd.DatetimeIndex(self.starts).month.to_numpy()


def load_period(lo, hi):
    """All 5-min intervals whose START lies in [lo, hi)."""
    lo, hi = np.datetime64(lo, "D"), np.datetime64(hi, "D")
    d = load_range(str(lo), str(hi + ONE_DAY))
    keep = (d.starts >= lo) & (d.starts < hi)
    return d.times[keep], d.starts[keep], d.values[keep], d.flags[keep], d.sites


def blocks(period, days):
    lo, hi = (np.datetime64(x, "D") for x in period)
    n = int((hi - lo) / np.timedelta64(days, "D"))
    return [(lo + np.timedelta64(days * b, "D"), lo + np.timedelta64(days * (b + 1), "D")) for b in range(n)]


def episode_plan(split, cfg=None):
    """[(index, lo, hi)] for a split, without loading data."""
    cfg = cfg or load_config()
    days = cfg["episode_days"]
    s = cfg["splits"]
    if split in ("train", "test"):
        return [(b, lo, hi) for b, (lo, hi) in enumerate(blocks(s[split], days))]
    if split in ("calibration", "validation"):
        parity = 0 if s[f"{split}_blocks"] == "even" else 1
        return [(b, lo, hi) for b, (lo, hi) in enumerate(blocks(s["development"], days)) if b % 2 == parity]
    raise ValueError(split)


def load_episode(split, index, cfg=None) -> Episode:
    cfg = cfg or load_config()
    plan = {b: (lo, hi) for b, lo, hi in episode_plan(split, cfg)}
    lo, hi = plan[index]
    times, starts, values, flags, sites = load_period(lo, hi)
    expected = steps(cfg, cfg["episode_days"] * 1440)
    if len(times) != expected:
        raise ValueError(f"{split}-{index}: expected {expected} steps, got {len(times)}")
    return Episode(f"{split}-{index:02d}", split, index, times, starts,
                   values.astype(np.float32), flags.astype(np.float32), sites)


def iter_episodes(split, cfg=None):
    cfg = cfg or load_config()
    for b, _, _ in episode_plan(split, cfg):
        yield load_episode(split, b, cfg)


def split_table(cfg=None) -> pd.DataFrame:
    """One row per episode: which dates belong to which split."""
    cfg = cfg or load_config()
    rows = []
    for split in ("train", "calibration", "validation", "test"):
        for b, lo, hi in episode_plan(split, cfg):
            rows.append({"split": split, "block": b, "from": str(lo), "to_excl": str(hi)})
    return pd.DataFrame(rows)
