"""Empirical tails: turn any detector score into a p-value.

A p-value here is "the share of NOMINAL calibration scores at least as high as
this one", p = (1 + #{cal >= s}) / (n + 1). It is computed per variable and,
in seasonal mode, per season (DJF, MAM, JJA, SON), so a summer thunderstorm is
compared with other summer data, not with winter.

Calibration data = the 13 alternating 2023 calibration blocks, without attacks.

Two refinements:
- rolling mode: every 14 days the tails are rebuilt from the nominal scores
  of the 28 days before the block being scored (the score bank below), so slow
  sensor drift (RH drifted from 2023 to 2024) does not turn into false alarms;
- truncated tails: alerts only need p <= alpha <= 1 %, so the live scorer
  keeps the upper `fraction` of each array and its full count n. p-values above
  `fraction` are returned as a lower bound; every decision with alpha <= fraction
  is identical.
"""
from __future__ import annotations

import numpy as np

from core.detection.common import SEASONS, WORK

BANK = WORK / "bank"


class Tails:
    def __init__(self, min_group=20000):
        self.min_group = int(min_group)
        self.sorted = {}          # (model, v, season) -> sorted float64 scores; season -1 = pooled
        self.n = {}               # (model, v, season) -> full count when truncated (else len(sorted))

    def fit(self, model, v, scores, seasons):
        scores = np.asarray(scores, dtype=np.float64)
        seasons = np.asarray(seasons)
        ok = np.isfinite(scores)
        self.sorted[(model, v, -1)] = np.sort(scores[ok])
        for s in range(len(SEASONS)):
            sel = ok & (seasons == s)
            if sel.sum() >= self.min_group:
                self.sorted[(model, v, s)] = np.sort(scores[sel])

    def _p(self, key, s):
        a = self.sorted[key]
        n = self.n.get(key, len(a))
        # values >= s among the kept ones; if a was truncated and s <= a[0] the true count
        # is >= len(a), so the p-value returned is a lower bound (all of them exceed fraction)
        # tails are stored as float32: compare scores at the same precision, so ties count consistently
        s = np.asarray(s, dtype=np.float32).astype(np.float64)
        count = len(a) - np.searchsorted(a, s, side="left")
        return (1.0 + count) / (n + 1.0)

    def p_values(self, model, v, scores, seasons, mode):
        """scores: any shape; seasons: same shape or broadcastable (int)."""
        scores = np.asarray(scores, dtype=np.float64)
        out = np.full(scores.shape, np.nan)
        ok = np.isfinite(scores)
        if mode == "pooled":
            out[ok] = self._p((model, v, -1), scores[ok])
            return out
        seasons = np.broadcast_to(np.asarray(seasons), scores.shape)
        for s in range(len(SEASONS)):
            sel = ok & (seasons == s)
            if sel.any():
                key = (model, v, s) if (model, v, s) in self.sorted else (model, v, -1)
                out[sel] = self._p(key, scores[sel])
        return out

    def counts(self):
        return {f"{m}|v{v}|{('pooled' if s < 0 else SEASONS[s])}": self.n.get((m, v, s), len(a))
                for (m, v, s), a in self.sorted.items()}

    def compact(self, fraction):
        """Keep only the upper `fraction` of every array. Returns self."""
        for key, a in list(self.sorted.items()):
            n = self.n.get(key, len(a))
            k = max(1, int(np.ceil(fraction * n)))
            if k < len(a):
                self.sorted[key] = a[-k:].copy()
                self.n[key] = n
        return self

    def nbytes(self):
        return sum(a.nbytes for a in self.sorted.values())

    def save(self, path):
        arrays = {f"{m}|{v}|{s}": a.astype(np.float32) for (m, v, s), a in self.sorted.items()}
        arrays.update({f"__n|{m}|{v}|{s}": np.asarray(n) for (m, v, s), n in self.n.items()})
        np.savez(path, **arrays, __min_group=np.asarray(self.min_group))

    @classmethod
    def load(cls, path, models=None):
        """models: load only these detectors (the live scorer needs 1-2 of the 4)."""
        with np.load(path) as d:
            obj = cls(int(d["__min_group"]))
            for k in d.files:
                if k.startswith("__n|"):
                    m, v, s = k[4:].split("|")
                    if models is None or m in models:
                        obj.n[(m, int(v), int(s))] = int(d[k])
                    continue
                if k.startswith("__"):
                    continue
                m, v, s = k.split("|")
                if models is None or m in models:
                    obj.sorted[(m, int(v), int(s))] = d[k].astype(np.float64)
        return obj


# ---------------------------------------------------------------- score bank (rolling mode)
def bank_put(start, raw, eligible, stride):
    """Store the NOMINAL scores of one 14-day block, keyed by its first day."""
    BANK.mkdir(parents=True, exist_ok=True)
    arrays = {}
    for m, s in raw.items():
        for v in range(s.shape[-1]):
            el = eligible[::stride, :, v]
            arrays[f"{m}|{v}"] = np.asarray(s[::stride, :, v][el], dtype=np.float32)
    np.savez(BANK / f"{np.datetime64(start, 'D')}.npz", **arrays)


def previous_blocks(start, n_blocks, max_gap_days=15):
    """Bank entries of the `n_blocks` blocks just before `start` (oldest first)."""
    start = np.datetime64(start, "D")
    dates = sorted(np.datetime64(p.stem, "D") for p in BANK.glob("*.npz"))
    before = [d for d in dates if d < start][-n_blocks:]
    if len(before) < n_blocks or (start - before[-1]) > np.timedelta64(max_gap_days, "D") or \
            (start - before[0]) > np.timedelta64(max_gap_days * n_blocks, "D"):
        raise FileNotFoundError(f"rolling calibration for {start}: need the {n_blocks} blocks before it in {BANK}, have {before}")
    return [BANK / f"{d}.npz" for d in before]


def rolling_tails(start, cfg, models=None):
    """Pooled tails from the nominal scores of the `rolling_days` before `start`."""
    n_blocks = cfg["calibration"]["rolling_days"] // cfg["episode_days"]
    parts = {}
    for p in previous_blocks(start, n_blocks):
        with np.load(p) as d:
            for k in d.files:
                m, v = k.split("|")
                if models is None or m in models:
                    parts.setdefault((m, int(v)), []).append(d[k])
    t = Tails(0)
    for (m, v), arrays in parts.items():
        a = np.concatenate(arrays).astype(np.float64)
        t.sorted[(m, v, -1)] = np.sort(a[np.isfinite(a)])
    return t
