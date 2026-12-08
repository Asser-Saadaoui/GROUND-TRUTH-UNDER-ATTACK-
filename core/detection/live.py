"""Live, snapshot-by-snapshot scoring: the deployed detector.

The deployed Layer 3 receives one snapshot every 5 minutes: 155 stations x
(T, RH, rain) and their QGrid flags. `LiveScorer.push` keeps the last 300
snapshots (25 h), recomputes the features on that buffer with exactly the same
code as the batch pipeline, scores the newest row and applies the frozen
per-variable policy. Because every feature looks back at most 289 steps, the
live result equals the batch result; `check_against_batch` verifies this.

A gap in the timestamps (missing snapshot) clears the buffer: the scorer warms
up again instead of computing features across a hole.

Only the detectors of the selected rule are loaded, and only the upper
`live.tail_fraction` (1 %) of their calibration tails is kept.
`recalibrate(day)` must be called every 14 days (and at start): it rebuilds the
rolling tails from the nominal scores of the previous 28 days and the
baseline of the GeoSphere network check.
"""
from __future__ import annotations

import time
from collections import deque

import joblib
import numpy as np
import pandas as pd

from core.detection import decision
from core.detection.attacks import generate, inject
from core.detection.calibration import Tails, rolling_tails
from core.detection.common import REPORTS, SHORT, VARIABLES, WORK, read_json, season_of
from core.detection.data import load_episode
from core.detection.features import FAMILY_NAMES, INDEX, NAMES, build, cfg_warmup
from core.detection.models import raw_scores

EXPLAIN = ["z_krig", "z_med6", "z_far", "scan", "krig_6h", "z_ar", "z_d1", "run", "z_noise", "couple_1h",
           "area_d1", "z_clim", "gain", "rain_inject_cue", "rain_suppress_cue", "range_excess"]


class LiveScorer:
    def __init__(self, ref, models, tails, selection, cfg):
        self.ref, self.models, self.cfg = ref, models, cfg
        self.policy = {v: selection[SHORT[v]] for v in range(3)}
        self.size = ref.windows["long"] + 12
        self.step = np.timedelta64(cfg["step_minutes"], "m")
        self.needed = sorted({p["model"] for p in self.policy.values()} | {"unsupervised"})
        self.fraction = cfg.get("live", {}).get("tail_fraction", 1.0)
        top_alpha = max(max(p["alpha"], p.get("unsup_alpha") or 0) for p in self.policy.values())
        if top_alpha > self.fraction:
            raise ValueError(f"alpha {top_alpha} > kept tail fraction {self.fraction}")
        self.tails = tails.compact(self.fraction)
        self.modes = sorted({p["mode"] for p in self.policy.values()})
        self.use_network = any(p.get("network_threshold") is not None for p in self.policy.values()) and ref.network is not None
        self.rolling, self.net_base, self.calibrated_for = None, None, None
        self.reset()

    @classmethod
    def from_disk(cls, cfg):
        sel = read_json(REPORTS / "selection.json")["selected"]
        ref = joblib.load(WORK / "reference.joblib")
        names = {sel[v]["model"] for v in SHORT} - {"unsupervised"}
        models = {(n, v): joblib.load(WORK / "models" / f"{n}_{SHORT[v]}.joblib") for n in names for v in range(3)}
        needed = names | {"unsupervised"}
        tails = Tails.load(WORK / "calibration" / "tails.npz", models=needed)
        return cls(ref, models, tails, sel, cfg)

    def recalibrate(self, day):
        """Every 14 days: rolling tails and network baseline from the previous 28 days."""
        if "rolling" in self.modes:
            self.rolling = rolling_tails(day, self.cfg, models=set(self.needed)).compact(self.fraction)
        if self.use_network:
            self.net_base = self.ref.network.baseline_for(day, self.cfg)
        self.calibrated_for = np.datetime64(day, "D")

    def tails_bytes(self):
        return self.tails.nbytes() + (self.rolling.nbytes() if self.rolling is not None else 0)

    def reset(self):
        self.values = deque(maxlen=self.size)
        self.flags = deque(maxlen=self.size)
        self.starts = deque(maxlen=self.size)
        self.p_hist = {}           # (model, mode) -> deque of (S, 3) p-values, last 3 steps
        self.net_hist = deque(maxlen=3)

    def push(self, start, values, flags):
        """Add one snapshot. Returns None while warming up, else a dict for the newest step."""
        start = np.datetime64(start, "ns")
        if self.starts and start - self.starts[-1] != self.step:
            self.reset()
        self.values.append(np.asarray(values, np.float32))
        self.flags.append(np.asarray(flags, np.float32))
        self.starts.append(start)
        if len(self.values) < self.size:
            return None
        V, Fl, St = np.stack(self.values), np.stack(self.flags), np.asarray(self.starts)
        fs = build(V, Fl, St, self.ref, self.cfg, warmup_steps=0)
        last = type("Last", (), {})()
        last.X = fs.X[-1:]
        last.fam = fs.fam[-1:]
        last.eligible = fs.eligible[-1:]
        raw = raw_scores(last, self.models, self.cfg, which=tuple(self.needed))
        season = season_of(np.asarray([pd.Timestamp(start).month]))
        p_now = {}
        for name, score in raw.items():
            for mode in self.modes:
                p = np.full(score.shape[1:], np.nan)
                for v in range(3):
                    if mode == "rolling":
                        if self.rolling is None:
                            raise RuntimeError("call recalibrate(day) before scoring with rolling tails")
                        if (name, v, -1) in self.rolling.sorted:
                            p[:, v] = self.rolling.p_values(name, v, score[0, :, v], None, "pooled")
                    elif (name, v, -1) in self.tails.sorted:
                        p[:, v] = self.tails.p_values(name, v, score[0, :, v], season, mode)
                p_now[(name, mode)] = p
        for k, p in p_now.items():
            self.p_hist.setdefault(k, deque(maxlen=3)).append(p)
        net = np.full(3, np.nan)
        if self.use_network:
            net = self.ref.network.scores(St, V, self.net_base)[-1]
        self.net_hist.append(net)
        net_hist = np.stack(list(self.net_hist))
        alert = np.zeros(p.shape, dtype=bool)
        p_out = np.full(p.shape, np.nan)
        for v in range(3):
            pol = self.policy[v]
            hist = {k: np.stack(list(q))[..., v] for k, q in self.p_hist.items()}
            alert[:, v] = decision.alerts(pol, hist, net_hist[:, v])[-1]
            p_out[:, v] = decision.combined_p(pol, hist)[-1]
        return {"start": start, "p": p_out, "alert": alert, "features": fs.X[-1], "families": fs.fam[-1],
                "network_score": net}

    def explain(self, out, s, v):
        """Layer 4 hand-off for one stream: score, decision and the strongest evidence."""
        x = out["features"][s, v]
        ev = {n: float(x[INDEX[n]]) for n in EXPLAIN if np.isfinite(x[INDEX[n]])}
        top = sorted(ev.items(), key=lambda kv: -abs(kv[1]))[:5]
        fam = out["families"][s, v]
        hint = FAMILY_NAMES[int(np.nanargmax(fam))] if np.isfinite(fam).any() else None
        return {"station": self.ref.site_ids[s], "variable": VARIABLES[v],
                "interval_start_utc": str(pd.Timestamp(out["start"])),
                "p_value": None if not np.isfinite(out["p"][s, v]) else float(out["p"][s, v]),
                "alert": bool(out["alert"][s, v]),
                "policy": {k: self.policy[v].get(k) for k in ("model", "mode", "confirmation", "alpha", "unsup_alpha", "network_threshold")},
                "network_score": None if not np.isfinite(out["network_score"][v]) else float(out["network_score"][v]),
                "strongest_family": hint, "top_evidence": dict(top),
                "provenance_status": "not_checked"}


def check_against_batch(scorer, cfg, episode=("validation", 3), steps_after=240):
    """Push an attacked validation episode through the live scorer and compare
    with batch scoring of the same episode. Also measures latency."""
    ref = scorer.ref
    ep = load_episode(*episode, cfg)
    seed = cfg["attacks"]["seeds"]["validation"] + episode[1]
    rng = np.random.default_rng(seed)
    warm = cfg_warmup(cfg)
    specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, rng, "dev", warm, episode_key=ep.key)
    inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
    obs = inj.observed
    scorer.recalibrate(ep.starts[0])
    # batch
    fs = build(obs, ep.flags, ep.starts, ref, cfg)
    raw = raw_scores(fs, scorer.models, cfg, which=tuple(scorer.needed))
    seasons = season_of(ep.months)
    pv = {}
    for name, score in raw.items():
        for mode in scorer.modes:
            p = np.full(score.shape, np.nan)
            for v in range(3):
                if mode == "rolling":
                    if (name, v, -1) in scorer.rolling.sorted:
                        p[..., v] = scorer.rolling.p_values(name, v, score[..., v], None, "pooled")
                elif (name, v, -1) in scorer.tails.sorted:
                    p[..., v] = scorer.tails.p_values(name, v, score[..., v], seasons[:, None], mode)
            pv[(name, mode)] = p
    net = (ref.network.scores(ep.starts, obs, scorer.net_base) if scorer.use_network
           else np.full((len(ep.starts), 3), np.nan))
    batch_alert = np.zeros(obs.shape, dtype=bool)
    batch_p = np.full(obs.shape, np.nan)
    for v in range(3):
        pvv = {k: a[..., v] for k, a in pv.items()}
        batch_alert[..., v] = decision.alerts(scorer.policy[v], pvv, net[:, v])
        batch_p[..., v] = decision.combined_p(scorer.policy[v], pvv)
    # pick a window that contains the first attack after the buffer is full
    first = min((e["start"] for e in inj.events if e["start"] > scorer.size + 10), default=scorer.size + 10)
    t0 = max(0, first - scorer.size - 20)
    t1 = min(len(ep.times), first + steps_after)
    scorer.reset()
    lat, diffs, same, compared, example, scored_n, per_feature = [], [], 0, 0, None, 0, None
    for t in range(t0, t1):
        tic = time.perf_counter()
        out = scorer.push(ep.starts[t], obs[t], ep.flags[t])
        lat.append((time.perf_counter() - tic) * 1000)
        if out is None or t < warm:
            continue
        scored_n += 1
        if scored_n <= 2:      # hybrid confirmation needs the 2 previous live steps
            continue
        a, b = out["features"], fs.X[t]
        both = np.isfinite(a) & np.isfinite(b)
        d = np.where(both, np.abs(a.astype(np.float64) - b), 0.0).max(axis=(0, 1))     # per feature
        per_feature = d if per_feature is None else np.maximum(per_feature, d)
        diffs.append(float(d.max()))
        if not np.array_equal(np.isfinite(a), np.isfinite(b)):
            diffs.append(np.inf)
        same += int(np.array_equal(out["alert"], batch_alert[t]))
        compared += 1
        if example is None and out["alert"].any():
            s, v = np.argwhere(out["alert"])[0]
            example = scorer.explain(out, s, v)
    scored = lat[scorer.size - 1:] if len(lat) >= scorer.size else lat
    return {"episode": ep.key, "pushed_snapshots": t1 - t0, "compared_snapshots": compared,
            "max_abs_feature_difference": float(np.max(diffs)) if diffs else None,
            "largest_differences_by_feature": ({NAMES[i]: float(per_feature[i]) for i in np.argsort(-per_feature)[:5]}
                                               if per_feature is not None else None),
            "alerts_identical": bool(same == compared), "identical_alert_snapshots": same,
            "latency_ms_p50": float(np.percentile(scored, 50)), "latency_ms_p95": float(np.percentile(scored, 95)),
            "latency_ms_max": float(np.max(scored)), "buffer_snapshots": scorer.size,
            "tails_kept_fraction": scorer.fraction, "tails_mib_in_memory": round(scorer.tails_bytes() / 2**20, 2),
            "layer4_example": example}
