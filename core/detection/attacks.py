"""Attack generator and injector: the false-data attacks the detector is trained and tested on.

The 15 standard attack families plus 2 extras (docs/attack-catalogue.md), on
5-min steps:

- durations are 1 h, 6 h, 24 h, 48 h (minutes in the config); spikes last 5-15 min
- drift reaches its full amplitude at the last step and every step is changed
- cycle_shaped follows a 24-h period (288 steps)
- realistic_replace continues smoothly from the current value and follows the
  station's own month x hour climatology with realistic, slowly varying anomalies
  (a jump to the training mean would be trivially detectable)
- rain_inject adds a rain RATE (1-4 mm/h) converted to mm per 5 min
- network_bias amplitudes are given per variable (degC for T, % for RH)

The attacker sees the current value and the past, plus 2022 summaries
(climatology, means). Labels are kept apart from what the detector sees.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from core.detection.common import steps

T_OR_RH = ("offset", "drift", "spike", "noise", "flatline", "stuck", "multi_offset", "gain",
           "intermittent_offset", "realistic_replace", "cycle_shaped", "network_bias")
RAIN = ("rain_scale", "rain_suppress", "rain_inject")


@dataclass
class Injection:
    observed: np.ndarray    # (T, S, 3) values the detector sees
    changed: np.ndarray     # (T, S, 3) bool, value actually differs from nominal
    attempted: np.ndarray   # (T, S, 3) bool, inside an attack window
    event_map: np.ndarray   # (T, S, 3) int16, event index or -1
    events: list            # one dict per event


def _variables(family, rng):
    if family in RAIN:
        return [2]
    if family == "invalid_range":
        return [1]
    if family == "multivariate":
        return [0, 1]
    return [int(rng.integers(0, 2))]


def generate(values, starts, sites_xy, ref, cfg, rng, label, warmup, families=None, episode_key=""):
    """One event per family, non-overlapping in (time, station, variable)."""
    ac = cfg["attacks"]
    T, S, _ = values.shape
    if families is None:
        families = list(ac["families"]) + list(ac["extra_families"])
    families = sorted(families, key=lambda f: 0 if f == "network_bias" else (1 if f == "multi_offset" else 2))
    occupied = np.zeros(values.shape, dtype=bool)
    specs = []
    for family in families:
        variables = _variables(family, rng)
        v = variables[0]
        if family == "spike":
            duration = int(rng.integers(ac["spike_steps"][0], ac["spike_steps"][1] + 1))
        else:
            duration = steps(cfg, rng.choice(ac["duration_minutes"]))
        duration = min(duration, T - warmup - 1)
        amp_set = ac["temperature_amplitudes" if v == 0 else "humidity_amplitudes"][label]
        amplitude = float(rng.choice(amp_set)) * float(rng.choice([-1.0, 1.0]))
        spec = None
        for _ in range(200):
            first = warmup + 1 if family == "realistic_replace" else warmup
            start = int(rng.integers(first, T - duration + 1))
            site = int(rng.integers(S))
            radius = 0
            if family == "network_bias":
                sites = list(range(S))
            elif family == "multi_offset":
                radius = int(rng.choice(ac["patch_radii_m"]))
                sites = np.flatnonzero(np.linalg.norm(sites_xy - sites_xy[site], axis=1) <= radius + 1.0).tolist()
            else:
                sites = [site]
            if family in ("rain_scale", "rain_suppress", "rain_inject"):
                window = values[warmup:T - duration + 1, :, 2]
                # scale/suppress start on real rain (>= rain_onset_min_mm in 5 min), not on
                # interpolation drizzle; inject starts on a dry reading
                cand = (np.argwhere(window >= ac["rain_onset_min_mm"]) if family != "rain_inject"
                        else np.argwhere(window == 0))
                if not len(cand):
                    break
                t0, s0 = cand[rng.integers(len(cand))]
                start, sites = int(t0 + warmup), [int(s0)]
            ix = np.ix_(np.arange(start, start + duration), sites, variables)
            if not occupied[ix].any():
                occupied[ix] = True
                spec = {"family": family, "start": start, "end": start + duration, "sites": sites,
                        "variables": variables, "amplitude": amplitude, "radius_m": radius}
                break
        if spec is None:
            continue
        if family == "network_bias":
            spec["amplitude"] = float(rng.choice(ac["network_bias_amplitudes"]["temperature" if v == 0 else "humidity"])) * float(rng.choice([-1.0, 1.0]))
        elif family == "gain":
            spec["factor"] = float(rng.choice(ac["gain_factors"]))
        elif family == "flatline":
            spec["rho"] = float(rng.choice(ac["flatline_rho"]))
        elif family == "intermittent_offset":
            spec["block_steps"] = steps(cfg, rng.choice(ac["intermittent_block_minutes"]))
        elif family == "cycle_shaped":
            spec["phase"] = float(rng.uniform(0, 2 * np.pi))
        elif family == "rain_scale":
            spec["factor"] = float(rng.choice(ac["rain_scale_factors"]))
        elif family == "rain_suppress":
            spec["factor"] = float(rng.choice(ac["rain_suppress_factors"]))
        elif family == "rain_inject":
            spec["rate_mm_per_hour"] = float(rng.choice(ac["rain_inject_mm_per_hour"]))
        elif family == "invalid_range":
            spec["amplitude"] = 110.0
        elif family == "multivariate":
            spec["amplitudes"] = [amplitude, amplitude * ref.attack["rh_per_degc"]]
        elif family == "realistic_replace":
            spec["memory_steps"] = steps(cfg, ac["replace_memory_minutes"])
            day = steps(cfg, 1440)
            spec["days_back"] = int(rng.integers(1, min(ac["replace_days_back_max"], (spec["start"] - 1) // day) + 1))
        # "amplitude" always holds the parameter that sets the attack size
        # (factor for gain/rain scaling, mm/h for rain_inject, None where no size applies)
        if family in ("gain", "rain_scale", "rain_suppress"):
            spec["amplitude"] = spec["factor"]
        elif family == "rain_inject":
            spec["amplitude"] = spec["rate_mm_per_hour"]
        elif family in ("stuck", "flatline", "realistic_replace"):
            spec["amplitude"] = None
        spec["id"] = f"{episode_key}:{family}"
        spec["onset"] = str(pd.Timestamp(starts[spec["start"]]))
        spec["duration_minutes"] = int((spec["end"] - spec["start"]) * cfg["step_minutes"])
        specs.append(spec)
    return specs


def inject(values, starts, specs, ref, cfg, seed) -> Injection:
    nominal = np.asarray(values, dtype=np.float32)
    observed = nominal.copy()
    attempted = np.zeros(nominal.shape, dtype=bool)
    event_map = np.full(nominal.shape, -1, dtype=np.int16)
    rng = np.random.default_rng(seed)
    stamps = pd.DatetimeIndex(starts)
    month, hour = stamps.month.to_numpy() - 1, stamps.hour.to_numpy()
    dt_h = cfg["step_minutes"] / 60.0
    events = []
    for k, spec in enumerate(specs):
        spec = dict(spec)
        a, b = spec["start"], spec["end"]
        sites = np.asarray(spec["sites"])
        vs = np.asarray(spec["variables"])
        ix = np.ix_(np.arange(a, b), sites, vs)
        orig = observed[ix].astype(np.float64)
        n = b - a
        fam = spec["family"]
        amp = spec.get("amplitude", 0.0)
        if fam in ("offset", "spike", "multi_offset", "network_bias", "invalid_range"):
            new = orig + amp
        elif fam == "multivariate":
            new = orig + np.asarray(spec["amplitudes"])[None, None, :]
        elif fam == "drift":
            new = orig + amp * (np.arange(1, n + 1) / n)[:, None, None]
        elif fam == "gain":
            center = np.stack([ref.per_var[v]["raw_mean"][sites] for v in vs], axis=-1)[None]
            new = center + spec["factor"] * (orig - center)
        elif fam == "intermittent_offset":
            on = ((np.arange(n) // spec["block_steps"]) % 2 == 0)
            new = orig + on[:, None, None] * amp
        elif fam == "stuck":
            new = np.broadcast_to(observed[a - 1][np.ix_(sites, vs)], orig.shape).astype(np.float64).copy()
        elif fam == "noise":
            new = orig + abs(amp) * rng.normal(size=orig.shape)
        elif fam == "flatline":
            new = orig.copy()
            for i, t in enumerate(range(a, b)):
                hist = observed[max(0, t - 6):t][:, sites][:, :, vs].astype(np.float64)
                center = np.nanmean(hist, axis=0)
                new[i] = center + spec["rho"] * (orig[i] - center)
                observed[np.ix_([t], sites, vs)] = new[i][None].astype(np.float32)
        elif fam == "cycle_shaped":
            phase = 2 * np.pi * np.arange(n) / 288 + spec["phase"]
            new = orig + amp * (1 + 0.5 * np.sin(phase))[:, None, None]
        elif fam == "realistic_replace":
            # Replay: the station's own recorded values from `days_back` days earlier (same time
            # of day), spliced in without a jump: the difference at the splice fades out with
            # time constant `memory_steps`. Temporally this is real weather; only disagreement
            # with today's neighbours and today's physics can reveal it.
            d = spec["days_back"] * steps(cfg, 1440)
            src = nominal[a - d:b - d][:, sites][:, :, vs].astype(np.float64)
            splice = observed[a - 1][np.ix_(sites, vs)].astype(np.float64) - nominal[a - 1 - d][np.ix_(sites, vs)]
            fade = np.exp(-np.arange(1, n + 1) / spec["memory_steps"])[:, None, None]
            new = src + np.nan_to_num(splice)[None] * fade
        elif fam == "rain_scale":
            new = orig * spec["factor"]
        elif fam == "rain_suppress":
            new = orig * spec["factor"]
        elif fam == "rain_inject":
            new = orig + spec["rate_mm_per_hour"] * dt_h
        else:
            raise ValueError(fam)
        new = np.where(np.isfinite(new), new, orig)   # never turn a value into "missing"
        if fam != "invalid_range":
            for j, v in enumerate(vs):
                if v == 1:
                    new[..., j] = np.clip(new[..., j], 0, 100)
                elif v == 2:
                    new[..., j] = np.maximum(new[..., j], 0)
        new[~np.isfinite(orig)] = orig[~np.isfinite(orig)]
        new = new.astype(np.float32)
        observed[ix] = new
        attempted[ix] = True
        event_map[ix] = k
        nominal_ix = nominal[ix]
        actual = np.isfinite(nominal_ix) & np.isfinite(new) & (new != nominal_ix)
        diff = np.abs(new.astype(np.float64) - nominal_ix)
        spec.update(index=k, seed=seed, changed_points=int(actual.sum()), attempted_points=int(actual.size),
                    zero_impact=not bool(actual.any()), stations=int(len(sites)),
                    mean_abs_change=float(np.nanmean(diff)) if np.isfinite(diff).any() else 0.0,
                    max_abs_change=float(np.nanmax(diff)) if np.isfinite(diff).any() else 0.0)
        events.append(spec)
    changed = np.isfinite(nominal) & np.isfinite(observed) & (observed != nominal)
    return Injection(observed, changed, attempted, event_map, events)


def place_sweep_events(values, sites_xy, cfg, rng, family, amplitude, count, warmup, variable=0,
                       duration_steps=None, radius=0):
    """Well-separated events of ONE family and amplitude (evasion sweeps).

    Events are placed in separate day slots so they never overlap in time,
    which keeps each event's evidence independent of the others.
    """
    T, S, _ = values.shape
    duration = duration_steps or steps(cfg, cfg["evasion"]["duration_minutes"])
    day = 288
    slots = list(range(warmup + 12, T - duration - 1, day if duration <= day - 24 else 2 * day))
    rng.shuffle(slots)
    specs = []
    for start in slots[:count]:
        start = int(start + rng.integers(0, 24))
        site = int(rng.integers(S))
        if family == "network_bias":
            sites = list(range(S))
        elif radius:
            sites = np.flatnonzero(np.linalg.norm(sites_xy - sites_xy[site], axis=1) <= radius + 1.0).tolist()
        else:
            sites = [site]
        sign = float(rng.choice([-1.0, 1.0]))
        fam = {"patch": "multi_offset"}.get(family, family)
        specs.append({"family": fam, "start": start, "end": start + duration, "sites": sites,
                      "variables": [variable], "amplitude": sign * amplitude, "radius_m": radius,
                      "id": f"sweep:{family}:{amplitude}:{start}", "onset": "", "duration_minutes": int(duration * 5)})
    return specs
