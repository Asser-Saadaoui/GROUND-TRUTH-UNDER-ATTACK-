"""Plant your own attack in the 2024 data and see what the Layer 3 detector answers.

    python -m scripts.try_detector                                        # +2 degC for 6 h on one station
    python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440
    python -m scripts.try_detector --family spike --amplitude 1.5
    python -m scripts.try_detector --family patch --radius-km 3 --amplitude 1.5
    python -m scripts.try_detector --family network_bias --amplitude 1
    python -m scripts.try_detector --family stuck --variable RH --station grid_y113_x053
    python -m scripts.try_detector --family rain_scale --amplitude 4
    python -m scripts.try_detector --csv local/try.csv                    # also save the attacked points
    python -m scripts.try_detector --export local/window.csv --start-hour 60 --minutes 360   # recorded values to edit
    python -m scripts.try_detector --replace-csv local/window.csv         # your own attacked values

One 14-day episode of 2024 (the test year) is loaded, the attack you describe is injected with
the detector's own injector (or your values replace the recorded ones), and the episode is scored twice
with the frozen selection: as attacked and as recorded.

``--replace-csv`` takes any attack you can write as values: a CSV with the columns ``time, site_id,
variable, value`` (time = interval end in UTC, as in the Layer 3 rows; variable T, RH or Precip;
value in degC, % or mm per 5 min). ``--export`` writes the recorded values of one station and window
in this format (all three variables), ready to edit; rows you leave unchanged are not counted as
attacked. The file ``--csv`` writes can be fed back too (its ``observed`` column is read as ``value``). All times must fall in one 2024
episode. ``scripts/demo_end_to_end.py --replace-csv`` runs the same file through all four layers. Alerts in the recorded replay are false alarms, so the two lines at the end show whether the
attack raised alerts anywhere else. Needs the data in data/ and a frozen detector
(``python -m core.detection.stages all``). About one minute.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path

import numpy as np
import pandas as pd

FAMILIES = ("offset", "drift", "spike", "noise", "flatline", "stuck", "patch", "gain", "intermittent_offset",
            "realistic_replace", "cycle_shaped", "network_bias", "rain_scale", "rain_suppress", "rain_inject",
            "invalid_range", "multivariate")
VARIABLES = {"T": 0, "RH": 1, "Precip": 2}
UNITS = ("degC", "%", "mm/5 min")
SIZE = {"gain": "factor", "rain_scale": "factor", "rain_suppress": "factor", "rain_inject": "mm/h",
        "noise": "standard deviation", "stuck": None, "flatline": None, "realistic_replace": None,
        "invalid_range": None}
DEFAULT_AMPLITUDE = {"gain": 2.0, "rain_scale": 4.0, "rain_suppress": 0.0, "rain_inject": 2.0}


def read_replacements(path):
    """The jury's own attacked values: DataFrame time (UTC-naive interval end), site_id, variable, value."""
    df = pd.read_csv(path)
    if "value" not in df.columns and "observed" in df.columns:
        df = df.rename(columns={"observed": "value"})
    missing = {"time", "site_id", "variable", "value"} - set(df.columns)
    if missing:
        raise SystemExit(f"{path}: missing column(s) {', '.join(sorted(missing))}; need time, site_id, variable, value")
    df = df[["time", "site_id", "variable", "value"]].copy()
    df["time"] = pd.to_datetime(df["time"], utc=True, format="ISO8601").dt.tz_convert(None)
    bad = sorted(set(df.variable) - set(VARIABLES))
    if bad:
        raise SystemExit(f"{path}: unknown variable(s) {bad}; use T, RH or Precip")
    raw = df["value"].copy()
    df["value"] = pd.to_numeric(raw, errors="coerce")
    blank = raw.isna() | raw.astype(str).str.strip().str.lower().isin(["", "nan", "none"])
    if (df["value"].isna() & ~blank).any():
        raise SystemExit(f"{path}: every value must be a number")
    df = df[np.isfinite(df["value"])]                 # an empty or NaN value leaves the recorded value
    if df.duplicated(["time", "site_id", "variable"]).any():
        raise SystemExit(f"{path}: a (time, site_id, variable) appears twice")
    if (df.time.dt.minute % 5).any() or (df.time.dt.second != 0).any():
        raise SystemExit(f"{path}: times must be 5-minute interval ends (hh:00, hh:05, ...)")
    return df.reset_index(drop=True)


def replace_values(values, times, site_ids, df):
    """Copy of ``values`` with the CSV values written in; the indices of the replaced points."""
    out = np.array(values, dtype=np.float32, copy=True)
    t_index = {pd.Timestamp(x): i for i, x in enumerate(times)}
    s_index = {s: i for i, s in enumerate(site_ids)}
    unknown = sorted(set(df.site_id) - set(s_index))
    if unknown:
        raise SystemExit(f"unknown station(s) {unknown[:5]} (data/cache_bd/selection.parquet lists them)")
    outside = [x for x in df.time if pd.Timestamp(x) not in t_index]
    if outside:
        raise SystemExit(f"{len(outside)} time(s) outside the episode, first {outside[0]}")
    t = np.array([t_index[pd.Timestamp(x)] for x in df.time])
    s = np.array([s_index[x] for x in df.site_id])
    v = np.array([VARIABLES[x] for x in df.variable])
    out[t, s, v] = df.value.to_numpy(np.float32)
    return out, (t, s, v)


def variables_for(family, variable):
    if family in ("rain_scale", "rain_suppress", "rain_inject"):
        return [2]
    if family == "invalid_range":
        return [1]
    if family == "multivariate":
        return [0, 1]
    if variable == 2:
        raise SystemExit(f"{family} attacks temperature or humidity: use --variable T or RH")
    return [variable]


def build_spec(family, *, site, sites_xy, variable, amplitude, start, minutes, radius_km=3.0, rho=0.0,
               days_back=2, block_minutes=120, phase=0.0, rh_per_degc=-0.92, step_minutes=5):
    """One attack in the format of ``core.detection.attacks.inject``."""
    if family not in FAMILIES:
        raise SystemExit(f"unknown family {family!r}; choose from {', '.join(FAMILIES)}")
    n = max(1, int(round(minutes / step_minutes)))
    vs = variables_for(family, variable)
    fam = "multi_offset" if family == "patch" else family
    radius = int(radius_km * 1000) if family == "patch" else 0
    if family == "network_bias":
        sites = list(range(len(sites_xy)))
    elif family == "patch":
        sites = np.flatnonzero(np.linalg.norm(sites_xy - sites_xy[site], axis=1) <= radius + 1.0).tolist()
    else:
        sites = [int(site)]
    spec = {"family": fam, "start": int(start), "end": int(start) + n, "sites": sites, "variables": vs,
            "amplitude": float(amplitude), "radius_m": radius, "id": f"try:{family}", "onset": "",
            "duration_minutes": n * step_minutes, "center_site": int(site)}
    if family in ("gain", "rain_scale", "rain_suppress"):
        spec["factor"] = float(amplitude)
    elif family == "rain_inject":
        spec["rate_mm_per_hour"] = float(amplitude)
    elif family == "flatline":
        spec["rho"] = float(rho)
    elif family == "intermittent_offset":
        spec["block_steps"] = max(1, int(round(block_minutes / step_minutes)))
    elif family == "cycle_shaped":
        spec["phase"] = float(phase)
    elif family == "realistic_replace":
        spec["days_back"] = int(days_back)
        spec["memory_steps"] = int(round(360 / step_minutes))
        if start - 1 < days_back * 1440 // step_minutes:
            raise SystemExit("--start-hour must be later than --days-back days into the episode")
    elif family == "invalid_range":
        spec["amplitude"] = 110.0
    elif family == "multivariate":
        spec["amplitudes"] = [float(amplitude), float(amplitude) * rh_per_degc]
    if family in ("stuck", "flatline", "realistic_replace"):
        spec["amplitude"] = None                          # no size, as in the detector's generator
    return spec


def rain_start(values, site, family, first, n):
    """First step after ``first`` where a rain attack changes something at this station."""
    x = values[first:len(values) - n, site, 2]
    hit = np.flatnonzero(x >= 0.1) if family != "rain_inject" else np.flatnonzero(x == 0)
    return int(first + hit[0]) if len(hit) else None


def size_text(spec):
    fam, amp = spec["family"], spec.get("amplitude")
    if fam == "stuck":
        return ""
    if fam == "flatline":
        return f" (rho {spec['rho']:g})"
    if fam == "realistic_replace":
        return f" ({spec['days_back']} days back)"
    if fam == "invalid_range":
        return " (+110 %)"
    if fam in ("gain", "rain_scale", "rain_suppress"):
        return f" x{amp:g}"
    if fam == "rain_inject":
        return f" {amp:g} mm/h"
    if fam == "multivariate":
        return f" {spec['amplitudes'][0]:+g} degC and {spec['amplitudes'][1]:+.1f} %"
    return f" {amp:+g} {UNITS[spec['variables'][0]]}"


def describe(spec, ep, site_ids, step_minutes=5):
    a, b = spec["start"], spec["end"]
    names = "+".join(("T", "RH", "Precip")[v] for v in spec["variables"])
    if spec["family"] == "csv":
        return (f"values from {spec['file']} on {names} at {len(spec['sites'])} station(s), "
                f"{pd.Timestamp(ep.starts[a]):%Y-%m-%d %H:%M} -> {pd.Timestamp(ep.times[b - 1]):%Y-%m-%d %H:%M} UTC")
    if spec["family"] == "network_bias":
        where = "all 155 stations"
    elif spec["family"] == "multi_offset":
        where = f"{len(spec['sites'])} stations within {spec['radius_m'] / 1000:g} km of {site_ids[spec['center_site']]}"
    else:
        where = site_ids[spec["center_site"]]
    return (f"{spec['family']}{size_text(spec)} on {names} at {where}, "
            f"{pd.Timestamp(ep.starts[a]):%Y-%m-%d %H:%M} -> {pd.Timestamp(ep.times[b - 1]):%Y-%m-%d %H:%M} UTC "
            f"({(b - a) * step_minutes} min, {b - a} steps)")


def score(ep, values, ref, models, tails, cfg, pol):
    """Alerts, combined p-values and network scores of one replay with the frozen selection."""
    from core.detection import decision, stages
    names = tuple(sorted({pol[v]["model"] for v in pol} | {"unsupervised"}))
    fs, raw = stages.score_episode(ep, values, ref, models, tails, cfg, names=names)
    pv = stages.p_values_for(raw, tails, stages.months_season(ep), rolling=stages.rolling_for(ep.key, cfg, models=set(names)))
    net = stages.network_scores(ref, ep, values, cfg)
    T, S, _ = values.shape
    alert, p = np.zeros((T, S, 3), bool), np.full((T, S, 3), np.nan)
    for v, short in enumerate(("T", "RH", "Precip")):
        pvv = {k: a[..., v] for k, a in pv.items()}
        alert[..., v] = decision.alerts(pol[short], pvv, net[:, v]) & fs.eligible[..., v]
        p[..., v] = decision.combined_p(pol[short], pvv)
    from core.detection.features import FEATURES
    idx = {n: i for i, (n, *_) in enumerate(FEATURES)}
    fam = fs.X[..., [idx["s_temporal"], idx["s_spatial"], idx["s_physics"]]].copy()
    return alert, p, net, fs.eligible, fam


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--family", default="offset", help=", ".join(FAMILIES))
    ap.add_argument("--variable", default="T", choices=list(VARIABLES))
    ap.add_argument("--amplitude", type=float, default=None,
                    help="size: degC or %% for value attacks, factor for gain and rain scaling, mm/h for rain_inject")
    ap.add_argument("--station", default="grid_y083_x113", help="station id, or its index 0-154")
    ap.add_argument("--episode", type=int, default=5, help="14-day episode of 2024, 0-25 (5 = 11-25 March)")
    ap.add_argument("--start-hour", type=float, default=None,
                    help="hours after the episode start (>= 24, the warm-up); rain attacks default to the first wet step")
    ap.add_argument("--minutes", type=float, default=None, help="duration (default 360; spikes 5)")
    ap.add_argument("--radius-km", type=float, default=3.0, help="patch radius")
    ap.add_argument("--rho", type=float, default=0.0, help="flatline: share of the real variation kept")
    ap.add_argument("--days-back", type=int, default=2, help="realistic_replace: replay of N days earlier")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--csv", type=Path, help="write every attacked point with its p-value and alert")
    ap.add_argument("--replace-csv", type=Path, help="your own attacked values (time, site_id, variable, value)")
    ap.add_argument("--export", type=Path, help="write the recorded values of --station for the chosen window, "
                                                 "in the --replace-csv format, and stop")
    a = ap.parse_args(argv)

    from core.detection import stages
    from core.detection.attacks import inject
    from core.detection.common import load_config, read_json, REPORTS
    from core.detection.data import load_episode

    cfg = load_config()
    stages.verify_frozen()
    pol = read_json(REPORTS / "selection.json")["selected"]
    ref, tails = stages.load_ref(), stages.load_tails()
    models = stages.load_models(tuple({pol[v]["model"] for v in pol} - {"unsupervised"}))
    jury = read_replacements(a.replace_csv) if a.replace_csv else None
    if jury is not None:
        from core.detection.data import episode_plan
        first = jury.time.min() - pd.Timedelta(minutes=cfg["step_minutes"])      # interval start
        a.episode = next((b for b, lo, hi in episode_plan("test", cfg)
                          if np.datetime64(lo) <= np.datetime64(first) < np.datetime64(hi)), None)
        if a.episode is None:
            raise SystemExit("the CSV times are not in a 2024 test episode")
    ep = load_episode("test", a.episode, cfg)
    site_ids = list(ref.site_ids)
    site = int(a.station) if a.station.isdigit() else site_ids.index(a.station) if a.station in site_ids else None
    if site is None or not 0 <= site < len(site_ids):
        raise SystemExit(f"unknown station {a.station!r} (data/cache_bd/selection.parquet lists them)")

    warm = int(cfg["warmup_minutes"] // cfg["step_minutes"])
    if jury is not None:
        from core.detection.attacks import Injection
        observed, (tt, ss, vv) = replace_values(ep.values, ep.times, site_ids, jury)
        changed = np.isfinite(observed) & ~(observed == ep.values)
        if tt.min() < warm:
            raise SystemExit("the first 24 h of an episode are warm-up and never scored: move the attack later")
        spec = {"family": "csv", "start": int(tt.min()), "end": int(tt.max()) + 1, "sites": sorted(set(ss.tolist())),
                "variables": sorted(set(vv.tolist())), "center_site": int(ss[0]), "file": str(a.replace_csv)}
        n_changed = int(changed.sum())
        ev = {**spec, "changed_points": n_changed, "attempted_points": len(jury), "zero_impact": n_changed == 0}
        event_map = np.full(changed.shape, -1, np.int16)
        event_map[changed] = 0
        inj = Injection(observed, changed, changed.copy(), event_map, [ev])
        return report(a, cfg, ep, site_ids, spec, inj, ref, models, tails, pol, warm)
    minutes = a.minutes if a.minutes is not None else (5 if a.family == "spike" else 360)
    n = max(1, int(round(minutes / cfg["step_minutes"])))
    if a.start_hour is None and a.family in ("rain_scale", "rain_suppress", "rain_inject"):
        start = rain_start(ep.values, site, a.family, warm, n)
        if start is None:
            raise SystemExit(f"no {'wet' if a.family != 'rain_inject' else 'dry'} step at this station in "
                             "this episode: try another --station or --episode")
    else:
        start = int(round((a.start_hour if a.start_hour is not None else 60) * 60 / cfg["step_minutes"]))
    if start < warm or start + n > len(ep.starts):
        raise SystemExit(f"the attack must start after the 24-h warm-up and end inside the episode "
                         f"(steps {warm}..{len(ep.starts)})")
    if a.export:
        return export(a.export, ep, site_ids, site, start, n)
    amplitude = a.amplitude if a.amplitude is not None else DEFAULT_AMPLITUDE.get(a.family, 2.0)
    spec = build_spec(a.family, site=site, sites_xy=ref.xy, variable=VARIABLES[a.variable], amplitude=amplitude,
                      start=start, minutes=minutes, radius_km=a.radius_km, rho=a.rho, days_back=a.days_back,
                      rh_per_degc=ref.attack["rh_per_degc"], step_minutes=cfg["step_minutes"])
    inj = inject(ep.values, ep.starts, [spec], ref, cfg, a.seed)
    return report(a, cfg, ep, site_ids, spec, inj, ref, models, tails, pol, warm)


def export(path, ep, site_ids, site, start, n):
    """The recorded values of one station, steps [start, start + n), as ``time, site_id, variable, value``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["time", "site_id", "variable", "value"])
        for t in range(start, start + n):
            for name, v in VARIABLES.items():
                x = ep.values[t, site, v]
                w.writerow([pd.Timestamp(ep.times[t]).isoformat(), site_ids[site], name,
                            float(x) if np.isfinite(x) else ""])    # float32 -> shortest exact text
    print(f"wrote {path}: {n * 3} recorded values of {site_ids[site]}, {pd.Timestamp(ep.times[start]):%Y-%m-%d %H:%M} -> "
          f"{pd.Timestamp(ep.times[start + n - 1]):%Y-%m-%d %H:%M} UTC (interval ends). Edit the values, then "
          f"run --replace-csv {path}")
    return 0


def report(a, cfg, ep, site_ids, spec, inj, ref, models, tails, pol, warm):
    """Score the attacked and the recorded replay and print what Layer 3 saw."""
    ev = inj.events[0]
    print(f"Episode {ep.key}: {pd.Timestamp(ep.starts[0]):%Y-%m-%d %H:%M} -> "
          f"{pd.Timestamp(ep.times[-1]):%Y-%m-%d %H:%M} UTC, {len(site_ids)} stations, 3 variables")
    print("Attack:", describe(spec, ep, site_ids, cfg["step_minutes"]))
    print(f"Values actually changed: {ev['changed_points']:,} of {ev['attempted_points']:,}")
    if ev["zero_impact"]:
        print("The attack changed nothing here (for example rain scaling in a dry spell, or RH already at 100 %): "
              "choose another --start-hour, --station or --episode.")
        return 0

    alert, p, net, eligible, fam = score(ep, inj.observed, ref, models, tails, cfg, pol)
    alert0, p0, _, eligible0, _ = score(ep, ep.values, ref, models, tails, cfg, pol)

    a0, b0 = spec["start"], spec["end"]
    for v in spec["variables"]:
        short = ("T", "RH", "Precip")[v]
        rule = pol[short]
        ix = np.ix_(np.arange(a0, b0), spec["sites"], [v])
        ch = inj.changed[ix][..., 0] & eligible[ix][..., 0]
        if not ch.any() and len(spec["variables"]) > 1:
            continue                                    # e.g. an exported variable left as recorded
        hit = alert[ix][..., 0] & ch
        steps_hit = hit.any(axis=1)
        first = np.flatnonzero(steps_hit)
        onset = int(np.flatnonzero(ch.any(axis=1))[0]) if ch.any() else 0   # delay counts from the first change
        print(f"\nAttacked {'stations' if len(spec['sites']) > 1 else 'stream'} ({short}):")
        print(f"  alerted points during the attack : {int(hit.sum()):,} of {int(ch.sum()):,} changed "
              f"({hit.sum() / max(1, ch.sum()):.0%})")
        if len(spec["sites"]) > 1:
            print(f"  stations alerted at least once   : {int(hit.any(axis=0).sum())} of {len(spec['sites'])}")
        print(f"  detected                         : "
              + (f"YES, first alert {(first[0] - onset) * cfg['step_minutes']} min after the first changed value"
                 if len(first) else "no"))
        pw = p[ix][..., 0][ch]
        if np.isfinite(pw).any():
            print(f"  lowest p-value                   : {np.nanmin(pw):.1e} (alert when p <= {rule['alpha']:g}; "
                  f"{rule['model']}, {rule['mode']} calibration, {rule['confirmation']})")
        if rule.get("network_threshold") is not None:
            nw = net[a0:b0, v]
            alarm = np.isfinite(nw) & (nw >= rule["network_threshold"])
            print(f"  network check                    : "
                  + (f"alarm on {int(alarm.sum())} of {b0 - a0} steps" if alarm.any() else "no alarm")
                  + (f" (largest score {np.nanmax(nw):.1f}, threshold {rule['network_threshold']:g})"
                     if np.isfinite(nw).any() else ""))
        if len(first):
            t = a0 + first[0]
            s = spec["sites"][int(np.flatnonzero(hit[first[0]])[0])]
            f = fam[t, s, v]
            print(f"  evidence at the first alert      : temporal {f[0]:.1f}, spatial {f[1]:.1f}, physics {f[2]:.1f} "
                  "(unsupervised family scores; 1 = nominal 99.9th percentile)")

    print("\nEverywhere else (false alarms):")
    scored = np.isfinite(p) & eligible
    elsewhere = alert & ~inj.changed
    print(f"  attacked replay, unchanged points : {int(elsewhere.sum()):,} alerts on {int((scored & ~inj.changed).sum()):,} scored points")
    print(f"  recorded replay (no attack)       : {int(alert0.sum()):,} alerts on {int((np.isfinite(p0) & eligible0).sum()):,} scored points")

    if a.csv:
        a.csv.parent.mkdir(parents=True, exist_ok=True)
        with open(a.csv, "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["time", "site_id", "variable", "nominal", "observed", "changed", "p_value", "alert"])
            lo, hi = max(warm, a0 - 72), min(len(ep.times), b0 + 72)
            for t in range(lo, hi):
                for s in spec["sites"]:
                    for v in spec["variables"]:
                        w.writerow([pd.Timestamp(ep.times[t]).isoformat(), site_ids[s], ("T", "RH", "Precip")[v],
                                    float(ep.values[t, s, v]), float(inj.observed[t, s, v]), bool(inj.changed[t, s, v]),
                                    "" if not np.isfinite(p[t, s, v]) else f"{p[t, s, v]:.3e}", bool(alert[t, s, v])])
        print(f"\nwrote {a.csv} (attacked stations, 6 h before to 6 h after the attack)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
