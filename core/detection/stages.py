"""The training and evaluation stages of the detector. Each stage caches its output on disk and is
skipped when its inputs and code are unchanged.

    python -m core.detection.stages all          # every stage in order
    python -m core.detection.stages validation   # one stage (its inputs must exist)
    python -m core.detection.stages test --force # recompute even if cached

Order:
  reference              fit nominal references on 2022, component scales
  training_set           attacked 2022 episodes -> sampled training rows
  models                 Extra Trees, HistGB, Isolation Forest per variable
  calibration            nominal score tails on the alternating 2023 calibration blocks,
                         score bank for rolling recalibration, network-check scores
  validation             score nominal and attacked validation episodes, all models
  select                 per-variable model / calibration / alpha / confirmation
  validation_report      metrics of the selected policy and the baselines
  lofo                   leave-one-family-out generalisation
  evasion                detection-rate curves over attack amplitude
  freeze                 hashes of everything the test will use
  live                   live snapshot scorer: latency + equality with batch
  test                   2024, run once against the frozen manifest
"""
from __future__ import annotations

import argparse
import hashlib
import json
import resource
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from core.detection import decision, metrics
from core.detection.attacks import generate, inject, place_sweep_events
from core.detection.calibration import Tails, bank_put, rolling_tails
from core.detection.common import (CONFIG_PATH, REPORTS, ROOT, SEASONS, SHORT, VARIABLES, WORK, file_hash,
                              load_config, log, read_json, save_json, season_of, set_threads)
from core.detection.data import episode_plan, load_episode, load_period, split_table
from core.detection.network_check import NetworkCheck, false_alarms
from core.detection.features import COMP_NAMES, NAMES, build, cfg_warmup
from core.detection.models import MODELS, fit_all, fit_extra_trees, raw_scores, sample_rows
from core.detection.reference import fit_reference

warnings.filterwarnings("ignore", category=RuntimeWarning)

STAGE_DEPS = {
    "reference": ["common", "data", "ops", "reference", "features", "network_check"],
    "training_set": ["attacks", "models"],
    "models": ["models"],
    "calibration": ["calibration"],
    "validation": [],
    "select": ["decision", "metrics"],
    "validation_report": [],
    "lofo": [],
    "evasion": [],
    "freeze": [],
    "live": ["live"],
    "test": [],
}
ORDER = list(STAGE_DEPS)
ALL_FAMILIES = None


def _modules_for(stage):
    mods = []
    for s in ORDER[:ORDER.index(stage) + 1]:
        mods += STAGE_DEPS[s]
    return sorted(set(mods)) + ["stages"]


BASE_HELPERS = ("score_episode", "load_ref", "load_models", "load_tails", "_load_rows", "p_values_for",
                "episode_start", "rolling_for", "network_scores")
EVAL_HELPERS = ("candidate_policies", "policy_name", "_policies", "evaluate_replays", "summarize_tables")


def stage_hash(stage):
    """Changes when the config, the loader, a module this stage depends on, or the
    code of this stage or an earlier one changes."""
    import inspect
    h = hashlib.sha256()
    for m in _modules_for(stage):
        p = ROOT / "core" / "detection" / f"{m}.py"
        if p.exists() and m != "stages":
            h.update(p.read_bytes())
    for s in ORDER[:ORDER.index(stage) + 1]:
        h.update(inspect.getsource(globals()[f"stage_{s}"]).encode())
    helpers = (BASE_HELPERS if ORDER.index(stage) >= ORDER.index("models") else ()) + \
              (EVAL_HELPERS if ORDER.index(stage) >= ORDER.index("select") else ()) + \
              (("bank_operational",) if ORDER.index(stage) >= ORDER.index("validation") else ())
    for name in helpers:
        h.update(inspect.getsource(globals()[name]).encode())
    h.update((ROOT / "adapters" / "wegenernet.py").read_bytes())
    h.update(CONFIG_PATH.read_bytes())
    return h.hexdigest()


def _record(stage):
    return WORK / "stages" / f"{stage}.json"


def is_done(stage):
    r = _record(stage)
    return r.exists() and read_json(r).get("hash") == stage_hash(stage)


def _mark(stage, summary, seconds):
    save_json(_record(stage), {"stage": stage, "hash": stage_hash(stage), "seconds": round(seconds, 1),
                               "finished": time.strftime("%Y-%m-%d %H:%M:%S"), "summary": summary})


def months_season(ep):
    return season_of(ep.months)


# ---------------------------------------------------------------- loaders
def load_ref():
    return joblib.load(WORK / "reference.joblib")


def load_models(names=("extra_trees", "hist_gb", "isolation")):
    models = {}
    for name in names:
        for v in range(3):
            p = WORK / "models" / f"{name}_{SHORT[v]}.joblib"
            if p.exists():
                models[(name, v)] = joblib.load(p)
    return models


def load_tails():
    return Tails.load(WORK / "calibration" / "tails.npz")


def p_values_for(raw, tails, seasons_t, modes=("pooled", "seasonal"), names=None, rolling=None):
    """{(model, mode): (T, S, 3) p-values} from raw scores.

    rolling: Tails from `rolling_for`; adds mode "rolling" when given."""
    out = {}
    for name, score in raw.items():
        if names and name not in names:
            continue
        for mode in modes:
            p = np.full(score.shape, np.nan)
            for v in range(3):
                if (name, v, -1) in tails.sorted:
                    p[..., v] = tails.p_values(name, v, score[..., v], seasons_t[:, None], mode)
            out[(name, mode)] = p
        if rolling is not None:
            p = np.full(score.shape, np.nan)
            for v in range(3):
                if (name, v, -1) in rolling.sorted:
                    p[..., v] = rolling.p_values(name, v, score[..., v], None, "pooled")
            out[(name, "rolling")] = p
    return out


def episode_start(key, cfg):
    """'validation-03' -> first day of that block."""
    split, b = key.rsplit("-", 1)
    return {i: lo for i, lo, _ in episode_plan(split, cfg)}[int(b)]


def rolling_for(key, cfg, models=None):
    """Rolling tails for an episode, or None if rolling mode is not configured."""
    if "rolling" not in cfg["calibration"]["modes"]:
        return None
    return rolling_tails(episode_start(key, cfg), cfg, models)


def bank_operational(key, lo, raw, eligible, changed, cfg, triage_alpha=0.001):
    """Bank an attacked block as in operation: drop only attacked points an alert sent to an analyst;
    missed attacks and false alarms stay in the next blocks' rolling tails."""
    keep = np.asarray(eligible, bool).copy()
    rolling = rolling_for(key, cfg, models=set(raw))
    if rolling is not None:
        alerted = np.zeros_like(keep)
        for p in p_values_for(raw, Tails(), None, modes=(), rolling=rolling).values():
            alerted |= np.isfinite(p) & (p <= triage_alpha)
        keep &= ~(alerted & np.asarray(changed, bool))
    bank_put(lo, raw, keep, cfg["calibration"]["time_stride"])


def network_scores(ref, ep, values, cfg):
    """(T, 3) network-check scores of one replay; NaN when the check is off."""
    if ref.network is None:
        return np.full((len(ep.starts), 3), np.nan, dtype=np.float32)
    base = ref.network.baseline_for(ep.starts[0], cfg)
    return ref.network.scores(ep.starts, values, base).astype(np.float32)


# ---------------------------------------------------------------- stages
def stage_reference(cfg):
    log("reference: loading 2022 (train split)")
    times, starts, values, flags, sites = load_period(*cfg["splits"]["train"])
    ref = fit_reference(values, flags, starts, sites, cfg)
    if "network_check" in cfg:
        log("reference: network check against GeoSphere")
        ref.network = NetworkCheck.fit(starts, values, cfg)
        ref.report["network_check"] = ref.network.report
    del values, flags
    log("reference: nominal component scales from every 3rd training episode")
    collected = []
    for b, _, _ in episode_plan("train", cfg)[::3]:
        ep = load_episode("train", b, cfg)
        fs = build(ep.values, ep.flags, ep.starts, ref, cfg)
        collected.append(type("L", (), {"comp": fs.comp[::4].copy(), "eligible": fs.eligible[::4].copy()})())
        del fs
    from core.detection.features import fit_component_refs
    ref.comp_ref = fit_component_refs(collected)
    ref.report["component_q999"] = {SHORT[v]: dict(zip(COMP_NAMES, ref.comp_ref["q999"][v].round(4).tolist()))
                                    for v in range(3)}
    WORK.mkdir(parents=True, exist_ok=True)
    joblib.dump(ref, WORK / "reference.joblib", compress=3)
    save_json(REPORTS / "reference_report.json", ref.report)
    return {"discs": len(ref.discs["members"]), "coupling": ref.report["coupling"]}


def stage_training_set(cfg):
    ref = load_ref()
    warm = cfg_warmup(cfg)
    rows = {v: {k: [] for k in ("X", "y", "family", "event", "kind", "season")} for v in range(3)}
    manifest = []
    for b, _, _ in episode_plan("train", cfg):
        ep = load_episode("train", b, cfg)
        seasons_t = months_season(ep)
        for r in range(cfg["training"]["replicas_per_episode"]):
            seed = cfg["attacks"]["seeds"]["train"] + 1000 * r + b
            rng = np.random.default_rng(seed)
            specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, rng, "dev", warm, episode_key=f"{ep.key}/r{r}")
            inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
            fs = build(inj.observed, ep.flags, ep.starts, ref, cfg)
            part = sample_rows(fs, inj, cfg, ref, rng, seasons_t)
            for v in range(3):
                for k in rows[v]:
                    rows[v][k].append(part[v][k])
            manifest += [{k: e[k] for k in ("id", "family", "variables", "stations", "duration_minutes",
                                            "changed_points", "zero_impact")} for e in inj.events]
            del fs, inj
        log(f"training_set: {ep.key} done")
    out = WORK / "train_rows"
    out.mkdir(parents=True, exist_ok=True)
    summary = {}
    for v in range(3):
        d = {k: np.concatenate(rows[v][k]) for k in rows[v]}
        np.savez(out / f"v{v}.npz", X=d["X"], y=d["y"], family=d["family"].astype(str),
                 event=d["event"].astype(str), kind=d["kind"].astype(str), season=d["season"])
        fam = pd.Series(d["family"][d["y"] == 1]).value_counts().to_dict()
        summary[SHORT[v]] = {"rows": int(len(d["y"])), "positives": int(d["y"].sum()), "positives_by_family": fam}
    pd.DataFrame(manifest).to_csv(REPORTS / "training_events.csv", index=False)
    save_json(REPORTS / "training_set.json", summary)
    return summary


def _load_rows(v):
    with np.load(WORK / "train_rows" / f"v{v}.npz", allow_pickle=False) as d:
        return {k: d[k] for k in d.files}


def stage_models(cfg):
    rows = {v: _load_rows(v) for v in range(3)}
    models, report = fit_all(rows, cfg)
    out = WORK / "models"
    out.mkdir(parents=True, exist_ok=True)
    sizes = {}
    for (name, v), m in models.items():
        p = out / f"{name}_{SHORT[v]}.joblib"
        joblib.dump(m, p, compress=3)
        sizes[f"{name}_{SHORT[v]}"] = p.stat().st_size
    imp = {SHORT[v]: dict(zip(NAMES, models[("extra_trees", v)].feature_importances_.round(5).tolist())) for v in range(3)}
    save_json(REPORTS / "models_report.json", {"training": report, "file_bytes": sizes, "importance": imp})
    return {"training": report}


def stage_calibration(cfg):
    ref, models = load_ref(), load_models()
    stride = cfg["calibration"]["time_stride"]
    keep = {(m, v): [] for m in MODELS for v in range(3)}
    seas = {v: [] for v in range(3)}
    lofo = {v: {"X": [], "season": []} for v in range(3)}
    plan = episode_plan("calibration", cfg)
    per_ep = cfg["lofo"]["calibration_rows"] // len(plan)
    rng = np.random.default_rng(cfg["seed"])
    warm = cfg_warmup(cfg)
    net_nominal = {}
    # score bank for rolling recalibration: the 2022 blocks just before 2023 are
    # needed by the first validation block; their scores enter no tails here
    n_back = cfg["calibration"]["rolling_days"] // cfg["episode_days"]
    for b, lo, _ in episode_plan("train", cfg)[-n_back:]:
        ep = load_episode("train", b, cfg)
        fs = build(ep.values, ep.flags, ep.starts, ref, cfg)
        bank_put(lo, raw_scores(fs, models, cfg), fs.eligible, stride)
        log(f"calibration: bank {ep.key} done")
        del fs
    for b, lo, _ in plan:
        ep = load_episode("calibration", b, cfg)
        fs = build(ep.values, ep.flags, ep.starts, ref, cfg)
        raw = raw_scores(fs, models, cfg)
        bank_put(lo, raw, fs.eligible, stride)
        net = network_scores(ref, ep, ep.values, cfg)
        net[:warm] = np.nan
        net_nominal[ep.key] = net
        st = months_season(ep)
        sel_t = np.zeros(len(st), dtype=bool)
        sel_t[::stride] = True
        for v in range(3):
            el = fs.eligible[..., v] & sel_t[:, None]
            for m in MODELS:
                keep[(m, v)].append(raw[m][..., v][el])
            seas[v].append(np.broadcast_to(st[:, None], el.shape)[el])
            rows = np.flatnonzero(fs.eligible[..., v].ravel())
            take = rng.choice(rows, min(per_ep, len(rows)), replace=False)
            t_idx, s_idx = np.unravel_index(take, fs.eligible.shape[:2])
            lofo[v]["X"].append(fs.X[t_idx, s_idx, v, :])
            lofo[v]["season"].append(st[t_idx])
        log(f"calibration: {ep.key} done")
        del fs, raw
    tails = Tails(cfg["calibration"]["min_group"])
    for v in range(3):
        s = np.concatenate(seas[v])
        for m in MODELS:
            tails.fit(m, v, np.concatenate(keep[(m, v)]), s)
    out = WORK / "calibration"
    out.mkdir(parents=True, exist_ok=True)
    tails.save(out / "tails.npz")
    np.savez(out / "network_nominal.npz", **net_nominal)
    for v in range(3):
        np.savez(out / f"lofo_rows_v{v}.npz", X=np.concatenate(lofo[v]["X"]), season=np.concatenate(lofo[v]["season"]))
    counts = tails.counts()
    save_json(REPORTS / "calibration_counts.json", counts)
    return {"groups": len(counts), "pooled_rows_T": counts.get("extra_trees|v0|pooled")}


def score_episode(ep, values, ref, models, tails, cfg, names=MODELS):
    fs = build(values, ep.flags, ep.starts, ref, cfg)
    raw = raw_scores(fs, models, cfg, which=names)
    return fs, raw


def stage_validation(cfg):
    ref, models, tails = load_ref(), load_models(), load_tails()
    warm = cfg_warmup(cfg)
    out = WORK / "validation"
    out.mkdir(parents=True, exist_ok=True)
    pos = {v: {k: [] for k in ("X", "family", "event", "season")} for v in range(3)}
    rng_pos = np.random.default_rng(cfg["seed"] + 7)
    events_all = []
    for b, lo, _ in episode_plan("validation", cfg):
        ep = load_episode("validation", b, cfg)
        seed = cfg["attacks"]["seeds"]["validation"] + b
        rng = np.random.default_rng(seed)
        specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, rng, "dev", warm, episode_key=ep.key)
        inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
        arrays = {}
        for replay, values in (("nominal", ep.values), ("attacked", inj.observed)):
            fs, raw = score_episode(ep, values, ref, models, tails, cfg)
            for m, s in raw.items():
                arrays[f"{replay}|{m}"] = s.astype(np.float32)
            arrays[f"{replay}|eligible"] = fs.eligible
            arrays[f"{replay}|network"] = network_scores(ref, ep, values, cfg)
            if replay == "attacked":
                bank_operational(ep.key, lo, raw, fs.eligible, inj.changed, cfg)
                st = months_season(ep)
                for v in range(3):
                    for k, e in enumerate(inj.events):
                        if v not in e["variables"]:
                            continue
                        idx = np.flatnonzero((inj.changed[..., v] & fs.eligible[..., v] & (inj.event_map[..., v] == k)).ravel())
                        if not len(idx):
                            continue
                        take = idx if len(idx) <= 2000 else rng_pos.choice(idx, 2000, replace=False)
                        t_idx, s_idx = np.unravel_index(take, fs.eligible.shape[:2])
                        pos[v]["X"].append(fs.X[t_idx, s_idx, v, :])
                        pos[v]["family"] += [e["family"]] * len(take)
                        pos[v]["event"] += [e["id"]] * len(take)
                        pos[v]["season"].append(st[t_idx])
            del fs, raw
        arrays["changed"] = inj.changed
        arrays["attempted"] = inj.attempted
        arrays["event_map"] = inj.event_map
        arrays["months"] = ep.months.astype(np.int8)
        np.savez(out / f"{ep.key}.npz", **arrays)
        save_json(out / f"{ep.key}_events.json", inj.events)
        events_all += [{**{k: e[k] for k in ("id", "family", "variables", "stations", "duration_minutes",
                                               "changed_points", "zero_impact")}, "amplitude": e.get("amplitude")}
                       for e in inj.events]
        log(f"validation: {ep.key} done ({len(inj.events)} events)")
    for v in range(3):
        np.savez(out / f"positives_v{v}.npz", X=np.concatenate(pos[v]["X"]), family=np.asarray(pos[v]["family"]),
                 event=np.asarray(pos[v]["event"]), season=np.concatenate(pos[v]["season"]))
    pd.DataFrame(events_all).to_csv(REPORTS / "validation_events.csv", index=False)
    return {"episodes": len(episode_plan("validation", cfg)), "events": len(events_all)}


def _validation_files(cfg):
    return [WORK / "validation" / f"validation-{b:02d}.npz" for b, _, _ in episode_plan("validation", cfg)]


def candidate_policies(cfg):
    sc = cfg["selection"]
    out = []
    for model in MODELS:
        for mode in cfg["calibration"]["modes"]:
            for conf in sc["confirmation"]:
                for alpha in sc["alpha_grid"]:
                    out.append({"model": model, "mode": mode, "confirmation": conf, "alpha": alpha, "unsup_alpha": None})
    for model in ("extra_trees", "hist_gb"):
        for mode in cfg["calibration"]["modes"]:
            for conf in sc["confirmation"]:
                for alpha in sc["alpha_grid"]:
                    for ua in sc["union_unsupervised_alpha"]:
                        out.append({"model": model, "mode": mode, "confirmation": conf, "alpha": alpha, "unsup_alpha": ua})
    return out


def policy_name(p):
    u = f"+unsup@{p['unsup_alpha']:g}" if p.get("unsup_alpha") is not None else ""
    return f"{p['model']}{u}|{p['mode']}|{p['confirmation']}|{p['alpha']:g}"


def choose_network_threshold(cfg):
    """Per variable, the smallest threshold whose false network alarms on the
    NOMINAL 2023 data (13 calibration + 13 validation blocks, warmup excluded) stay
    within the budget. Uses no attacked data."""
    nc = cfg.get("network_check")
    if not nc:
        return {}, []
    warm = cfg_warmup(cfg)
    series = []
    with np.load(WORK / "calibration" / "network_nominal.npz") as d:
        series += [d[k].astype(np.float64) for k in d.files]
    for f in _validation_files(cfg):
        with np.load(f) as d:
            a = d["nominal|network"].astype(np.float64)
        a[:warm] = np.nan
        series.append(a)
    choice, table = {}, []
    for v in (0, 1):
        days = sum(int(np.isfinite(a[:, v]).sum()) for a in series) / metrics.STEPS_PER_DAY
        rows = []
        for thr in nc["thresholds"]:
            n = sum(false_alarms(a[:, v], np.isfinite(a[:, v]), thr) for a in series)
            rows.append({"variable": SHORT[v], "threshold": thr, "false_alarms": n, "days": round(days, 1),
                         "false_alarms_per_day": n / days if days else None})
        table += rows
        ok = [r for r in rows if r["false_alarms_per_day"] is not None and r["false_alarms_per_day"] <= nc["max_false_alarms_per_day"]]
        if ok:
            best = min(ok, key=lambda r: r["threshold"])
            choice[SHORT[v]] = {"threshold": best["threshold"], "false_alarms_per_day": best["false_alarms_per_day"]}
    return choice, table


def stage_select(cfg):
    tails = load_tails()
    sc = cfg["selection"]
    net_choice, net_table = choose_network_threshold(cfg)
    pd.DataFrame(net_table).to_csv(REPORTS / "network_thresholds.csv", index=False)
    budget = sc["false_episode_budget_per_stream_day"]
    # a network alarm is a false episode on every stream of its variable: its rate is
    # taken out of that variable's stream budget
    budget_v = {SHORT[v]: budget - (net_choice.get(SHORT[v], {}).get("false_alarms_per_day") or 0.0) for v in range(3)}
    cands = candidate_policies(cfg)
    counts = {(i, v): {} for i in range(len(cands)) for v in range(3)}
    for f in _validation_files(cfg):
        d = np.load(f)
        st = season_of(d["months"].astype(int))
        changed = d["changed"]
        rol = rolling_for(f.stem, cfg)
        for replay in ("nominal", "attacked"):
            raw = {m: d[f"{replay}|{m}"] for m in MODELS}
            pv = p_values_for(raw, tails, st, rolling=rol)
            el = d[f"{replay}|eligible"]
            for v in range(3):
                pvv = {k: a[..., v] for k, a in pv.items()}
                for i, pol in enumerate(cands):
                    al = decision.alerts(pol, pvv)
                    scored = np.isfinite(pvv[(pol["model"], pol["mode"])])
                    if replay == "nominal":
                        metrics.add(counts[(i, v)], metrics.false_episodes(al, el[..., v]))
                    else:
                        metrics.add(counts[(i, v)], metrics.point_counts(al, changed[..., v], el[..., v], scored))
        log(f"select: {f.name} done")
    rows = []
    for (i, v), c in counts.items():
        s = metrics.summarize(c)
        rows.append({"variable": SHORT[v], "policy": policy_name(cands[i]), **cands[i],
                     "f1": s["f1"], "precision": s["precision"], "recall": s["recall"], "coverage": s["coverage"],
                     "false_episodes_per_stream_day": s["false_episodes_per_stream_day"],
                     "tp": s["tp"], "fp": s["fp"], "positive": s["positive"],
                     "feasible": bool(s["false_episodes_per_stream_day"] is not None
                                      and s["false_episodes_per_stream_day"] <= budget_v[SHORT[v]]
                                      and (s["coverage"] or 0) >= sc["min_coverage"])})
    board = pd.DataFrame(rows)
    board.to_csv(REPORTS / "validation_leaderboard.csv", index=False)
    margin = sc.get("union_f1_margin", 0.0)
    required = sc.get("required") or {}

    def clean(row, keys):
        return {k: (None if (isinstance(row[k], float) and np.isnan(row[k])) else row[k]) for k in keys}

    selection, baselines = {}, {}
    for v in range(3):
        sub = board[(board.variable == SHORT[v]) & board.feasible].copy()
        sub["f1"] = sub["f1"].fillna(0)
        pool = sub
        for k, val in required.get(SHORT[v], {}).items():
            pool = pool[pool[k] == val]
        if not sc.get("allow_union", True):
            pool = pool[pool["unsup_alpha"].isna()]
        best_f1 = pool["f1"].max()
        # within `margin` of the best F1, prefer the strongest unsupervised safety net
        near = pool[pool["f1"] >= best_f1 - margin].copy()
        near["_u"] = near["unsup_alpha"].fillna(0.0)
        near = near[near["_u"] == near["_u"].max()]
        best = near.sort_values(["f1", "recall"], ascending=False).iloc[0]
        selection[SHORT[v]] = clean(best, ("model", "mode", "confirmation", "alpha", "unsup_alpha"))
        selection[SHORT[v]]["network_threshold"] = net_choice.get(SHORT[v], {}).get("threshold")
        selection[SHORT[v]]["validation_stations_only"] = {k: float(best[k]) for k in ("f1", "precision", "recall", "false_episodes_per_stream_day")}
        selection[SHORT[v]]["stream_budget"] = budget_v[SHORT[v]]
        top = pool.sort_values(["f1", "recall"], ascending=False).iloc[0]
        selection[SHORT[v]]["best_f1_under_constraints"] = {"policy": top["policy"], "f1": float(top["f1"])}
        baselines[SHORT[v]] = {}
        for label, mask in (("unsupervised", (sub.model == "unsupervised")),
                            ("isolation forest", sub.model == "isolation"),
                            ("hist_gb", (sub.model == "hist_gb") & sub.unsup_alpha.isna()),
                            ("extra_trees alone", (sub.model == "extra_trees") & sub.unsup_alpha.isna()),
                            ("extra_trees + unsupervised", (sub.model == "extra_trees") & sub.unsup_alpha.notna()),
                            ("best validation F1, any rule", sub.model.notna())):
            if mask.any():
                bb = sub[mask].sort_values(["f1", "recall"], ascending=False).iloc[0]
                baselines[SHORT[v]][label] = clean(bb, ("model", "mode", "confirmation", "alpha", "unsup_alpha", "f1",
                                                         "precision", "recall", "false_episodes_per_stream_day"))
    rule = (f"stream budget {budget}/stream-day minus the network check's false-alarm rate; coverage >= {sc['min_coverage']}; "
            f"required {required}; union rules allowed: {sc.get('allow_union', True)}; "
            f"among rules within {margin} F1 of the best, the strongest unsupervised safety net")
    save_json(REPORTS / "selection.json", {"selected": selection, "baselines": baselines, "network_check": net_choice,
                                           "rule": rule})
    return {"selected": {k: policy_name(v) + (f"+net@{v['network_threshold']}" if v.get("network_threshold") else "")
                         for k, v in selection.items()}}


def _policies():
    sel = read_json(REPORTS / "selection.json")
    pol = {"selected": {v: sel["selected"][v] for v in SHORT}}
    if any(sel["selected"][v].get("network_threshold") is not None for v in SHORT):
        pol["selected without network check"] = {v: {**sel["selected"][v], "network_threshold": None} for v in SHORT}
        pol["network check only"] = {v: {"model": None, "mode": None, "confirmation": "direct", "alpha": 0.0,
                                         "network_threshold": sel["selected"][v].get("network_threshold")} for v in SHORT}
    for label in ("unsupervised", "extra_trees alone", "hist_gb", "isolation forest", "best validation F1, any rule"):
        pol[label] = {v: sel["baselines"][v].get(label) for v in SHORT}
    return pol


def evaluate_replays(files_or_arrays, events_by_key, tails, policies, cfg):
    """Shared by validation_report and test. Returns tables."""
    point_rows, fam_rows, event_rows, fa = [], [], [], []
    for key, d in files_or_arrays:
        st = season_of(d["months"].astype(int))
        changed = d["changed"]
        events = events_by_key[key]
        rol = rolling_for(key, cfg)
        for replay in ("nominal", "attacked"):
            raw = {m: d[f"{replay}|{m}"] for m in MODELS if f"{replay}|{m}" in d}
            pv = p_values_for(raw, tails, st, rolling=rol)
            el = d[f"{replay}|eligible"]
            net = d[f"{replay}|network"] if f"{replay}|network" in d else None
            for label, pol_by_var in policies.items():
                alert = np.zeros(changed.shape, dtype=bool)
                score = np.full(changed.shape, np.nan)
                ok = True
                for v in range(3):
                    pol = pol_by_var.get(SHORT[v])
                    if pol is None or (pol["model"] is not None and (pol["model"], pol["mode"]) not in pv):
                        ok = False
                        continue
                    pvv = {k: a[..., v] for k, a in pv.items()}
                    alert[..., v] = decision.alerts(pol, pvv, None if net is None else net[:, v])
                    score[..., v] = decision.combined_p(pol, pvv)
                if not ok:
                    continue
                for v in range(3):
                    scored = np.isfinite(score[..., v])
                    if replay == "nominal":
                        fa.append({"episode": key, "policy": label, "variable": SHORT[v],
                                   **metrics.false_episodes(alert[..., v], el[..., v])})
                    else:
                        point_rows.append({"episode": key, "policy": label, "variable": SHORT[v],
                                           **metrics.point_counts(alert[..., v], changed[..., v], el[..., v], scored)})
                if replay == "attacked":
                    emap = d["event_map"]
                    for k, e in enumerate(events):
                        fl = np.zeros(changed.shape, dtype=bool)
                        fl[emap == k] = True
                        population = el & (~changed | fl)
                        for v in e["variables"]:
                            c = metrics.point_counts(alert[..., v], (changed & fl)[..., v], population[..., v],
                                                     np.isfinite(score[..., v]))
                            fam_rows.append({"episode": key, "policy": label, "family": e["family"], "variable": SHORT[v], **c})
                    for r in metrics.event_rows(events, alert, changed, el):
                        event_rows.append({"episode": key, "policy": label, **r})
    return pd.DataFrame(point_rows), pd.DataFrame(fam_rows), pd.DataFrame(event_rows), pd.DataFrame(fa)


def summarize_tables(points, fams, events, fa, prefix):
    keys = ["tp", "fp", "positive", "negative", "scored", "eligible"]
    by_var = []
    for (pol, var), g in points.groupby(["policy", "variable"]):
        c = {k: int(g[k].sum()) for k in keys}
        f = fa[(fa.policy == pol) & (fa.variable == var)]
        c.update({k: int(f[k].sum()) for k in ("false_episodes", "nominal_eligible", "false_points")})
        by_var.append({"policy": pol, "variable": var, **metrics.summarize(c)})
    for pol, g in points.groupby("policy"):
        c = {k: int(g[k].sum()) for k in keys}
        f = fa[fa.policy == pol]
        c.update({k: int(f[k].sum()) for k in ("false_episodes", "nominal_eligible", "false_points")})
        by_var.append({"policy": pol, "variable": "all", **metrics.summarize(c)})
        # same, with the points of network_bias events left out of the population
        nb = fams[(fams.policy == pol) & (fams.family == "network_bias")]
        c2 = dict(c)
        c2["tp"] -= int(nb.tp.sum())
        c2["positive"] -= int(nb.positive.sum())
        c2["eligible"] -= int(nb.positive.sum())
        c2["scored"] -= int(nb.positive.sum())
        by_var.append({"policy": pol, "variable": "all_except_network_bias", **metrics.summarize(c2)})
    by_var = pd.DataFrame(by_var)
    fam_tab = []
    for (pol, fam), g in fams.groupby(["policy", "family"]):
        c = {k: int(g[k].sum()) for k in keys}
        ev = events[(events.policy == pol) & (events.family == fam) & events.detected.notna()]
        d = ev[ev.detected == True].delay_minutes
        fam_tab.append({"policy": pol, "family": fam, "events": len(ev),
                        "event_recall": float(ev.detected.astype(bool).mean()) if len(ev) else None,
                        "point_recall": metrics.ratio(c["tp"], c["positive"]),
                        "point_precision": metrics.ratio(c["tp"], c["tp"] + c["fp"]),
                        "median_delay_minutes": float(d.median()) if len(d) else None,
                        "changed_points": c["positive"]})
    fam_tab = pd.DataFrame(fam_tab)
    by_var.to_csv(REPORTS / f"{prefix}_by_variable.csv", index=False)
    fam_tab.to_csv(REPORTS / f"{prefix}_by_family.csv", index=False)
    events.to_csv(REPORTS / f"{prefix}_events.csv", index=False)
    return by_var, fam_tab


def stage_validation_report(cfg):
    tails = load_tails()
    pols = _policies()
    files = ((f.stem, np.load(f)) for f in _validation_files(cfg))
    ev = {f.stem: read_json(WORK / "validation" / f"{f.stem}_events.json") for f in _validation_files(cfg)}
    pts, fams, events, fa = evaluate_replays(files, ev, tails, pols, cfg)
    by_var, fam_tab = summarize_tables(pts, fams, events, fa, "validation")
    sel = by_var[(by_var.policy == "selected") & (by_var.variable == "all")].iloc[0]
    return {"selected_all": {k: sel[k] for k in ("f1", "precision", "recall", "false_episodes_per_stream_day")}}


def stage_lofo(cfg):
    """Leave one attack family out of the TRAINING rows, refit a smaller Extra
    Trees, recalibrate it on the same nominal calibration rows, and measure how
    much of the left-out family it still finds on the validation positives.

    Points are evaluated one by one (p <= alpha, no 2-of-3 confirmation, which
    needs the time context). alpha and calibration mode are the ones of the best
    Extra Trees policy for the variable, so "trained" and "left out" use the same
    operating point. The last columns add the strict unsupervised detector
    (the union rule of decision.py): the safety net for attack types nobody trained on.
    """
    tails = load_tails()
    sel = read_json(REPORTS / "selection.json")
    full = load_models(("extra_trees",))
    lc = cfg["lofo"]
    fams = list(cfg["attacks"]["families"]) + list(cfg["attacks"]["extra_families"])
    fam_cols = [NAMES.index(n) for n in ("s_temporal", "s_spatial", "s_physics")]
    rows = []
    for v in range(3):
        et = sel["baselines"][SHORT[v]].get("extra_trees alone") or sel["selected"][SHORT[v]]
        mode, alpha = et["mode"], et["alpha"]
        if mode == "rolling":      # positives come from many blocks: use the static seasonal tails
            mode = "seasonal"
        ua = sel["selected"][SHORT[v]].get("unsup_alpha") or max(cfg["selection"]["union_unsupervised_alpha"])
        tr = _load_rows(v)
        with np.load(WORK / "calibration" / f"lofo_rows_v{v}.npz") as d:
            cal_X, cal_s = d["X"], d["season"]
        with np.load(WORK / "validation" / f"positives_v{v}.npz") as d:
            pos_X, pos_f, pos_e, pos_s = d["X"], d["family"], d["event"], d["season"]
        p_full = tails.p_values("extra_trees", v, full[("extra_trees", v)].predict_proba(pos_X)[:, 1], pos_s, mode)
        u = np.nanmax(np.where(np.isfinite(pos_X[:, fam_cols]), pos_X[:, fam_cols], -np.inf), axis=1)
        u[~np.isfinite(u)] = np.nan
        p_unsup = tails.p_values("unsupervised", v, u, pos_s, mode)
        for fam in fams:
            m = pos_f == fam
            if not m.any():
                continue
            keep = tr["family"] != fam
            idx = np.flatnonzero(keep)
            rng = np.random.default_rng(cfg["seed"] + v)
            if len(idx) > lc["max_training_rows"]:
                idx = rng.choice(idx, lc["max_training_rows"], replace=False)
            model = fit_extra_trees(tr["X"][idx], tr["y"][idx], cfg, cfg["seed"] + 100 + v, n_estimators=lc["n_estimators"])
            t = Tails(cfg["calibration"]["min_group"])
            t.fit("lofo", v, model.predict_proba(cal_X)[:, 1], cal_s)
            p_lofo = t.p_values("lofo", v, model.predict_proba(pos_X[m])[:, 1], pos_s[m], mode)
            un = p_unsup[m] <= ua
            ev = pd.DataFrame({"event": pos_e[m], "full": p_full[m] <= alpha, "lofo": p_lofo <= alpha,
                               "unsup": un, "lofo_or_unsup": (p_lofo <= alpha) | un})
            per_event = ev.groupby("event")[["full", "lofo", "unsup", "lofo_or_unsup"]].any()
            rows.append({"variable": SHORT[v], "family": fam, "rows": int(m.sum()), "events": int(len(per_event)),
                         "point_recall_trained": float(ev.full.mean()), "point_recall_left_out": float(ev.lofo.mean()),
                         "point_recall_unsupervised": float(ev.unsup.mean()),
                         "point_recall_left_out_or_unsupervised": float(ev.lofo_or_unsup.mean()),
                         "event_recall_trained": float(per_event.full.mean()), "event_recall_left_out": float(per_event.lofo.mean()),
                         "event_recall_left_out_or_unsupervised": float(per_event.lofo_or_unsup.mean()),
                         "alpha": alpha, "unsup_alpha": ua, "mode": mode})
            log(f"lofo: {SHORT[v]} without {fam}: point recall {ev.full.mean():.3f} -> {ev.lofo.mean():.3f}"
                f" (with unsupervised {ev.lofo_or_unsup.mean():.3f})")
            del model
    tab = pd.DataFrame(rows)
    tab.to_csv(REPORTS / "lofo.csv", index=False)
    return {"families": int(tab.family.nunique()),
            "mean_drop": float((tab.point_recall_trained - tab.point_recall_left_out).mean()),
            "mean_drop_with_unsupervised": float((tab.point_recall_trained - tab.point_recall_left_out_or_unsupervised).mean())}


def _nominal_alerts(b, pol, tails, cache):
    """Alerts of the selected policy on the NOMINAL replay of validation block b
    (from the scores saved by the validation stage)."""
    if b not in cache:
        d = np.load(WORK / "validation" / f"validation-{b:02d}.npz")
        st = season_of(d["months"].astype(int))
        raw = {m: d[f"nominal|{m}"] for m in MODELS if f"nominal|{m}" in d}
        pv = p_values_for(raw, tails, st, rolling=rolling_for(f"validation-{b:02d}", load_config()))
        net = d["nominal|network"]
        alert = np.zeros(d["changed"].shape, dtype=bool)
        for x in range(3):
            alert[..., x] = decision.alerts(pol[SHORT[x]], {k: a[..., x] for k, a in pv.items()}, net[:, x])
        cache.clear()
        cache[b] = alert & d["nominal|eligible"]
    return cache[b]


def stage_evasion(cfg):
    """Detection rate as a function of attack size, one attack type at a time.

    Each cell injects `events_per_cell` well-separated events of one type and
    one amplitude into a validation episode and scores it with the frozen
    selected policy. "chance" columns give the same numbers for the same
    windows on the unattacked replay: an event can be "found" by an unrelated
    false alarm, especially a long or many-station event, so the detection
    rate only means something above the chance rate.
    """
    ref, tails = load_ref(), load_tails()
    pol = _policies()["selected"]
    models = load_models(tuple({pol[v]["model"] for v in SHORT} - {"unsupervised"}))
    warm = cfg_warmup(cfg)
    ec = cfg["evasion"]
    plan = episode_plan("validation", cfg)
    rows, cache = [], {}
    cell = 0
    for family, grid in ec["grids"].items():
        for amp in grid:
            b = plan[cell % len(plan)][0]
            cell += 1
            ep = load_episode("validation", b, cfg)
            rng = np.random.default_rng(cfg["seed"] + 1000 + cell)
            v = 1 if family == "rh_offset" else 0
            fam = {"rh_offset": "offset", "patch_3km": "patch", "patch_6km": "patch"}.get(family, family)
            radius = {"patch_3km": 3000, "patch_6km": 6000}.get(family, 0)
            dur = 1 if family == "spike" else None
            specs = place_sweep_events(ep.values, ref.xy, cfg, rng, fam, amp, ec["events_per_cell"], warm,
                                       variable=v, duration_steps=dur, radius=radius)
            inj = inject(ep.values, ep.starts, specs, ref, cfg, cfg["seed"] + cell)
            names = sorted({pol[SHORT[x]]["model"] for x in range(3)} | {"unsupervised"})
            fs, raw = score_episode(ep, inj.observed, ref, models, tails, cfg, names=tuple(names))
            pv = p_values_for(raw, tails, months_season(ep), rolling=rolling_for(ep.key, cfg))
            net = network_scores(ref, ep, inj.observed, cfg)
            alert = np.zeros(inj.changed.shape, dtype=bool)
            for x in range(3):
                alert[..., x] = decision.alerts(pol[SHORT[x]], {k: a[..., x] for k, a in pv.items()}, net[:, x])
            er = pd.DataFrame(metrics.event_rows(inj.events, alert, inj.changed, fs.eligible))
            nominal = _nominal_alerts(b, pol, tails, cache)
            # same event windows, nominal data: "alert anywhere on the event's points"
            ch = pd.DataFrame(metrics.event_rows(inj.events, nominal, np.ones_like(nominal), fs.eligible))
            keep = (er.changed_points > 0).to_numpy()
            er, ch = er[keep], ch[keep]
            rows.append({"attack": family, "amplitude": amp, "variable": SHORT[v], "events": len(er),
                         "stations_per_event": float(er.stations.mean()) if len(er) else None,
                         "event_recall": float(er.detected.astype(bool).mean()) if len(er) else None,
                         "chance_event_rate": float(ch.detected.astype(bool).mean()) if len(ch) else None,
                         "point_recall": float(er.point_recall.mean()) if len(er) else None,
                         "chance_point_rate": float(ch.point_recall.mean()) if len(ch) else None,
                         "median_delay_minutes": float(er.delay_minutes.dropna().median()) if er.delay_minutes.notna().any() else None,
                         "validation_block": b})
            log(f"evasion: {family} {amp}: event recall {rows[-1]['event_recall']} "
                f"(chance {rows[-1]['chance_event_rate']}), point recall {rows[-1]['point_recall']}")
            del fs, raw
    tab = pd.DataFrame(rows)
    tab.to_csv(REPORTS / "evasion.csv", index=False)
    return {"cells": len(tab)}


def frozen_paths():
    paths = [WORK / "reference.joblib", WORK / "calibration" / "tails.npz", REPORTS / "selection.json", CONFIG_PATH]
    paths += sorted((WORK / "models").glob("*.joblib"))
    paths += sorted((ROOT / "core" / "detection").glob("*.py"))
    return paths


def _key(p):
    p = Path(p).resolve()
    return str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p)


def stage_freeze(cfg):
    manifest = {"frozen_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                "files": {_key(p): file_hash(p) for p in frozen_paths()},
                "note": "The test stage refuses to run if any of these files changed after freezing."}
    save_json(REPORTS / "frozen_manifest.json", manifest)
    return {"files": len(manifest["files"])}


def verify_frozen():
    manifest = read_json(REPORTS / "frozen_manifest.json")
    changed = [k for k, h in manifest["files"].items() if not (ROOT / k).exists() or file_hash(ROOT / k) != h]
    # (ROOT / k) is k itself when k is an absolute path)
    if changed:
        raise RuntimeError(f"Frozen files changed after selection: {changed}. Re-run validation and selection first.")
    return manifest


def stage_live(cfg):
    from core.detection.live import LiveScorer, check_against_batch
    scorer = LiveScorer.from_disk(cfg)
    report = check_against_batch(scorer, cfg)
    save_json(REPORTS / "live_report.json", report)
    return {k: report[k] for k in ("max_abs_feature_difference", "alerts_identical", "latency_ms_p50", "latency_ms_p95")}


def stage_test(cfg):
    verify_frozen()
    pols = _policies()
    needed = {p["model"] for by_var in pols.values() for p in by_var.values() if p and p["model"]} | {"unsupervised"}
    ref, models, tails = load_ref(), load_models(tuple(needed - {"unsupervised"})), load_tails()
    warm = cfg_warmup(cfg)
    files, evs, timing = [], {}, []
    t_start = time.perf_counter()
    for b, lo, _ in episode_plan("test", cfg):
        ep = load_episode("test", b, cfg)
        seed = cfg["attacks"]["seeds"]["test"] + b
        rng = np.random.default_rng(seed)
        specs = generate(ep.values, ep.starts, ref.xy, ref, cfg, rng, "test", warm, episode_key=ep.key)
        inj = inject(ep.values, ep.starts, specs, ref, cfg, seed)
        arrays = {"changed": inj.changed, "event_map": inj.event_map, "months": ep.months.astype(np.int8)}
        for replay, values in (("nominal", ep.values), ("attacked", inj.observed)):
            t0 = time.perf_counter()
            fs, raw = score_episode(ep, values, ref, models, tails, cfg, names=tuple(sorted(needed)))
            timing.append({"episode": ep.key, "replay": replay, "seconds": time.perf_counter() - t0,
                           "snapshots": int(len(ep.times))})
            for m, s in raw.items():
                arrays[f"{replay}|{m}"] = s
            arrays[f"{replay}|eligible"] = fs.eligible
            arrays[f"{replay}|network"] = network_scores(ref, ep, values, cfg)
            if replay == "attacked":
                bank_operational(ep.key, lo, raw, fs.eligible, inj.changed, cfg)
            del fs, raw
        (WORK / "test").mkdir(parents=True, exist_ok=True)
        np.savez(WORK / "test" / f"{ep.key}.npz", **arrays)
        save_json(WORK / "test" / f"{ep.key}_events.json", inj.events)
        files.append(WORK / "test" / f"{ep.key}.npz")
        evs[ep.key] = inj.events
        del arrays
        log(f"test: {ep.key} done")
    pts, fams, events, fa = evaluate_replays(((f.stem, np.load(f)) for f in files), evs, tails, pols, cfg)
    by_var, fam_tab = summarize_tables(pts, fams, events, fa, "test")
    timing = pd.DataFrame(timing)
    resources = {"wall_seconds": time.perf_counter() - t_start,
                 "batch_ms_per_snapshot_all_stations": float((timing.seconds / timing.snapshots).median() * 1000),
                 "peak_rss_mib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024,
                 "model_bytes": {p.name: p.stat().st_size for p in (WORK / "models").glob("*.joblib")},
                 "reference_bytes": (WORK / "reference.joblib").stat().st_size,
                 "tails_bytes": (WORK / "calibration" / "tails.npz").stat().st_size}
    save_json(REPORTS / "test_resources.json", resources)
    pd.DataFrame([{k: e[k] for k in ("id", "family", "variables", "stations", "duration_minutes", "changed_points",
                                      "zero_impact")} | {"amplitude": e.get("amplitude")} for ev in evs.values() for e in ev]
                 ).to_csv(REPORTS / "test_events_manifest.csv", index=False)
    sel = by_var[(by_var.policy == "selected") & (by_var.variable == "all")].iloc[0]
    return {"selected_all": {k: sel[k] for k in ("f1", "precision", "recall", "false_episodes_per_stream_day")}}


STAGES = {name: globals()[f"stage_{name}"] for name in ORDER}


def run(stage, force=False, cfg=None):
    cfg = cfg or load_config()
    set_threads(cfg)
    if stage == "test" and not (REPORTS / "frozen_manifest.json").exists():
        raise RuntimeError("Freeze first: the test runs only against a frozen selection.")
    if not force and is_done(stage):
        log(f"{stage}: cached (inputs unchanged), skipping")
        return read_json(_record(stage))["summary"]
    log(f"{stage}: start")
    t0 = time.perf_counter()
    summary = STAGES[stage](cfg)
    _mark(stage, summary, time.perf_counter() - t0)
    log(f"{stage}: done in {time.perf_counter() - t0:.0f} s")
    return summary


def run_all(force=False, until=None):
    out = {}
    for s in ORDER:
        out[s] = run(s, force=force)
        if s == until:
            break
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=ORDER + ["all"])
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--until", default=None)
    a = ap.parse_args()
    if a.stage == "all":
        print(json.dumps(run_all(a.force, a.until), indent=2, default=str))
    else:
        print(json.dumps(run(a.stage, a.force), indent=2, default=str))
