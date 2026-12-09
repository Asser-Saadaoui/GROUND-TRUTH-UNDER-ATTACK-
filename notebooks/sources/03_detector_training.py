# %% [markdown]
# # 03 · Training and evaluating the 5-minute detector
#
# This notebook runs and explains every step of the Layer 3 detector, from the EDA (notebook 02) to the
# 2024 test. Each section says **what** is done and **why**, runs the code, and ends with
# **Observations** written from the numbers printed above them.
#
# | What | Section |
# |---|---|
# | Every window written in minutes, at 5-min resolution | 1 |
# | Splits: train 2022 · alternating 2-week 2023 blocks (calibration / validation) · test 2024 | 2 |
# | EDA-driven features: learned-covariance kriging (robust to gross outliers) + disc scan | 3, 4 |
# | Attack families | 5 |
# | Extra Trees and HistGradientBoosting per variable; unsupervised and Isolation Forest baselines | 6 |
# | Pooled, seasonal or rolling calibration | 7 |
# | Network check against independent GeoSphere stations | 8 |
# | Decision rule under a false-alarm budget (direct or 2-of-3), chosen on validation | 9, 10 |
# | Leave-one-family-out generalisation | 11 |
# | Evasion sweeps: where attacks stop being detectable | 12 |
# | Freeze, live scorer, 2024 test run once; precision / recall / F1, false alarms, delay, latency, memory | 13 |
#
# **Where things are.** Code: `core/detection/` (one module per concern). Settings: `config/detection.yaml`.
# Full description: `docs/layer3-detection.md`. Large arrays and models: `data/processed/detection/` (not in git).
# Tables and JSON reports: `reports/detection/`.
#
# **How this notebook runs.** The pipeline is a chain of cached stages (`python -m core.detection.stages all`).
# `run(stage)` below reuses a stage's stored result when the code, the config and the data loader are
# unchanged, and recomputes it otherwise. The full chain takes about 1 h 40 min on an 8-core laptop; with the
# cache this notebook runs in a few minutes. To recompute everything: `python -m core.detection.stages all --force`.

# %% [markdown]
# ## 0 · Setup

# %%
import json, time, warnings
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from matplotlib.colors import LinearSegmentedColormap
from IPython.display import display, Markdown

from core.detection import stages, decision
from core.detection.common import REPORTS, WORK, SHORT, SEASONS, load_config, read_json, code_hash, steps, season_of
from core.detection.data import split_table, load_episode, episode_plan
from core.detection.features import FEATURES, COMPONENTS, build, cfg_warmup
from core.detection.attacks import generate, inject
from core.detection.models import MODELS

warnings.filterwarnings("ignore")
pd.set_option("display.precision", 3)
pd.set_option("display.max_columns", 40)
pd.set_option("display.max_colwidth", 90)
pd.set_option("display.width", 220)

CFG = load_config()
# Validated categorical palette, used in this fixed order; a colour always means the same thing.
P = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
BLUES = LinearSegmentedColormap.from_list("blues", ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"])
INK, INK2, GRID, MUTED, ALERT = "#191919", "#666666", "#e6e6e6", "#9c9c9c", "#dc3c3d"
plt.rcParams.update({
    "figure.dpi": 110, "font.size": 9, "text.color": INK, "axes.labelcolor": INK, "axes.edgecolor": MUTED,
    "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "axes.titlesize": 10, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "axes.labelsize": 9, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.frameon": False, "legend.fontsize": 8, "lines.linewidth": 1.6, "lines.markersize": 5,
})
MODEL_COLOR = {"extra_trees": P[0], "hist_gb": P[1], "unsupervised": P[2], "isolation": P[3], "extra_trees+unsup": P[4]}


def report_csv(name):
    """A table from reports/detection."""
    return pd.read_csv(REPORTS / name)


MODEL_LABEL = {"extra_trees": "Extra Trees", "hist_gb": "HistGradientBoosting", "unsupervised": "unsupervised",
               "isolation": "Isolation Forest", "extra_trees+unsup": "Extra Trees OR unsupervised"}
SPLIT_COLOR = {"train": P[0], "calibration": P[1], "validation": P[2], "test": P[3]}
UNIT = ["°C", "%", "mm / 5 min"]


def run(stage):
    """Run one pipeline stage, or reuse its cached result."""
    t0 = time.perf_counter()
    out = stages.run(stage)
    rec = read_json(WORK / "stages" / f"{stage}.json")
    took = time.perf_counter() - t0
    print(f"{stage}: {'reused cached result' if took < 5 else f'computed now ({took:.0f} s)'}"
          f" · stage run time {rec['seconds']:.0f} s · finished {rec['finished']}")
    return out


def pct(x):
    return "–" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{100 * x:.1f} %"


print("config", CFG["version"], "· code hash", code_hash()[:12])

# %% [markdown]
# ## 1 · Everything at 5-min resolution, every window in minutes
#
# **What.** Every duration in `config/detection.yaml` is given in minutes and converted to 5-min steps in
# one place (`core.detection.common.steps`).
#
# **Why.** A window written in steps silently changes meaning with the step length. Written in minutes it keeps
# its physical meaning (1 h, 6 h, 24 h). Spikes stay what they are physically: 1–3 steps (5–15 min).

# %%
fw = CFG["features"]
rows = [
    ("one step", CFG["step_minutes"], "data resolution"),
    ("warmup (history only, never scored)", CFG["warmup_minutes"], "daily lags and 24-h windows need 24 h of history"),
    ("episode", CFG["episode_days"] * 1440, "scored independently, like a 2-week deployment"),
    ("short window", fw["short_minutes"], "1-h noise level, 1-h kriging mean, 1-h rain totals"),
    ("medium window", fw["medium_minutes"], "6-h kriging mean, gain ratio, drift"),
    ("long window", fw["long_minutes"], "24-h kriging mean, 24-h level change, live buffer"),
    ("unchanged-run cap", fw["run_cap_minutes"], "stuck / flatline evidence counted up to 24 h"),
    ("AR daily lag", 1440, "yesterday at the same time (diurnal cycle)"),
    ("T/RH coupling windows", 30, "and 60 min: ΔRH vs ΔT over 30 and 60 min"),
] + [(f"attack duration", m, "wall-clock attack length") for m in CFG["attacks"]["duration_minutes"]]
tab = pd.DataFrame(rows, columns=["window", "minutes", "role"])
tab.insert(2, "5-min steps", [steps(CFG, m) for m in tab.minutes])
display(tab)
print("spikes:", CFG["attacks"]["spike_steps"], "steps =",
      [s * CFG["step_minutes"] for s in CFG["attacks"]["spike_steps"]], "minutes")

# %% [markdown]
# **Observations**
#
# - Every window is a whole number of 5-min steps: 1 h = 12, 6 h = 72, 24 h = 288. The attack durations
#   become 12, 72, 288 and 576 steps.
# - An episode has 4032 steps. The first 288 (7.1 %) are warmup, so 3744 steps per station and variable are scored.
# - The longest look-back is a 24-h window on top of a one-step lag, 289 steps. The live scorer keeps 300
#   snapshots, so it can compute exactly what the batch pipeline computes (checked in section 13).
# - Spikes stay 5–15 min long, as real sensor glitches are.

# %% [markdown]
# ## 2 · Splits: train 2022 · alternating 2023 blocks · test 2024
#
# **What.** 14-day episodes. All of 2022 trains (reference fit + supervised training, 26 episodes).
# 2023 is cut into 26 two-week blocks that alternate: even blocks → **calibration** (nominal data only;
# turns scores into p-values), odd blocks → **validation** (attacked and nominal replays; chooses model,
# calibration mode, threshold and confirmation rule). 2024 is the **test**, run once at the end.
#
# **Why.** The EDA showed strong seasonality (2022 summer vs 2023/2024 summer differ in rain and humidity).
# With alternating blocks both calibration and validation see every season; calibrating on one half of
# 2023 and validating on the other half avoids tuning thresholds on the same data they are measured on.

# %%
tab = split_table(CFG).rename(columns={"from": "start", "to_excl": "end"})
tab["start"], tab["end"] = pd.to_datetime(tab.start), pd.to_datetime(tab.end)
summary = tab.groupby("split", sort=False).agg(episodes=("block", "size"), first_day=("start", "min"),
                                                last_day=("end", "max"))
summary["last_day"] = summary.last_day - pd.Timedelta(days=1)
summary["days"] = summary.episodes * CFG["episode_days"]
display(summary)

fig, ax = plt.subplots(figsize=(10, 1.9))
order = ["train", "calibration", "validation", "test"]
for i, split in enumerate(order):
    g = tab[tab.split == split]
    ax.broken_barh([(mdates.date2num(r.start), (r.end - r.start).days) for r in g.itertuples()], (i - 0.32, 0.64),
                   facecolors=SPLIT_COLOR[split], edgecolor="white", linewidth=1.5)
ax.set_yticks(range(4), order)
ax.invert_yaxis()
ax.xaxis_date()
ax.xaxis.set_major_formatter(mdates.DateFormatter("%b %Y"))
ax.grid(axis="y", visible=False)
ax.set_title("Two-week episodes by split (white gaps separate episodes)")
plt.show()

# %% [markdown]
# **Observations**
#
# - Train: 26 episodes, 1 Jan – 30 Dec 2022. Calibration and validation: 13 episodes each, alternating every
#   two weeks through 2023. Test: 26 episodes, 1 Jan – 29 Dec 2024. The last one or two days of each year do not
#   fill a 14-day block and are not used.
# - Because the blocks alternate every 14 days, every month of 2023 contains both calibration and validation
#   days. The seasonal calibration groups in section 7 hold 0.85–1.02 million scores each.
# - No day belongs to two splits (`tests/test_detection.py::test_splits_are_disjoint_and_alternate`).

# %% [markdown]
# ## 3 · The nominal reference, fitted on 2022 only
#
# **What.** `core/detection/reference.py` learns everything the features compare against, from 2022 data only:
#
# - **Kriging** (per variable): a 155 × 155 covariance of the station anomalies (static offsets removed),
#   with a small ridge (`kriging_ridge` = 0.01 × mean variance). From it the ordinary-kriging matrix Q
#   gives, for every station and step, the **leave-one-out residual** `(Q z)ᵢ / Qᵢᵢ`: the station minus
#   the best prediction from all *other* stations. Missing stations are handled by solving on the
#   available subset.
# - **Disc scan** (T, RH): 463 unique discs of radius 1.5 / 3 / 6 km. For each disc the generalised
#   likelihood-ratio statistic `1ᴰᵀ Q z / √(1ᴰᵀ Q 1ᴰ)` asks "is this whole group of stations shifted
#   together?", which a single-station residual cannot see when a patch attack moves the neighbours too.
# - **6-NN median and far reference** (stations > 8 km away): simple robust references kept to separate
#   "kriging leak" from real neighbour disagreement.
# - **Temporal**: an AR forecast of the 5-min change (lags 1–3, 1-h trend, yesterday's change),
#   station × month × hour climatology, typical 1-h noise per hour, unchanged-run lengths
#   (RH runs at saturation and dry rain runs excluded, both natural).
# - **Physics**: ΔRH vs ΔT coupling over 30 and 60 min (RH saturation excluded), area-median behaviour.
#
# Every residual is divided by a robust per-station scale: the 99th percentile of |x − median| on 2022.
# A feature value of 1 therefore means "as large as the nominal 99th percentile".
#
# **Why.** Kriging uses the learned correlation of every pair of stations, so it predicts a station much
# better than its nearest neighbours do (the scales below); the disc scan sees patches that move a
# station together with its neighbours. Fitting on 2022 only keeps 2023 and 2024 unseen.

# %%
run("reference")
ref = stages.load_ref()
rep = read_json(REPORTS / "reference_report.json")
rows = []
for v in range(3):
    r = rep[f"var{v}"]
    rows.append({"variable": SHORT[v], "model-space unit": ["°C", "%", "log(1 + mm)"][v],
                 "kriging LOO scale": r["krig_scale_median"], "6-NN median scale": r["med_scale_median"],
                 "far (> 8 km) scale": r["far_scale_median"], "5-min change scale": r["d1_scale_median"],
                 "6-NN / kriging": r["med_scale_median"] / r["krig_scale_median"],
                 "unchanged-run p99.9 (steps)": r["run_q999"]})
display(pd.DataFrame(rows).set_index("variable"))

seen, disc_rows = set(), []
for radius in CFG["features"]["scan_radii_m"]:
    sizes = []
    for c in range(len(ref.site_ids)):
        m = tuple(np.flatnonzero(ref.dist[c] <= radius + 1.0))
        if len(m) >= 3 and m not in seen:
            seen.add(m)
            sizes.append(len(m))
    disc_rows.append({"radius (km)": radius / 1000, "unique discs": len(sizes),
                      "stations per disc (median)": float(np.median(sizes)), "max": int(np.max(sizes))})
display(pd.DataFrame(disc_rows).set_index("radius (km)"))
c = rep["coupling"]
print(f"T/RH coupling: dRH ≈ {c['beta_6']:.2f} × dT over 30 min (corr {c['corr_6']:.2f}), "
      f"{c['beta_12']:.2f} × dT over 60 min (corr {c['corr_12']:.2f}); "
      f"level relation used by the multivariate attack: {rep['attack']['rh_per_degc']:.2f} % per °C")

# %%
fig, axes = plt.subplots(1, 2, figsize=(10, 3.9))
for ax, v in zip(axes, (0, 1)):
    sc = ax.scatter(ref.xy[:, 0] / 1000, ref.xy[:, 1] / 1000, c=ref.per_var[v]["krig_scale"], cmap=BLUES, s=46,
                    edgecolor="white", linewidth=0.6)
    cb = fig.colorbar(sc, ax=ax, shrink=0.85)
    cb.set_label(f"99th pct of |leave-one-out residual| ({UNIT[v]})")
    ax.set_aspect("equal")
    ax.set_xlabel("easting (km)")
    ax.set_ylabel("northing (km)")
    ax.set_title(f"{SHORT[v]}: kriging residual scale per station", fontsize=9)
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - Learned kriging is by far the tightest reference: the 99th percentile of the leave-one-out residual is
#   0.32 °C for T and 2.3 % for RH, 2.7–2.9 times smaller than the 6-nearest-neighbour median (0.86 °C, 6.8 %)
#   and 6–7 times smaller than the far reference (2.1 °C, 15 %). A single-station offset of about 0.3 °C or
#   2.3 % RH already reaches the nominal 99th percentile.
# - For rain the advantage is small (0.033 vs 0.046 in log(1 + mm)): showers are patchy at 1.5 km, so
#   neighbours predict a station's rain poorly.
# - Unchanged values are rare: the 99.9th percentile of repeated-value runs is 2 steps (10 min) for T and
#   1 step for RH (saturation excluded). A value frozen for 15 minutes is already unusual.
# - 463 unique discs: 153 at 1.5 km (median 5 stations), 155 at 3 km (11), 155 at 6 km (32, up to 46).
#   Each station belongs to 21–64 discs (median 49).
# - T/RH coupling: over 30 min ΔRH ≈ −3.38 × ΔT (r = −0.78), over 60 min −3.36 × ΔT (r = −0.84). The
#   multivariate attack moves RH by −0.92 % per °C, the 2022 level relation, so it respects the levels but
#   not the short-term coupling.
# - Map: the residual scale is smallest at the edges of the domain and largest in the centre and south
#   (up to about 1.0 °C and 6 % RH). A plausible reason, not verified here: the gridded product is
#   interpolated from the measuring stations and is smoother near the edges, so it is easier to predict
#   there. The same attack therefore stands out less on a central pixel than on an edge pixel.

# %% [markdown]
# ## 4 · The 47 features
#
# **What.** `core/detection/features.py` computes, for every station, variable and 5-min step, 47 causal features
# (each uses only the present and the past). The table lists every feature with the reason it exists.
# The last three (`s_temporal`, `s_spatial`, `s_physics`) are the **unsupervised family scores**: each
# component is divided by its nominal 99.9th percentile (from 2022) and the family score is the largest
# component of that family. Their maximum is the unsupervised detector (no attack labels).
#
# **Robust kriging.** Kriging is linear: every station's prediction uses every other station with a small
# weight, so one impossible value (RH + 110 %) would move the residuals of the whole network. For T and RH,
# values outside the physical range and stations with |z_krig| > 8 are therefore left out of the *other*
# stations' predictions (a Schur-complement update of the kriging matrix, no new inverse) and replaced by
# their prediction in the disc scan. Each station keeps its own residual, so the outlier itself still
# stands out. Section 10 measures the effect.
#
# **Why.** The groups map to the EDA findings: calendar (diurnal and seasonal cycles), climatology
# residual (seasonality), multi-scale changes (spikes vs drifts), kriging + scan (patches), 6-NN median
# and far reference (leak control), T/RH coupling (physics), rain cues (neighbours wet / dry, RH),
# unchanged runs excluding saturation (stuck values), QGrid as a feature (data quality), area-median
# jump (network-wide events).

# %%
ft = pd.DataFrame(FEATURES, columns=["feature", "group", "meaning", "why"])
display(ft.groupby("group", sort=False).size().rename("features").to_frame().T)
display(ft)
comp = pd.DataFrame(COMPONENTS, columns=["component", "family"])
display(comp.groupby("family", sort=False).component.apply(", ".join).to_frame())

# %% [markdown]
# **Nominal behaviour.** If the scaling works, the z-features of *unattacked* data should sit near 1 at
# their 99th percentile. Checked on one nominal validation episode (2023, never used for fitting).

# %%
ep = load_episode("validation", 1, CFG)
fs = build(ep.values, ep.flags, ep.starts, ref, CFG)
keys = ["z_d1", "z_ar", "z_noise", "z_clim", "z_krig", "z_med6", "z_far", "scan", "krig_6h", "area_d1",
        "couple_1h", "s_temporal", "s_spatial", "s_physics"]
idx = {n: i for i, (n, *_) in enumerate(FEATURES)}
rows = []
for v in range(3):
    el = fs.eligible[..., v]
    for k in keys:
        x = np.abs(fs.X[..., v, idx[k]][el])
        x = x[np.isfinite(x)]
        if len(x):
            rows.append({"variable": SHORT[v], "feature": k, "finite share": len(x) / el.sum(),
                         "p50": np.percentile(x, 50), "p99": np.percentile(x, 99), "p99.9": np.percentile(x, 99.9)})
nominal = pd.DataFrame(rows)
display(pd.concat({q: nominal.pivot(index="feature", columns="variable", values=q).reindex(columns=list(SHORT))
                   for q in ("p99", "p99.9")}, axis=1).loc[keys].round(2))
print(f"episode {ep.key}: {ep.starts[0]} → {ep.starts[-1]}; eligible share {fs.eligible.mean():.3f}")

# %% [markdown]
# **Observations**
#
# - 47 features: 13 spatial, 10 temporal, 9 context, 5 rain, 3 unsupervised family scores, 2 network,
#   2 T/RH coupling, 2 QGrid, 1 physical range.
# - On nominal 2023 data (never used for fitting) the scaled single-station residuals stay below about 1 at
#   their 99th percentile, as designed. For T and RH they are well below 1 (z_krig 0.56 / 0.74, z_med6
#   0.49 / 0.60, z_d1 0.32 / 0.42) because this January episode is calmer than 2022 as a whole, the year the
#   scales come from. Rain is closer to its scale (z_krig 1.28).
# - `scan` is the maximum over the ~49 discs that contain a station, so its nominal values are larger
#   (p99 4.2 for T, 6.6 for RH). It enters the unsupervised score through its own 2022 scale, not as a z-score.
# - The family scores reach about 1–1.5 at the 99.9th percentile for T, as intended (each component is
#   divided by its 2022 p99.9, and a family takes the largest of several). The rain physics score reaches
#   3.0, entirely because of unchanged-value runs: in this January episode non-zero rain readings repeat
#   exactly for 15–60 min, longer than anything at the 2022 p99.9. Seasonal calibration (section 7) absorbs
#   such season-specific behaviour.
# - z_clim for rain (p99 18.9) and z_noise for RH (p99 7.1) are large by construction: rain climatology is
#   close to 0 with a tiny spread, and RH barely moves at saturated hours. They are only inputs for the
#   trees, which do not need a common scale.
# - Nothing is missing in this episode: 92.9 % of points are eligible, i.e. every point after the warmup.

# %% [markdown]
# ## 5 · The attacks: 17 families with wall-clock durations
#
# **What.** `core/detection/attacks.py` injects one event per family into each attacked episode, at a random
# station and time after the warmup, without two events touching the same (time, station, variable).
# Durations are 1 h, 6 h, 24 h or 48 h (spikes 5–15 min). Amplitudes differ between development
# (training + validation) and test, so the 2024 test also measures amplitudes never seen in training:
#
# | | development | test |
# |---|---|---|
# | T (°C) | ±0.5, 1, 2, 4 | ±0.75, 1.5, 3 |
# | RH (%) | ±5, 10, 20 | ±7.5, 15 |
#
# Rain attacks: `rain_scale` (× 0.5 / 2 / 4) and `rain_suppress` (× 0 / 0.1 / 0.25) start on a reading of
# at least 0.1 mm / 5 min, i.e. real rain, not interpolation drizzle; `rain_inject` adds 1–4 mm/h to a
# dry station. `network_bias` shifts all 155 stations together; `multi_offset` shifts a disc of radius
# 1.5 / 3 / 6 km (a "patch"). `realistic_replace` replays the station's own values from 1–7 days earlier
# (same time of day) and fades out the difference at the splice over ~6 h, so the fake series has real
# 5-min behaviour and no jump; only disagreement with today's neighbours and physics can reveal it.
# A point counts as attacked only if its value actually changed.
#
# **Why.** The families are the challenge's standard attacks plus three hard ones: patches (the neighbours
# move too), realistic replacement (real 5-min behaviour) and network-wide bias (every internal reference
# moves too). Test amplitudes in between the training ones check that the detector did not just memorise
# the training sizes.

# %%
warm = cfg_warmup(CFG)
seed = CFG["attacks"]["seeds"]["validation"] + 1           # exactly the draw used by the validation stage
specs = generate(ep.values, ep.starts, ref.xy, ref, CFG, np.random.default_rng(seed), "dev", warm, episode_key=ep.key)
inj = inject(ep.values, ep.starts, specs, ref, CFG, seed)
ev = pd.DataFrame(inj.events)
ev["variable"] = ev.variables.apply(lambda vs: "+".join(SHORT[v] for v in vs))
display(ev[["family", "variable", "stations", "duration_minutes", "amplitude", "changed_points",
            "mean_abs_change", "onset"]])
print(f"changed points: {inj.changed.sum():,} of {inj.changed.size:,} "
      f"({inj.changed.sum() / inj.changed.size:.3%}); network_bias alone: "
      f"{int(ev.loc[ev.family == 'network_bias', 'changed_points'].sum()):,}")

# %%
show = ["offset", "drift", "spike", "multi_offset", "network_bias", "realistic_replace", "flatline", "rain_inject"]
fig, axes = plt.subplots(2, 4, figsize=(12, 5.2))
for ax, fam in zip(axes.ravel(), show):
    e = next((e for e in inj.events if e["family"] == fam), None)
    if e is None:
        ax.set_visible(False)
        continue
    v, a, b = e["variables"][0], e["start"], e["end"]
    s = e["sites"][int(np.argmax(inj.changed[a:b, e["sites"], v].sum(axis=0)))]   # most-changed station
    lo, hi = max(0, a - 72), min(len(ep.starts), min(b, a + 576) + 72)
    hours = (np.arange(lo, hi) - a) * CFG["step_minutes"] / 60
    ax.plot(hours, ep.values[lo:hi, s, v], color=MUTED, lw=1.4, label="nominal")
    ax.plot(hours, inj.observed[lo:hi, s, v], color=P[0], lw=1.4, label="observed (attacked)")
    ax.axvspan(0, (b - a) * CFG["step_minutes"] / 60, color=P[0], alpha=0.07, lw=0)
    amp = "" if e.get("amplitude") is None else f", size {e['amplitude']:g}"
    amp = f", replay of {e['days_back']} d earlier" if fam == "realistic_replace" else amp
    ax.set_title(f"{fam}{amp}", fontsize=9)
    ax.set_xlabel("hours from onset")
    ax.set_ylabel(f"{SHORT[v]} ({UNIT[v]})")
axes[0, 0].legend(loc="best")
fig.suptitle(f"Injected attacks in {ep.key} (shaded = attack window; one station of each event)",
             x=0.01, ha="left", fontweight="bold")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - The 17 events change 18,089 values (0.97 % of all points of the episode). The network bias alone changes
#   13,539 of them (75 %): one network-wide event outweighs all the others together. This is why the results
#   are also reported without network bias.
# - Not every attacked step changes: the +2.5 % RH network bias changes only 13,539 of 155 × 288 = 44,640
#   values, because RH already at 100 % stays at 100 % after clipping; the 60-min rain_scale changes only the
#   10 wet steps. Only changed values count as positives.
# - The replay (6 days earlier) looks like a natural series. It differs from the truth by 1.1 °C on average;
#   only the neighbours and the physics can expose it.
# - The patch moves 5 stations by −4 °C together, so each patched station has attacked stations among its
#   nearest neighbours: the 6-NN median is partly corrupted, which is what the disc scan is for.

# %% [markdown]
# ## 6 · Supervised training set and models
#
# **What.** 26 training episodes (2022) × 3 independent attack draws. For each episode and variable the
# training set keeps up to 250 changed points per event, 5 000 random clean points, and 1 500 clean points
# at stations within 3 km of an attacked station while the attack runs ("innocent neighbours"). Then,
# per variable: **Extra Trees** (150 trees, the main model), **HistGradientBoosting** (comparison) and an
# **Isolation Forest** fitted on clean rows only (unsupervised comparison).
#
# **Why.** Capping positives per event stops one network-wide or 48-h event from outweighing short ones.
# The neighbour negatives teach the model that a station next to an attacked one is innocent; kriging
# leaks part of an attack into neighbours (worst neighbour ≈ 0.5–0.7 of the offset), so without them
# precision suffers. Extra Trees and HistGB both handle missing feature values natively; which one serves
# each variable is decided on validation (section 9).

# %%
run("training_set")
run("models")
ts = read_json(REPORTS / "training_set.json")
display(pd.DataFrame({v: {"rows": ts[v]["rows"], "positives": ts[v]["positives"],
                          "positive share": ts[v]["positives"] / ts[v]["rows"]} for v in ts}).T)
display(pd.DataFrame({v: ts[v]["positives_by_family"] for v in ts}).fillna(0).astype(int)
        .sort_values("T", ascending=False))
mr = read_json(REPORTS / "models_report.json")
trn = pd.DataFrame(mr["training"])
trn["variable"] = trn.variable.map(dict(enumerate(SHORT)))
sizes = pd.Series(mr["file_bytes"]) / 1e6
trn["file MB"] = [sizes[f"{m}_{v}"] for m, v in zip(trn.model, trn.variable)]
display(trn.pivot(index="model", columns="variable", values=["seconds", "file MB"]).round(1))

# %%
imp = pd.DataFrame(mr["importance"])
fig, axes = plt.subplots(1, 3, figsize=(12, 4.4))
for ax, v in zip(axes, SHORT):
    top = imp[v].sort_values().tail(12)
    ax.barh(top.index, top.values, color=P[0], height=0.65)
    ax.set_title(f"{v}: Extra Trees feature importance (top 12)", fontsize=9)
    ax.set_xlabel("mean decrease in impurity")
    ax.grid(axis="y", visible=False)
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - Training rows: 584k (T), 598k (RH) and 517k (rain), of which 13 %, 15 % and 3 % are attacked.
# - The per-event cap keeps the families balanced (3,800–12,400 positive rows per T/RH family). Spikes have
#   only 86 (T) and 54 (RH) rows because they last 1–3 steps; the trees must recognise them through general
#   features such as z_d1.
# - Training time on 12 threads: Extra Trees 174–194 s for T and RH, 62 s for rain; HistGB 11–13 s;
#   Isolation Forest under 1 s. Model files: Extra Trees 51–53 MB (T, RH) and 8 MB (rain), HistGB 0.5 MB.
# - T: the unsupervised spatial score ranks first (0.135), then the neighbour features z_med6, krig_1h,
#   z_krig and z_far (0.06–0.08 each). RH: the kriging features lead (krig_1h 0.116, z_krig 0.093), then the
#   physics and spatial family scores and the disc scan. The trees combine the sensitive kriging residual
#   with the robust 6-NN median, which tells "this station is off" from "a neighbour is off and leaks into my
#   kriging residual" (section 10 shows how strong that leak is).
# - Rain: rain_1h_ratio (the station's last-hour rain against its neighbours'), wet, s_physics and nb_wet
#   lead. Rain attacks are recognised by disagreement with the neighbours' rain.

# %% [markdown]
# ## 7 · Calibration: from scores to p-values
#
# **What.** Every detector (unsupervised, Extra Trees, HistGB, Isolation Forest) scores the 13 nominal
# calibration blocks (every 2nd step). A new score *s* gets the empirical p-value
# `(1 + #{calibration ≥ s}) / (n + 1)` from one of three tails:
#
# - **pooled**: all 13 calibration blocks;
# - **seasonal**: the calibration blocks of the same season (DJF, MAM, JJA, SON);
# - **rolling**: the nominal scores of the 28 days before the block being scored. Every 14-day block's
#   nominal scores go into a score bank (`data/processed/detection/bank/`), and each block is calibrated
#   on the two blocks before it, as an operator would recalibrate every two weeks on data already cleared.
#
# **Why.** A p-value has the same meaning for every model and variable ("this score is rarer than all
# but a share p of clean data"), so one threshold α controls false alarms directly. The seasonal variant
# exists because the EDA showed seasonal changes in noise and rain. The rolling variant follows slow
# sensor drift: the RH difference between WegenerNet and the independent GeoSphere stations moved by
# +1.2 % from 2022 to 2023 (section 8), so tails from older data turn drift into false alarms. RH is
# required to use rolling tails; T and rain choose on validation.

# %%
run("calibration")
cnt = pd.Series(read_json(REPORTS / "calibration_counts.json"))
parts = cnt.index.str.split("|")
cal = pd.DataFrame({"model": [p[0] for p in parts], "variable": [SHORT[int(p[1][1:])] for p in parts],
                    "group": [p[2] for p in parts], "scores": cnt.values})
tabc = cal[cal.model == "extra_trees"].pivot(index="variable", columns="group", values="scores")[["pooled", *SEASONS]]
display(tabc)
print("smallest attainable p-value, pooled:", {v: f"{1 / (n + 1):.1e}" for v, n in tabc.pooled.items()})
print("smallest attainable p-value, smallest season:", {v: f"{1 / (n + 1):.1e}" for v, n in tabc[list(SEASONS)].min(axis=1).items()})

bank = sorted((WORK / "bank").glob("*.npz"))
rol = stages.rolling_for(ep.key, CFG)
rc = pd.Series(rol.counts())
rc = rc[rc.index.str.startswith("extra_trees") | rc.index.str.startswith("hist_gb")]
print(f"score bank: {len(bank)} blocks, {bank[0].stem} … {bank[-1].stem}")
print(f"rolling tails for {ep.key}: scores per detector and variable")
display(rc.rename("scores").to_frame().T)

# %% [markdown]
# **Observations**
#
# - 3.70 million nominal scores per variable (13 blocks, every second step, 155 stations), 0.85–1.02 million
#   per season.
# - The smallest possible p-value is 2.7e-7 pooled and 1.2e-6 in the smallest season, so every α of the grid
#   can be reached; α = 1e-6 with seasonal calibration sits at the resolution limit.
# - The calibration blocks never contain attacks, so a p-value answers "how rare is this score on clean data
#   from the same season?".

# %% [markdown]
# ## 8 · The network check: an external reference for network-wide bias
#
# **What.** A network-wide bias shifts all 155 stations together. Every reference built from WegenerNet
# itself (kriging, neighbour medians, far reference, area median) moves with it. `core/detection/network_check.py`
# therefore compares the network with 5 stations of a different operator, GeoSphere Austria (Feldbach and
# Bad Gleichenberg inside the area, Fürstenfeld, Gleisdorf and Bad Radkersburg within 30 km; 10-min data,
# `scripts/fetch_geosphere.py`). Per variable (T, RH):
#
# - the median of all WegenerNet stations is predicted from the GeoSphere values, their 1-h changes and
#   calendar terms (least squares on 2022);
# - the residual minus its median over the 28 days before the block (slow drift) is averaged over 1 h,
#   6 h and 24 h and divided by its 2022 standard deviation; the score is the largest of the three;
# - an alarm (score ≥ threshold) flags **every** station of that variable.
#
# The threshold is the smallest with at most 0.01 false alarms per day on the nominal 2023 data
# (calibration and validation blocks, no attacked data). Because one alarm is a false episode on all 155
# streams, its false-alarm rate is subtracted from that variable's stream budget in section 9.
#
# **Why.** An attacker who controls the WegenerNet feed cannot shift another operator's stations.

# %%
run("validation")
net = ref.network
display(pd.DataFrame({SHORT[v]: {"2022 rows": r["rows"], "residual sd": r["residual_sd"],
                                 **{f"sd of {k}-min mean": x for k, x in r["window_sd"].items()}}
                      for v, r in net.report.items()}).T)
thr = pd.read_csv(REPORTS / "network_thresholds.csv")
display(thr.pivot(index="threshold", columns="variable", values="false_alarms_per_day")[["T", "RH"]])
print("chosen:", read_json(REPORTS / "selection.json")["network_check"])

# %%
found = []
for b, _, _ in episode_plan("validation", CFG):
    key = f"validation-{b:02d}"
    for e in read_json(WORK / "validation" / f"{key}_events.json"):
        if e["family"] == "network_bias":
            found.append((key, e))
nthr = {v: read_json(REPORTS / "selection.json")["network_check"][SHORT[v]]["threshold"] for v in (0, 1)}
show_nb = [next(x for x in found if x[1]["variables"] == [v]) for v in (0, 1)]
fig, axes = plt.subplots(1, 2, figsize=(12, 3.4))
for ax, (key, e) in zip(axes, show_nb):
    v = e["variables"][0]
    with np.load(WORK / "validation" / f"{key}.npz") as d:
        nom, att = d["nominal|network"][:, v], d["attacked|network"][:, v]
    a, b = e["start"], e["end"]
    lo, hi = max(warm, a - 288), min(len(nom), b + 288)
    h = (np.arange(lo, hi) - a) * CFG["step_minutes"] / 60
    ax.plot(h, nom[lo:hi], color=MUTED, lw=1.2, label="nominal replay")
    ax.plot(h, att[lo:hi], color=P[0], lw=1.2, label="attacked replay")
    ax.axvspan(0, (b - a) * CFG["step_minutes"] / 60, color=P[0], alpha=0.07, lw=0)
    ax.axhline(nthr[v], color=INK2, ls="--", lw=1)
    ax.set_title(f"{key}: network bias {e['amplitude']:+g} {UNIT[v]} on {SHORT[v]}, "
                 f"{e['duration_minutes'] / 60:g} h", fontsize=9)
    ax.set_xlabel("hours from onset")
    ax.set_ylabel("network score")
axes[0].legend(loc="upper left")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - The 2022 fit leaves a residual of 0.47 °C (T) and 2.4 % (RH). Averaging over 24 h only halves it
#   (0.24 °C, 1.3 %): the residual is autocorrelated, so a long window gains less than independent noise
#   would.
# - False alarms per day on nominal 2023 fall from 0.16–0.17 at a threshold of 3 to 0.009 (T) and 0.006 (RH)
#   at the chosen 5.5 and 5.0: about 3 and 2 false alarms per year. Each one counts on all 155 streams, so the
#   stream budgets in section 9 drop from 0.05 to 0.041 (T) and 0.044 (RH).
# - Left: −2 °C on every T station for 6 h raises the score from about 1.4 to 3.7 on average (peak 5.3),
#   just under the threshold. Right: +2.5 % RH for 24 h in January barely moves it, because most stations
#   are saturated and clipping at 100 % removes most of the bias.
# - The check sees large network-wide shifts and is blind to small ones; section 12 measures where the limit
#   lies.

# %% [markdown]
# ## 9 · Validation and choice of the decision rule
#
# **What.** Each of the 13 validation blocks is scored twice: **nominal** (real data) to count false alarms,
# and **attacked** (17 events injected) to count detections. For each variable every combination is tried:
#
# - model: unsupervised · Isolation Forest · HistGB · Extra Trees
# - calibration: pooled · seasonal · rolling (RH: rolling only)
# - confirmation: **direct** (p ≤ α) · **hybrid** (p ≤ α/10 alarms at once, otherwise p ≤ α at 2 of the last 3 steps)
# - α from 1e-6 to 1e-2
#
# A combination is **feasible** if its nominal false-alarm rate, plus that of the network check (section 8),
# is at most **0.05 false episodes per stream-day** (a false episode = the start of a run of consecutive
# false alerts on one station-variable) and it scores ≥ 95 % of eligible points. Among feasible ones the
# highest point-level F1 wins. Union rules (tree OR the unsupervised detector at a strict α_u of 1e-6 or
# 1e-5) are scored too, as a reference, but are not eligible: on validation they cost more precision than
# they add recall (the table below shows it).
#
# **Why.** Choosing on validation (never on test) under an explicit false-alarm budget is what a deployment
# needs: the budget fixes the operator load (0.05 × 465 streams ≈ 23 false episodes per day network-wide),
# then detection is maximised. The 2-of-3 rule removes isolated blips; the α/10 bypass keeps 5-min spikes.

# %%
run("validation")
run("select")
board = report_csv("validation_leaderboard.csv")
sel = read_json(REPORTS / "selection.json")
print(sel["rule"])
pick = pd.DataFrame(sel["selected"]).T
pick = pick.join(pd.DataFrame(pick.pop("validation_stations_only").to_dict()).T.add_suffix(" (stations)"))
pick = pick.drop(columns=["best_f1_under_constraints", "unsup_alpha"])
pick["alpha"] = pick.alpha.map(lambda a: f"{a:g}")
display(pick)
rows = []
for v in SHORT:
    for label, b in sel["baselines"][v].items():
        rows.append({"variable": v, "detector": label, **{k: b[k] for k in ("mode", "confirmation", "alpha", "unsup_alpha",
                                                                       "f1", "precision", "recall",
                                                                       "false_episodes_per_stream_day")}})
display(pd.DataFrame(rows).set_index(["variable", "detector"]))

# %%
board["detector"] = np.where(board.unsup_alpha.notna(), board.model + "+unsup", board.model)
budget = CFG["selection"]["false_episode_budget_per_stream_day"]
fig, axes = plt.subplots(1, 3, figsize=(12, 3.8), sharey=True)
for ax, v in zip(axes, SHORT):
    g = board[(board.variable == v) & (board.coverage >= CFG["selection"]["min_coverage"])]
    for det in ["unsupervised", "isolation", "hist_gb", "extra_trees", "extra_trees+unsup"]:
        h = g[g.detector == det].sort_values("false_episodes_per_stream_day")
        if h.empty:
            continue
        x = h.false_episodes_per_stream_day.clip(lower=1e-3).to_numpy()
        y = np.maximum.accumulate(h.f1.fillna(0).to_numpy())
        ax.step(x, y, where="post", color=MODEL_COLOR[det], label=MODEL_LABEL[det])
    sb = sel["selected"][v]["stream_budget"]
    ax.axvline(sb, color=INK2, ls="--", lw=1)
    ax.text(sb * 1.08, 0.02, f"budget {sb:.3f}", color=INK2, fontsize=8)
    ax.set_xscale("log")
    ax.set_xlabel("false episodes per stream-day (nominal replay)")
    ax.set_title(f"{v}: best F1 reachable at each false-alarm rate", fontsize=9)
axes[0].set_ylabel("point F1 (attacked replay)")
axes[0].legend(loc="upper left")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - **T:** Extra Trees, seasonal calibration, direct alarms at α = 3e-4. Station detector alone: F1 0.331,
#   precision 0.80, recall 0.21, 0.037 false episodes per stream-day (budget 0.041 after the network check).
# - **RH:** HistGB, rolling calibration (required for RH), hybrid rule at α = 1e-3: F1 0.326, precision 0.82,
#   recall 0.20, 0.042 false episodes per stream-day (budget 0.044). It is also the best RH rule of any
#   calibration, so requiring rolling calibration costs nothing.
# - **Rain:** HistGB, seasonal calibration, hybrid rule at α = 1e-5: F1 0.942, precision 0.963, recall 0.923,
#   0.002 false episodes per stream-day. Extra Trees is close (0.932).
# - **Union with the unsupervised detector** (not eligible in this selection): at α_u = 1e-6 it changes T by
#   +0.001 F1, RH by −0.001 and costs rain 0.032.
# - **Unsupervised detector alone:** F1 0.29 (T), 0.28 (RH), 0.52 (rain). It raises few false episodes
#   (0.0002–0.043 per stream-day) but its precision on attacked replays is low (0.40–0.57).
# - **Isolation Forest is unusable:** F1 0.007–0.05. It judges each feature row on its own and cannot tell an
#   attacked value from rare but real weather.
# - **The budget limits recall, not the model.** Allowing 0.1 false episodes per stream-day would raise the
#   best F1 from 0.332 to 0.358 (T) and from 0.326 to 0.337 (RH). Rain is flat at 0.942 from 0.002 on: rain
#   attacks are almost separable.

# %% [markdown]
# ## 10 · Validation results of the chosen rule
#
# **What.** The selected per-variable rule, and each baseline at its own best feasible setting, evaluated on
# the 13 validation blocks: point metrics per variable, false episodes per stream-day, and per attack
# family the event recall (an event counts as found if any of its changed points alerts while it runs),
# point recall and median delay (precision is only meaningful per variable: false alarms cannot be assigned
# to one family). `all_except_network_bias` repeats the totals without the network-wide events, because one
# such event changes 155 stations at once and holds most attacked points.
#
# **Why.** Point F1 summarises, but the family table shows *what* is caught and what is not, which is
# what the evasion part of the challenge probes.

# %%
run("validation_report")
bv = report_csv("validation_by_variable.csv")
bf = report_csv("validation_by_family.csv")
cols = ["f1", "precision", "recall", "false_episodes_per_stream_day"]
display(bv.set_index(["variable", "policy"])[cols].sort_index())
fam = bf[bf.policy == "selected"].set_index("family")[["events", "event_recall", "point_recall",
                                                       "median_delay_minutes", "changed_points"]]
unsup_fam = bf[bf.policy == "unsupervised"].set_index("family")[["event_recall", "point_recall"]]
display(fam.join(unsup_fam.add_prefix("unsupervised ")).sort_values("event_recall"))

# %%
f = fam.sort_values("event_recall")
fig, ax = plt.subplots(figsize=(7.5, 5))
y = np.arange(len(f))
ax.barh(y, f.event_recall, color=P[0], height=0.6, label="event recall (found at least once)")
ax.scatter(f.point_recall, y, color=P[1], s=36, zorder=3, label="point recall (share of attacked points)")
ax.set_yticks(y, f.index)
ax.set_xlim(0, 1.02)
ax.set_xlabel("recall on validation (selected rule)")
ax.grid(axis="y", visible=False)
ax.legend(loc="upper center", bbox_to_anchor=(0.45, -0.12), ncol=2)
ax.set_title("What the selected rule finds, by attack family")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Anatomy of one detection.** The same validation episode as in section 5: values of one attacked
# station, and the p-value of the selected rule for that station (higher = more surprising). Alerts are
# the steps where the rule fires.

# %%
tails = stages.load_tails()
d = np.load(WORK / "validation" / f"{ep.key}.npz")
events = read_json(WORK / "validation" / f"{ep.key}_events.json")
pv = stages.p_values_for({m: d[f"attacked|{m}"] for m in MODELS}, tails, season_of(d["months"].astype(int)),
                        rolling=stages.rolling_for(ep.key, CFG))
fig, axes = plt.subplots(2, 3, figsize=(12, 5), sharex="col", gridspec_kw={"height_ratios": [1.2, 1]})
for col, fam_name in enumerate(["offset", "drift", "multi_offset"]):
    e = next((e for e in events if e["family"] == fam_name), None)
    if e is None:
        continue
    v, s = e["variables"][0], e["sites"][len(e["sites"]) // 2]
    pol = sel["selected"][SHORT[v]]
    pvv = {k: a[..., v] for k, a in pv.items()}
    alert = decision.alerts(pol, pvv, d["attacked|network"][:, v])[:, s]
    p = decision.combined_p(pol, pvv)[:, s]
    a, b = e["start"], e["end"]
    lo, hi = max(warm, a - 72), min(len(ep.starts), min(b, a + 576) + 72)
    h = (np.arange(lo, hi) - a) * CFG["step_minutes"] / 60
    ax = axes[0, col]
    ax.plot(h, ep.values[lo:hi, s, v], color=MUTED, lw=1.3, label="nominal")
    ax.plot(h, inj.observed[lo:hi, s, v], color=P[0], lw=1.3, label="observed")
    ax.axvspan(0, (b - a) * CFG["step_minutes"] / 60, color=P[0], alpha=0.07, lw=0)
    ax.set_title(f"{fam_name} ({SHORT[v]}, size {e['amplitude']:g})", fontsize=9)
    ax.set_ylabel(f"{SHORT[v]} ({UNIT[v]})")
    ax = axes[1, col]
    ax.plot(h, -np.log10(np.clip(p[lo:hi], 1e-9, 1)), color=P[0], lw=1.1)
    ax.axhline(-np.log10(pol["alpha"]), color=INK2, ls="--", lw=1)
    ax.text(h[0], -np.log10(pol["alpha"]) + 0.15, f"α = {pol['alpha']:g}", color=INK2, fontsize=8)
    hit = np.flatnonzero(alert[lo:hi])
    ax.scatter(h[hit], np.full(len(hit), 0.2), marker="|", s=60, color=ALERT, label="alert")
    ax.set_ylabel("−log10 p")
    ax.set_xlabel("hours from onset")
axes[0, 0].legend(loc="best")
axes[1, 0].legend(loc="upper left")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Where do the false alarms on attacked replays come from?** The false-alarm budget is measured on the
# *nominal* replays. On attacked replays, alerts on unchanged values also lower precision. The function
# below assigns each such alert to one cause (first match wins), for the selected rule and the unsupervised
# baseline, and checks whether the network-bias "detections" are more than chance.

# %%


def false_alarm_sources(policies, after_steps=288, ring_m=3000):
    """Attacked validation replays: where do alerts on UNCHANGED values fall?

    Categories, first match wins:
      network check alarm                - the network check flagged every station of the variable
      attacked station, value unchanged  - inside an attack on this variable but the value did not
                                            change (RH clipped at 100 %, dry steps of a rain attack)
      attacked station, <= 24 h after    - windowed features still remember the attack
      station <= 3 km from an attack     - kriging and neighbour features see the attack
      attack on the other variable       - same station or <= 3 km, attack on T/RH seen through the
                                            T/RH coupling or rain context features
      elsewhere                          - nothing attacked nearby (background false alarms)
    """
    rows, nb_rows = [], []
    need = {p["model"] for pol in policies.values() for p in pol.values()} | {"unsupervised"}
    for b, _, _ in episode_plan("validation", CFG):
        key = f"validation-{b:02d}"
        d = np.load(WORK / "validation" / f"{key}.npz")
        evs = read_json(WORK / "validation" / f"{key}_events.json")
        st = season_of(d["months"].astype(int))
        rol = stages.rolling_for(key, CFG)
        pa = stages.p_values_for({m: d[f"attacked|{m}"] for m in need}, tails, st, rolling=rol)
        pn = stages.p_values_for({m: d[f"nominal|{m}"] for m in need}, tails, st, rolling=rol)
        changed = d["changed"]
        T, S, _ = changed.shape
        zones = {}
        for v in range(3):
            own, after, near = (np.zeros((T, S), bool) for _ in range(3))
            for e in evs:
                if v not in e["variables"]:
                    continue
                sites = np.asarray(e["sites"])
                own[e["start"]:e["end"], sites] = True
                after[e["end"]:e["end"] + after_steps, sites] = True
                near[e["start"]:e["end"] + after_steps, (ref.dist[sites] <= ring_m).any(axis=0)] = True
            zones[v] = (own, after, near)
        for label, pol in policies.items():
            for v in range(3):
                pol_v = pol[SHORT[v]]
                net_a = d["attacked|network"][:, v]
                al = decision.alerts(pol_v, {k: a[..., v] for k, a in pa.items()}, net_a) & d["attacked|eligible"][..., v]
                fp = al & ~changed[..., v]
                thr = pol_v.get("network_threshold")
                netal = np.zeros((T, S), bool)
                if thr is not None:
                    netal[:] = (np.isfinite(net_a) & (net_a >= thr))[:, None]
                c0 = fp & netal
                fp_st = fp & ~netal
                own, after, near = zones[v]
                other = np.zeros((T, S), bool)
                for w in range(3):
                    if w != v:
                        other |= zones[w][2] | zones[w][0]
                c1 = fp_st & own
                c2 = fp_st & after & ~own
                c3 = fp_st & near & ~own & ~after
                c4 = fp_st & other & ~(own | after | near)
                c5 = fp_st & ~(own | after | near | other)
                rows.append({"detector": label, "variable": SHORT[v], "false alerts": int(fp.sum()),
                             "network check alarm": int(c0.sum()),
                             "attacked station, value unchanged": int(c1.sum()),
                             "attacked station, <= 24 h after": int(c2.sum()),
                             "station <= 3 km from an attack": int(c3.sum()),
                             "attack on the other variable": int(c4.sum()),
                             "elsewhere": int(c5.sum())})
                if label == "selected":
                    aln = decision.alerts(pol_v, {k: a[..., v] for k, a in pn.items()}, d["nominal|network"][:, v]) \
                        & d["nominal|eligible"][..., v]
                    for e in evs:
                        if e["family"] == "network_bias" and v in e["variables"]:
                            w = slice(e["start"], e["end"])
                            nb_rows.append({"episode": key, "variable": SHORT[v], "hours": (e["end"] - e["start"]) / 12,
                                            "size": e["amplitude"],
                                            "found (attacked replay)": bool((al[w] & changed[w, :, v]).any()),
                                            "an alert in the same window of the NOMINAL replay": bool(aln[w].any()),
                                            "share of attacked points found": float((al[w] & changed[w, :, v]).sum()
                                                                                    / max(1, changed[w, :, v].sum()))})
    return pd.DataFrame(rows), pd.DataFrame(nb_rows)


policies = {"selected": sel["selected"],
            "unsupervised": {v: sel["baselines"][v]["unsupervised"] for v in SHORT}}
fa, nb = false_alarm_sources(policies)
g = fa.groupby(["detector", "variable"]).sum(numeric_only=True)
display(g)
display((g.div(g["false alerts"], axis=0).drop(columns="false alerts") * 100).round(1).add_suffix(" (%)"))
display(nb)

# %% [markdown]
# **One impossible value, everywhere?** Kriging is linear: every station's prediction uses every other
# station with a small weight, which is why robust kriging (section 4) leaves impossible values out of the
# other stations' predictions. The check below counts RH false alerts of the station detectors at stations
# more than 3 km from the `invalid_range` attack (RH + 110 %), during that attack (+ 24 h) and at all other
# times.

# %%
rows = []
for label, pol in (("unsupervised", sel["baselines"]["RH"]["unsupervised"]), ("selected", sel["selected"]["RH"])):
    n_in = n_out = t_in = t_out = 0
    for b, _, _ in episode_plan("validation", CFG):
        key = f"validation-{b:02d}"
        d = np.load(WORK / "validation" / f"{key}.npz")
        evs = read_json(WORK / "validation" / f"{key}_events.json")
        pa = stages.p_values_for({m: d[f"attacked|{m}"] for m in {"unsupervised", pol["model"]}}, tails,
                                 season_of(d["months"].astype(int)), rolling=stages.rolling_for(key, CFG))
        st_pol = {k: x for k, x in pol.items() if k != "network_threshold"}     # station detector only
        fp = decision.alerts(st_pol, {k: a[..., 1] for k, a in pa.items()}) & d["attacked|eligible"][..., 1] & ~d["changed"][..., 1]
        win = np.zeros(len(fp), bool)
        far = np.ones(fp.shape[1], bool)
        for e in evs:
            if e["family"] == "invalid_range":
                win[e["start"]:e["end"] + 288] = True
                far &= ~(ref.dist[np.asarray(e["sites"])] <= 3000).any(axis=0)
        n_in, n_out = n_in + fp[win][:, far].sum(), n_out + fp[~win][:, far].sum()
        t_in, t_out = t_in + win.sum(), t_out + (~win).sum()
    rows.append({"detector": label, "during invalid_range (+24 h)": n_in / t_in, "rest of the time": n_out / t_out,
                 "ratio": (n_in / t_in) / (n_out / t_out)})
display(pd.DataFrame(rows).set_index("detector").rename_axis("RH false alerts per 5-min step, stations > 3 km away"))

# %% [markdown]
# **Observations**
#
# - **Overall** (all variables, selected rule with the network check): F1 0.576, precision 0.781, recall
#   0.457, 0.035 false episodes per stream-day, about 16 false episodes per day for the 465 streams.
#   Without the network check: F1 0.340, recall 0.214.
# - **Network bias** holds 75 % of all attacked points (285,532 of 378,168). The selected rule finds 40 % of
#   them, against 7.9 % without the network check. 8 of the 13 network-bias windows get an alert, but in 6 of
#   those the nominal replay alerts in the same window too, so event recall says little here; the point
#   recall carries the result: the 48-h −10 % RH event is 98 % found, the 6-h +10 % RH event 38 %, the 48-h
#   +10 % RH event 25 %, and the small biases nothing.
# - **Without network bias** the station detector alone scores F1 0.693 (precision 0.77, recall 0.63). The
#   selected rule shows a lower precision on that subset (0.55) only because the network check's alerts during
#   network-bias attacks stay counted as false while their hits are removed.
# - **Found well** (event recall ≥ 0.9, point recall ≥ 0.65): stuck, offset, noise, invalid_range, gain,
#   cycle_shaped, intermittent_offset, rain_inject. Offsets and noise are flagged from the first step (median
#   delay 0); stuck values after a median 20 min, once the value has visibly stopped moving.
# - **Patches** (multi_offset): all 11 events are found, 57 % of their points; the unsupervised detector alone
#   finds 66 %.
# - **Slow attacks are found late:** median delay 175 min for flatline (point recall 0.34), 110 min for the
#   replay, 80 min for drift. Spikes are flagged in the same step when found (64 % of events).
# - **Rain:** scale and suppress events are found in 69 % and 77 % of cases (point recall 0.81 and 0.80),
#   within 10–13 min.
# - **Anatomy** (validation-01): the −0.5 °C offset on T is flagged from the first step to the last. The
#   −1 °C drift over 1 h crosses α only after 45 min (its last 15 minutes). The −4 °C patch on 5 stations
#   alarms at once, on 68 % of its points.
# - **False alerts on attacked replays.** RH: 72 % are network-check alarms. T: 45 % are background alarms
#   with nothing attacked nearby, 19 % fall on stations within 3 km of an attack, 17 % are network-check
#   alarms and 10 % fall on the attacked station within 24 h after the attack. For the unsupervised detector
#   52–63 % come from stations near an attack: it cannot separate the culprit from its neighbours.
# - **One impossible value.** While one station reports RH + 110 %, RH false alerts at stations more than
#   3 km away rise 2.1 times for the unsupervised detector (1.6 vs 0.78 per 5-min step) and 3.7 times for the
#   selected rule, from a much lower base (0.55 vs 0.15). Robust kriging keeps the impossible value out of
#   the other stations' predictions; what remains comes through the disc scan and the 6-NN median.

# %% [markdown]
# ## 11 · Leave-one-family-out (LOFO)
#
# **What.** For each attack family: remove its rows from the training set, refit a smaller Extra Trees
# (100 trees), recalibrate it on the same nominal calibration rows, and measure how much of that family
# it still finds on validation. Points are judged one by one at the Extra Trees operating point
# (p ≤ α, no 2-of-3 rule). The last column adds the strict unsupervised detector (α_u = 1e-5), as a
# union rule would.
#
# **Why.** The challenge's held-out attack is by definition not in our training set. LOFO measures how
# much detection depends on having seen the attack type, and whether the unsupervised safety net
# recovers what the trees miss.

# %%
run("lofo")
lofo = pd.read_csv(REPORTS / "lofo.csv")
lofo["drop"] = lofo.point_recall_trained - lofo.point_recall_left_out
display(lofo.set_index(["variable", "family"])[["events", "point_recall_trained", "point_recall_left_out",
                                                 "point_recall_unsupervised", "point_recall_left_out_or_unsupervised",
                                                 "event_recall_trained", "event_recall_left_out",
                                                 "event_recall_left_out_or_unsupervised", "drop"]])
print(f"mean point-recall drop when the family is unseen: {lofo['drop'].mean():.3f}; "
      f"with the unsupervised safety net: {(lofo.point_recall_trained - lofo.point_recall_left_out_or_unsupervised).mean():.3f}")

# %%
L = lofo.sort_values(["variable", "point_recall_trained"]).reset_index(drop=True)
fig, ax = plt.subplots(figsize=(8, 0.26 * len(L) + 1.2))
y = np.arange(len(L))
ax.hlines(y, L[["point_recall_left_out", "point_recall_trained"]].min(axis=1),
          L[["point_recall_left_out", "point_recall_trained"]].max(axis=1), color=GRID, lw=3)
ax.scatter(L.point_recall_trained, y, color=P[0], s=34, zorder=3, label="family seen in training")
ax.scatter(L.point_recall_left_out, y, color=P[1], s=34, zorder=3, label="family left out")
ax.scatter(L.point_recall_left_out_or_unsupervised, y, color=P[2], s=34, marker="D", zorder=3,
           label="left out, OR unsupervised")
ax.set_yticks(y, L.variable + " · " + L.family)
ax.set_xlim(-0.02, 1.02)
ax.set_xlabel("point recall on validation")
ax.grid(axis="y", visible=False)
ax.legend(loc="upper center", bbox_to_anchor=(0.4, -0.06), ncol=3)
ax.set_title("Leave-one-family-out: recall with and without the family in training")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - With one family left out of training, the trees keep most of their recall on families that share
#   evidence with others: T offset 0.84 → 0.83, drift 0.71 → 0.70, gain 0.73 → 0.72, stuck 0.98 → 0.94;
#   RH offset 0.99 → 0.97, stuck 0.99 → 0.97. Averaged over the 29 cells, point recall drops by 0.14.
# - Families with a signature of their own collapse: noise (T 0.99 → 0.48, RH 0.84 → 0.36), patches
#   (T 0.47 → 0.25, RH 0.53 → 0.30) and all three rain attacks (scale 0.78 → 0.09, suppress 0.75 → 0.27,
#   inject 0.97 → 0.12). The rain models only know what they were shown.
# - The unsupervised detector recovers rain (inject 0.12 → 0.94, scale 0.09 → 0.79, suppress 0.27 → 0.52)
#   and part of the patches (T 0.25 → 0.37), and lifts T cycle_shaped above the fully trained model
#   (0.69 → 0.84, trained 0.71). With it the average drop is 0.06 instead of 0.14.
# - It does not recover noise (T 0.48 → 0.49): the unsupervised noise component is weak at 5 min (0.14 recall
#   on its own).
# - So a union rule would trade validation precision (section 9) for robustness to attack types nobody
#   trained on. The selected rule has no union; it catches an unseen attack only if it resembles a trained
#   family.
# - Caveats: points are judged one by one without the 2-of-3 rule; cells have 3–13 events, so differences of
#   about ±0.1 are within noise.

# %% [markdown]
# ## 12 · Evasion sweeps: where attacks stop being detectable
#
# **What.** One attack type and one size at a time: 12 well-separated 6-h events (spikes: one step) are
# injected into a validation episode and scored with the frozen selected rule. The **chance rate** is the
# same measurement on the unattacked replay (the same windows and stations): it is what an unrelated
# false alarm would "detect". Detection only means something above it.
#
# **Why.** An attacker who knows the detector will choose the largest attack that stays hidden. These
# curves show that boundary per attack type, which is what the evasion score of the challenge tests.

# %%
run("evasion")
eva = pd.read_csv(REPORTS / "evasion.csv")
display(eva.set_index(["attack", "amplitude"])[["variable", "events", "stations_per_event", "event_recall",
                                                 "chance_event_rate", "point_recall", "chance_point_rate",
                                                 "median_delay_minutes"]])

# %%
kinds = list(dict.fromkeys(eva.attack))
fig, axes = plt.subplots(2, 4, figsize=(12.5, 5.6))
for ax, k in zip(axes.ravel(), kinds):
    g = eva[eva.attack == k].sort_values("amplitude")
    ax.plot(g.amplitude, g.event_recall, "-o", color=P[0], label="event recall")
    ax.plot(g.amplitude, g.point_recall, "-o", color=P[1], label="point recall")
    ax.plot(g.amplitude, g.chance_event_rate, "--", color=MUTED, lw=1.2, label="event chance rate")
    ax.set_ylim(-0.03, 1.03)
    ax.set_title(k, fontsize=9)
    ax.set_xlabel(f"size ({'%' if k == 'rh_offset' else '°C'})")
for ax in axes.ravel()[len(kinds):]:
    ax.set_visible(False)
axes[0, 0].legend(loc="lower right")
fig.suptitle("Evasion sweeps: detection vs attack size (selected rule, validation data)", x=0.01, ha="left",
             fontweight="bold")
plt.tight_layout()
plt.show()

# %% [markdown]
# **Observations**
#
# - **Single-station T offset (6 h):** 42 % of events found at 0.25 °C, 50 % at 0.5 °C, 75 % at 0.75 °C,
#   83 % at 1 °C, all from 1.5 °C (99 % of points). The chance rate is 0, so even small offsets are sometimes
#   seen, but below 0.5 °C most of their points pass (point recall 0.10–0.35).
# - **Drift** to a final 0.5 °C over 6 h: 45 % of events, found late (median 290 min); from 2 °C all events,
#   after 50–90 min.
# - **Spikes:** 8 % at 0.5 °C, 75 % at 1 °C, 92 % at 1.5–2 °C, all from 3 °C; found in the same step.
# - **Patches:** a 3-km patch (≈ 10 stations) is found in 82 % of cases at 1 °C and always from 1.5 °C;
#   a 6-km patch (≈ 33 stations) from 1 °C. Below 1 °C they are found in 45–75 % of cases against a chance
#   rate of 9–17 %. Point recall stays lower (at most 0.82 for 3 km and 0.69 for 6 km): the alarm fires
#   first at the patch edge.
# - **Network bias:** event recall stays at the chance rate up to 1 °C. At 2 °C every event is found (chance
#   0.55) and 23 % of the points.
# - **RH offsets:** 50 % of events at 2 %, 60 % at 4 %, 89 % at 6 %, 70–92 % from 8 % on. The curve is not
#   monotonic because large offsets are clipped at saturation (+15 % on a station at 95 % changes it by only
#   5 %), and each cell has only 9–12 events (about ±15 % sampling error).
# - **Where the selected rule is blind:** single-station T offsets below about 0.5 °C, spikes below 1 °C,
#   network-wide shifts of 1 °C or less, RH offsets below about 4 %. A careful attacker stays there; these
#   are the limits to state for the evasion part of the challenge.

# %% [markdown]
# ## 13 · Freeze, live scorer, and the 2024 test (run once)
#
# **What.**
# 1. **Freeze**: the reference, models, calibration tails, selection and code are hashed into
#    `reports/detection/frozen_manifest.json`. The test stage refuses to run if any of them changed.
# 2. **Live scorer** (`core/detection/live.py`): what Layer 3 runs in deployment. It receives one snapshot every
#    5 min (155 stations × T, RH, rain + QGrid), keeps the last 300 snapshots (25 h), computes the features
#    of the newest row with the same code as the batch pipeline, applies the frozen rule, and hands an
#    explanation to Layer 4. It loads only the detectors of the selected rule and keeps the upper 1 % of
#    each calibration tail with its full count: p-values above 1 % become a lower bound, every decision
#    with α ≤ 1 % is unchanged. Checked against batch scoring on an attacked validation episode.
# 3. **Test**: 26 episodes of 2024 with the *test* attack amplitudes and new seeds, nominal and attacked
#    replays, scored once with the frozen rule.
#
# **Why.** The test year was not used for any choice, so these are the numbers to report. Latency and
# memory are part of the prototype score. Protocol: 2024 appears in the data exploration (notebooks 01–02),
# but no stage before `test` reads it, and the rule was frozen before the test ran.

# %%
run("freeze")
man = read_json(REPORTS / "frozen_manifest.json")
print(f"frozen {len(man['files'])} files at {man['frozen_at']}")
display(pd.Series(man["files"]).str[:16].rename("sha256 (first 16)").to_frame().head(8))

# %%
run("live")
lr = read_json(REPORTS / "live_report.json")
live_tab = {k: lr[k] for k in ("episode", "pushed_snapshots", "compared_snapshots", "buffer_snapshots",
                                "alerts_identical", "latency_ms_p50", "latency_ms_p95", "latency_ms_max")}
live_tab["max_abs_feature_difference"] = f"{lr['max_abs_feature_difference']:.1e}"
display(pd.Series(live_tab).to_frame("live scorer"))
print("largest live-vs-batch differences by feature:", lr["largest_differences_by_feature"])
print("Layer 4 hand-off for the first live alert:")
print(json.dumps(lr["layer4_example"], indent=2, default=str))

# %% [markdown]
# **Memory of the deployed scorer.** The test stage only knows the peak of the process that ran every stage.
# `scripts/detector_reports.py memory` loads the live scorer alone in a fresh process, fills its 25-h buffer and
# scores 60 more snapshots.

# %%
mem_path = REPORTS / "live_memory.json"
if mem_path.exists():
    mem = read_json(mem_path)
    display(pd.Series({k: v for k, v in mem.items() if not isinstance(v, (dict, list))}).to_frame("live scorer"))
    print("model files (MiB):", mem["model_files_mib"])
else:
    print("run `python scripts/detector_reports.py memory` to measure the live scorer's memory")

# %%
run("test")
tv = report_csv("test_by_variable.csv")
tf = report_csv("test_by_family.csv")
res = read_json(REPORTS / "test_resources.json")
display(tv.set_index(["variable", "policy"])[cols].sort_index())
tfam = tf[tf.policy == "selected"].set_index("family")[["events", "event_recall", "point_recall",
                                                         "median_delay_minutes", "changed_points"]]
display(tfam.sort_values("event_recall"))
print(f"test wall time {res['wall_seconds'] / 60:.1f} min for 26 episodes × 2 replays; batch scoring "
      f"{res['batch_ms_per_snapshot_all_stations']:.1f} ms per 5-min snapshot (all stations); "
      f"peak memory of the pipeline process over all stages {res['peak_rss_mib']:.0f} MiB")
print("model files (MB):", {k: round(b / 1e6, 1) for k, b in res["model_bytes"].items()})

# %%
cmp = (bv[bv.policy == "selected"].set_index("variable")[cols].add_prefix("validation ")
       .join(tv[tv.policy == "selected"].set_index("variable")[cols].add_prefix("test ")))
display(cmp)
both = fam[["event_recall", "point_recall"]].add_prefix("val ").join(tfam[["event_recall", "point_recall",
                                                                           "median_delay_minutes"]].add_prefix("test "))
display(both.sort_values("test event_recall"))

# %% [markdown]
# **The same test under three scorings.** `scripts/detector_reports.py views` re-reads the saved test tables (nothing
# is re-scored): strict point F1 (used everywhere above), point-adjusted F1 (common in the anomaly-detection
# literature: one alert marks the whole attack as found, which inflates recall) and event-level recall with
# the nominal false-alarm rate.

# %%
mv_path = REPORTS / "test_metric_views.csv"
if mv_path.exists():
    display(pd.read_csv(mv_path))
else:
    print("run `python scripts/detector_reports.py views` after the test stage")

# %% [markdown]
# **Observations**
#
# - **Freeze:** 28 files (reference, 9 models, calibration tails, selection, config and the pipeline modules)
#   were hashed; the test stage checked them before running.
# - **Live = batch:** on 255 compared snapshots the alerts are identical; the largest feature difference is
#   7.6e-6 (float32 rounding in z_noise). One snapshot (155 stations × 3 variables) takes 0.51 s median,
#   0.52 s at the 95th percentile, 0.64 s at most: under 0.3 % of the 5-min interval. The Layer 4 hand-off shows
#   the evidence behind an alert (here spatial: disc scan 6.7, kriging residual 2.8).
# - **Memory** (fresh process): 0.78 GB after loading models, reference and tails, 1.3 GB at peak. Only the
#   upper 1 % of each calibration tail is kept (alerts only need p ≤ 0.01), 5 MB.
# - **2024 test, run once:** overall F1 0.513, precision 0.760, recall 0.387, 0.033 false episodes per
#   stream-day (validation 0.576 / 0.781 / 0.457 / 0.035). 86 % of the 437 attacks get an alert while they run.
# - **Network bias** holds 86 % of the attacked points (1.13 million); 33 % of them are found (validation 40 %).
#   Without the network check, 2.7 %.
# - **Without network bias** the station detector scores F1 0.777, precision 0.84, recall 0.72, above
#   validation (0.693): the detector carries over to a new year and to test amplitudes never trained on.
#   Rain: F1 0.919, precision 0.971 (validation 0.942 / 0.963).
# - **RH false alarms exceed the budget on 2024:** 0.064 false episodes per stream-day against 0.05
#   (validation 0.055). The station detector gives 0.041 and the network check 0.024 (8 false alarms in
#   338 days). T stays inside (0.034) and rain far inside (0.001).
# - **Per family on 2024:** rain_suppress and rain_scale are worse (event recall 0.54 / 0.65, point recall
#   0.60 / 0.44, against 0.80 / 0.81 on validation); drift is found later (median 260 min against 80), and
#   offsets drop to 0.83 event recall (the test sizes include ±0.75, near the evasion limit). Flatline is
#   found sooner (60 min against 175), and point recall improves for spike, noise, gain, multi_offset and
#   cycle_shaped.
# - **Counting:** point-adjusted F1 (any alert inside an attack counts the whole attack) is 0.858 against the
#   strict 0.513; it is shown only for comparison with the literature.

# %% [markdown]
# ## 14 · Conclusions and limitations
#
# **What works.** A supervised model per variable on causal 5-minute features, calibrated into p-values on
# clean data and frozen before the test, finds 86 % of the 2024 attacks while they run, with a median delay
# of 5 minutes and 0.033 false episodes per stream-day. Without network bias it reaches F1 0.78 on 2024,
# higher than on validation, with test sizes never trained on. Rain attacks are almost separable (F1 0.92).
# The independent GeoSphere reference raises network-bias recall from 3 % to 33 %. The live scorer gives
# the batch result exactly, at about 0.5 s per 5-minute tick for all 155 stations on a laptop CPU.
#
# **Limitations.**
#
# - **RH false alarms** are over budget on 2024 (0.064 against 0.05), more than a third of it from the network check.
#   Recalibrating on recent data (no retraining) is the first remedy.
# - **Small attacks pass:** single-station T offsets below about 0.5 °C, spikes below 1 °C, RH offsets below
#   about 4 %, and network-wide shifts of 1 °C or less (section 12).
# - **Unseen families:** without having seen a family, point recall drops by 0.14 on average and rain
#   detection collapses; the unsupervised scores would recover most of it, at a precision cost the
#   selection did not accept (section 11).
# - **Slow attacks** (drift, flatline, replay) are found, but late: medians of 1–5 hours.
# - **Synthetic attacks:** every attack is injected into real data by `core/detection/attacks.py`. Real attacks
#   may look different; `scripts/try_detector.py --replace-csv` scores any attack written as values.
# - **The test year was explored** in the data exploration notebooks (yearly statistics of 2022–2024). No stage before
#   `test` reads it, and the rule was frozen before the test ran.
