# %% [markdown]
# # 02 · EDA of the virtual stations
# WegenerNet BD, 5-min steps, 2022–2024. One station = one pixel every 1.5 km (stride 15); persistent QGrid patches masked.

# %% [markdown]
# ## Setup

# %%
import json, warnings
import numpy as np
import pandas as pd
import xarray as xr
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from scipy.spatial.distance import cdist
from scipy.stats import ks_2samp

from core.utils import ROOT, config
from adapters.wegenernet import load_range

warnings.filterwarnings("ignore")
pd.set_option("display.precision", 3)
pd.set_option("display.max_columns", 50)
plt.style.use("seaborn-v0_8-whitegrid")
plt.rcParams.update({"figure.dpi": 110, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.titlesize": 11, "axes.titleweight": "bold", "axes.titlelocation": "left",
                     "axes.labelsize": 9, "xtick.labelsize": 8, "ytick.labelsize": 8, "legend.frameon": False})

CFG = config("config/data.yaml")
MAN = json.loads((ROOT / CFG["cache"] / "manifest.json").read_text())
VARS = list(CFG["variables"])
SHORT = {"temperature_c": "T", "relative_humidity_pct": "RH", "precip_mm_5min": "Precip"}
LABEL = {"temperature_c": "T (°C)", "relative_humidity_pct": "RH (%)", "precip_mm_5min": "Precip (mm / 5 min)"}
iT, iRH, iP = 0, 1, 2
YEARS = [2022, 2023, 2024]
YC = dict(zip(YEARS, ["#4C72B0", "#DD8452", "#55A868"]))
SPLIT_C = {"train": "#4C72B0", "development": "#DD8452", "test": "#55A868"}
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

d = load_range("2022-01-01", "2025-01-01")
V, Q, S = d.values, d.flags, d.sites
t = pd.DatetimeIndex(d.starts)                     # interval start
year = t.year.to_numpy()
split = np.full(len(t), "", dtype=object)
for k, (lo, hi) in CFG["split"].items():
    split[(t >= lo) & (t < hi)] = k
XY = S[["easting_m", "northing_m"]].to_numpy()
y22 = year == 2022
print(f"{V.shape[0]:,} steps × {V.shape[1]} stations × {V.shape[2]} variables · {V.nbytes / 1e9:.2f} GB")

# %% [markdown]
# # 1 · What we have
# ## 1.1 · Archive and splits

# %%
rows = []
for k, (lo, hi) in CFG["split"].items():
    m = split == k
    rows.append({"split": k, "from": lo, "to (excl.)": hi,
                 "days": len(pd.date_range(lo, hi, freq="D", inclusive="left")),
                 "missing days": sum(lo <= x < hi for x in MAN["missing_days"]),
                 "5-min steps": int(m.sum()), "values": int(np.isfinite(V[m]).sum())})
display(pd.DataFrame(rows).set_index("split"))
pd.Series({"candidate stations": MAN["candidate_sites"], "kept stations": MAN["selected_sites"],
           "spacing (m)": MAN["spacing_m"], "missing days": ", ".join(MAN["missing_days"])}, name="").to_frame()

# %% [markdown]
# **Observations**
#
# - 2022 (train) is complete. All 15 missing day files are in 2023 (11) and 2024 (4).
# - "5-min steps" includes missing days, stored as NaN rows. Development (2023) is split by the detector into calibration and validation: alternating two-week blocks, so both cover every season.
# - Test has 105,407 steps, not 105,408. Splits are assigned by interval start, but day files are labelled by interval end, so each boundary is off by one step and the 2021-12-31 23:55 step falls in no split.
# - Train has no NaN; test has NaN only on its 4 missing days. Development has 11,780 NaN beyond its missing days: 10,695 from 23 corrupt timestamps on 2023-03-11 and 1,085 scattered.

# %% [markdown]
# ## 1.2 · Station map
# Grey = pixels masked in `01_raw_data_quality`. Colour = share of 2022 steps with QGrid = 0, worst of the three variables.

# %%
all_sites = pd.read_parquet(ROOT / CFG["cache"] / "selection.parquet")
mask = np.load(ROOT / "data/interim/clean_mask_2022.npy")
with xr.open_dataset(sorted(ROOT.glob(CFG["source_glob"]))[0]) as g:
    gx, gy = g.X.values, g.Y.values
kept, drop = all_sites[all_sites.selected], all_sites[~all_sites.selected]

fig, ax = plt.subplots(figsize=(10, 6.5))
ax.imshow(mask, origin="lower", extent=[gx[0], gx[-1], gy[0], gy[-1]], cmap="Greys_r", vmin=-1, vmax=1)
sc = ax.scatter(kept.easting_m, kept.northing_m, c=kept.clean_share_min, cmap="viridis", vmin=0, vmax=1,
                s=45, edgecolor="k", lw=.3, label=f"kept ({len(kept)})")
ax.scatter(drop.easting_m, drop.northing_m, marker="x", c="crimson", s=45, label=f"dropped ({len(drop)})")
fig.colorbar(sc, ax=ax, shrink=.8, label="clean share 2022")
ax.set_aspect("equal"); ax.legend(loc="lower left", frameon=True)
ax.set_xlabel("easting (m)"); ax.set_ylabel("northing (m)"); ax.set_title("Virtual stations")
plt.show()
all_sites.filter(like="clean_share").describe().T

# %% [markdown]
# **Observations**
#
# - 176 candidates (a 16 × 11 grid, 1.5 km apart) → 155 kept, 21 dropped. Rule: min over (T, RH, Precip) of the 2022 share with QGrid = 0 must be at least 0.5.
# - Every dropped station lies inside or on the edge of the grey patches masked independently in `01_raw_data_quality` (north-centre and east). The two methods agree.
# - Clean shares fall into separate groups: 13 at 0.00, 8 at 0.43–0.50, **none at 0.50–0.64**, 155 at 0.64–0.79. Any threshold in that gap keeps the same stations.
# - Precip is the limiting variable (median clean share 0.73, against at least 0.97 for T and RH). Kept stations all look similar in colour because the colour bar runs from 0 to 1.
# - QGrid is continuous from 0 to 2 (steps of 1/128). "Clean" = exactly 0 is the strictest definition.

# %% [markdown]
# ## 1.3 · Coverage calendar

# %%
cov = pd.Series(np.isfinite(V[..., iT]).any(1), index=t).resample("D").mean()
grid = np.full((3, 366), np.nan)
for i, y in enumerate(YEARS):
    c = cov[cov.index.year == y]
    grid[i, c.index.dayofyear - 1] = c.values
fig, ax = plt.subplots(figsize=(14, 2))
ax.imshow(grid, aspect="auto", cmap="RdYlGn", vmin=0, vmax=1, interpolation="nearest")
ax.set_yticks(range(3), YEARS)
ax.set_xticks(pd.date_range("2024-01-01", periods=12, freq="MS").dayofyear - 1, MONTHS)
ax.grid(False); ax.set_title("Days with data (red = missing file)")
plt.show()

# %% [markdown]
# **Observations**
#
# - 2022 is fully covered.
# - 2023: 11 single or 2-day gaps from late May to late October. 2023-03-11 (light line) is partial because of corrupt timestamps.
# - 2024: 4 single missing days (31 Mar, 19 Apr, 9 Jun, 13 Oct).
# - There are no long outages. Gaps are short and fall in development and test, never in train.

# %% [markdown]
# ## 1.4 · One station, a few rows

# %%
i0 = t.searchsorted(pd.Timestamp("2022-07-15 14:30"))
pd.DataFrame({"interval start": t[i0:i0 + 8], "station": S.site_id[0],
              **{SHORT[v]: V[i0:i0 + 8, 0, j] for j, v in enumerate(VARS)},
              **{f"QGrid {SHORT[v]}": Q[i0:i0 + 8, 0, j] for j, v in enumerate(VARS)}})

# %% [markdown]
# **Observations**
#
# - A rain onset on 15 Jul 2022: as Precip starts (0.08 → 0.26 mm / 5 min), T falls from 19.7 to 18.1 °C and RH rises from 79 to 92 % within 35 min.
# - The physical coupling between rain, cooling and moistening is visible at 5-min resolution.
# - All QGrid values are 0 here, so this is clean data.

# %% [markdown]
# # 2 · Values
# ## 2.1 · Summary per split

# %%
def summary(x):
    x = x[np.isfinite(x)]
    p = np.percentile(x, [0, 1, 50, 99, 100])
    return {"mean": x.mean(), "std": x.std(), "min": p[0], "p1": p[1], "median": p[2],
            "p99": p[3], "max": p[4], "zero share": (x == 0).mean()}

pd.DataFrame([{"variable": SHORT[v], "split": k, **summary(V[split == k, :, j].ravel())}
              for j, v in enumerate(VARS) for k in CFG["split"]]).set_index(["variable", "split"])

# %% [markdown]
# **Observations**
#
# - T: mean 10.7 °C in 2022 and 2023, 11.5 °C in 2024 (the warmest year). Range −12.4 to 36.0 °C.
# - RH: median 85–89 %. 2023 is the most humid. p99 = 100 in every split.
# - Precip: 89–95 % zeros, mean 0.006–0.010 mm / 5 min, max 16.5 mm / 5 min. 2023 is the wettest year.
# - Each split is a full year, so every season is in each. Within a year, levels and spread move strongly with the season: thresholds should be calibrated per season or month, not globally.

# %% [markdown]
# ## 2.2 · Distributions per year
# Precip: non-zero values only, log–log.

# %%
fig, ax = plt.subplots(1, 3, figsize=(15, 3.8))
for y in YEARS:
    m = year == y
    for j, a in zip([iT, iRH], ax[:2]):
        x = V[m, ::3, j].ravel(); x = x[np.isfinite(x)]
        a.hist(x, bins=120, density=True, histtype="step", lw=1.4, color=YC[y], label=str(y))
    x = V[m, :, iP].ravel(); x = x[x > 0]
    ax[2].hist(x, bins=np.logspace(-3, 1.5, 80), density=True, histtype="step", lw=1.4, color=YC[y], label=str(y))
ax[2].set_xscale("log"); ax[2].set_yscale("log")
for a, v in zip(ax, VARS):
    a.set_title(LABEL[v]); a.set_ylabel("density")
ax[0].legend()
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T is bimodal (winter peak at about 0–3 °C, warm-season peak at about 12–17 °C). The years overlap. 2024 has a heavier warm tail.
# - RH has a large spike at 100 % (saturation) and a long left tail down to about 15 %.
# - Non-zero Precip follows an almost straight line on log–log axes over 4 orders of magnitude, so it is heavy-tailed. The smallest amounts (about 0.002–0.005 mm) are discrete, quantized steps.
# - The distribution shapes are stable from year to year.

# %% [markdown]
# ## 2.3 · Physical bounds

# %%
BOUNDS = {"temperature_c": (-35, 45), "relative_humidity_pct": (0, 100), "precip_mm_5min": (0, 15)}
rows = []
for j, v in enumerate(VARS):
    x = V[..., j][np.isfinite(V[..., j])]
    lo, hi = BOUNDS[v]
    rows.append({"variable": SHORT[v], "bounds": f"[{lo}, {hi}]", "below": int((x < lo).sum()),
                 "above": int((x > hi).sum()), "observed min": x.min(), "observed max": x.max(),
                 "share at lower bound": (x == lo).mean(), "share at upper bound": (x == hi).mean()})
pd.DataFrame(rows).set_index("variable")

# %% [markdown]
# **Observations**
#
# - No T value is outside [−35, 45] °C. RH never leaves [0, 100].
# - 14.4 % of RH values are exactly 100 (fog or rain), and 93.7 % of Precip values are exactly 0.
# - Precip exceeds 15 mm / 5 min 6 times (max 16.45). These are probably real convective extremes, so the bound is slightly too tight.
# - Bound checks catch almost nothing in clean data. They are a last line of defence, not a detector.

# %% [markdown]
# ## 2.4 · Precipitation: zeros, spells, intensity
# Spells: consecutive wet (> 0) or dry 5-min steps per station, 2022.

# %%
def run_lengths(b):
    b = np.r_[False, b, False].astype(np.int8)
    dd = np.diff(b)
    return np.flatnonzero(dd == -1) - np.flatnonzero(dd == 1)

P22 = V[y22, :, iP]
wet = np.concatenate([run_lengths(P22[:, s] > 0) for s in range(P22.shape[1])]) * 5
dry = np.concatenate([run_lengths(P22[:, s] == 0) for s in range(P22.shape[1])]) * 5

wet_month = pd.DataFrame({"wet": (V[..., iP] > 0).mean(1), "year": year}, index=t)
wet_month = wet_month[wet_month.year.isin(YEARS)]
wm = wet_month.groupby([wet_month.index.month, "year"]).wet.mean().unstack()

fig, ax = plt.subplots(1, 3, figsize=(16, 3.8))
wm.plot.bar(ax=ax[0], color=[YC[y] for y in wm.columns], width=.8)
ax[0].set_xticklabels(MONTHS, rotation=0); ax[0].set_xlabel(""); ax[0].set_title("Share of wet 5-min steps")
for a, r, c, name in [(ax[1], wet, "#4C72B0", "wet"), (ax[2], dry, "#C44E52", "dry")]:
    a.hist(r, bins=np.logspace(np.log10(5), np.log10(r.max() + 5), 60), color=c, alpha=.8)
    a.set_xscale("log"); a.set_yscale("log"); a.set_xlabel("spell length (min)"); a.set_title(f"{name} spells, 2022")
plt.tight_layout(); plt.show()

nz = P22[P22 > 0]
pd.DataFrame({"wet spell (min)": np.percentile(wet, [50, 90, 99, 100]),
              "dry spell (h)": np.percentile(dry, [50, 90, 99, 100]) / 60,
              "non-zero intensity (mm/h)": np.percentile(nz, [50, 90, 99, 100]) * 12},
             index=["p50", "p90", "p99", "max"])

# %% [markdown]
# **Observations**
#
# - The wet-step share changes a lot between years for the same month (Jan: 2 % in 2022 vs 14 % in 2023; Sep: 3.5 % in 2023 vs 14 % in 2024).
# - Wet spells are short: median 5 min, p99 200 min, max about 16 h.
# - Dry spells are long: median 25 min, p90 about 12 h, max about 34 days.
# - Intensity: median 0.67 mm/h, p99 15.5 mm/h, max 196 mm/h.
# - Rain is intermittent and heavy-tailed, so models must be zero-inflated.

# %% [markdown]
# # 3 · Time
# ## 3.1 · Area mean, three years
# Line: daily value. Bold: 30-day rolling mean. Gaps: missing days.

# %%
area = pd.DataFrame({SHORT[v]: np.nanmean(V[..., j], 1) for j, v in enumerate(VARS)}, index=t)
area = area[area.index.year.isin(YEARS)]
daily = pd.DataFrame({"T": area["T"].resample("D").mean(), "RH": area["RH"].resample("D").mean(),
                      "Precip": area["Precip"].resample("D").sum(min_count=1)})

fig, ax = plt.subplots(3, 1, figsize=(15, 8), sharex=True)
for a, col, c, unit in zip(ax, daily.columns, ["#C44E52", "#4C72B0", "#55A868"], ["°C", "%", "mm/day"]):
    if col == "Precip":
        a.bar(daily.index, daily[col], width=1, color=c)
    else:
        a.plot(daily.index, daily[col], color=c, lw=.6, alpha=.6)
        a.plot(daily.index, daily[col].rolling(30, center=True, min_periods=15).mean(), color=c, lw=2)
    a.set_ylabel(unit); a.set_title(f"{col}, area mean")
    for k, (lo, hi) in CFG["split"].items():
        a.axvspan(pd.Timestamp(lo), pd.Timestamp(hi), color=SPLIT_C[k], alpha=.06)
ax[0].legend(handles=[Patch(color=SPLIT_C[k], alpha=.3, label=k) for k in SPLIT_C], ncol=4, loc="upper left")
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T has a clear annual cycle (about 0 °C in winter to about 21–23 °C in summer). Summer 2024 is the warmest.
# - RH is lowest in spring (a dip to about 55 % in March 2022) and highest in Nov–Jan (90–97 %).
# - The largest daily rain totals are about 75 mm (Aug 2023, development) and about 53 mm (Sep 2024, test). Train has no event this large.
# - The missing days appear as short gaps in 2023 and 2024.

# %% [markdown]
# ## 3.2 · Daily cycle per month
# Area mean by month and hour (UTC; local = UTC+1, +2 in summer).

# %%
g = area.groupby([area.index.month, area.index.hour]).mean()
fig, ax = plt.subplots(1, 3, figsize=(16, 4))
for a, col, cmap, scale, unit in [(ax[0], "T", "RdYlBu_r", 1, "°C"), (ax[1], "RH", "YlGnBu", 1, "%"),
                                  (ax[2], "Precip", "Blues", 12, "mm/h")]:
    im = a.imshow(g[col].unstack().values * scale, aspect="auto", cmap=cmap)
    a.set_yticks(range(12), MONTHS); a.set_xticks(range(0, 24, 3)); a.set_xlabel("hour (UTC)")
    a.grid(False); a.set_title(col); fig.colorbar(im, ax=a, label=unit)
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T peaks at about 11–14 UTC (13–16 local), most strongly in Jun–Aug. The daily range is small in winter.
# - RH mirrors T: lowest at midday and highest at night. The midday dip is deepest in Mar–Apr.
# - Precip has an afternoon convective maximum (about 14–16 UTC) in May–Aug and no clear daily cycle in winter.
# - What counts as "normal" depends on both hour and month, so both should be features.

# %% [markdown]
# ## 3.3 · Months per year
# Daily area values per month; boxes without outliers.

# %%
fig, ax = plt.subplots(3, 1, figsize=(15, 9))
for a, col in zip(ax, daily.columns):
    for k, y in enumerate(YEARS):
        dd = daily[daily.index.year == y][col]
        bp = a.boxplot([dd[dd.index.month == mth].dropna().values for mth in range(1, 13)],
                       positions=np.arange(1, 13) + (k - 1) * .27, widths=.22, patch_artist=True,
                       showfliers=False, manage_ticks=False)
        for b in bp["boxes"]:
            b.set(facecolor=YC[y], alpha=.75, lw=.5)
        for med in bp["medians"]:
            med.set(color="k")
    a.set_xticks(range(1, 13), MONTHS); a.set_title(col)
ax[0].legend(handles=[Patch(color=YC[y], label=str(y)) for y in YEARS], ncol=3, loc="upper left")
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T medians per month agree within about 2–3 °C across years (exceptions: warm Jan 2023 and Apr 2024, cool May 2023).
# - RH varies more between years: March 2022 is very dry (median about 56 %), Dec 2022 very humid (about 99 %).
# - Daily rain per month is highly variable. The wettest are May 2024, Jun 2023 and Sep 2024.
# - The spread between years for the same month is as large as the spread between neighbouring months, so one training year does not cover all normal conditions.

# %% [markdown]
# ## 3.4 · Step-to-step changes, 5 min vs 30 min
# 30-min series = mean (T, RH) or sum (Precip) of six 5-min steps. 2022, all stations.

# %%
def to30(x, how):
    x = x[: len(x) // 6 * 6].reshape(-1, 6, x.shape[1])
    return x.sum(1) if how == "sum" else x.mean(1)

fig, ax = plt.subplots(1, 3, figsize=(16, 3.8))
rows = []
for a, (j, v) in zip(ax, enumerate(VARS)):
    x = V[y22, :, j]
    d5 = np.diff(x, axis=0).ravel()
    d30 = np.diff(to30(x, "sum" if j == iP else "mean"), axis=0).ravel()
    lim = np.percentile(np.abs(d30), 99.9)
    for dd, c, name in [(d5, "#4C72B0", "5 min"), (d30, "#DD8452", "30 min")]:
        a.hist(dd, bins=np.linspace(-lim, lim, 121), density=True, histtype="step", lw=1.4, color=c, label=name)
        rows.append({"variable": SHORT[v], "step": name,
                     **{f"|Δ| p{q}": np.percentile(np.abs(dd), q) for q in (50, 90, 99, 99.9)},
                     "|Δ| max": np.abs(dd).max()})
    a.set_yscale("log"); a.set_title(f"Δ {LABEL[v]}")
ax[0].legend()
plt.tight_layout(); plt.show()
pd.DataFrame(rows).set_index(["variable", "step"])

# %% [markdown]
# **Observations**
#
# - 5-min changes are much narrower than 30-min changes: p99 is 0.62 vs 2.25 °C for T, 3.8 vs 9.9 % for RH, and 0.09 vs 0.67 mm for Precip.
# - The tails are heavy: natural 5-min jumps reach 4.8 °C (T), 37 % (RH) and 14.7 mm (Precip), for example at gust fronts or rain onset.
# - Jump detection is much tighter at 5 min, but a fixed jump threshold will still raise false alarms on real weather.

# %% [markdown]
# ## 3.5 · Autocorrelation
# Mean over stations, 2022. Dotted lines: 30 min, 1 h, 6 h, 24 h.

# %%
def acf(x, nlags):
    x = x - x.mean(0)
    f = np.fft.rfft(x, n=2 * len(x), axis=0)
    ac = np.fft.irfft(f * np.conj(f), axis=0)[: nlags + 1]
    return (ac / ac[0]).mean(1)

lags = np.arange(2 * 288 + 1)
fig, ax = plt.subplots(1, 2, figsize=(15, 3.8))
for j, v in enumerate(VARS):
    r = acf(V[y22, :, j].astype("float64"), lags[-1])
    ax[0].plot(lags * 5 / 60, r, label=SHORT[v])
    ax[1].plot(lags[:37] * 5, r[:37], marker="o", ms=3, label=SHORT[v])
for x in (.5, 1, 6, 24):
    ax[0].axvline(x, ls=":", c="grey", lw=.8)
ax[0].set_xlabel("lag (h)"); ax[0].set_title("ACF up to 2 days"); ax[0].legend()
ax[1].set_xlabel("lag (min)"); ax[1].set_title("ACF, first 3 hours")
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T and RH are highly persistent: autocorrelation stays above 0.9 for 3 h for T and above 0.8 for RH.
# - There is a strong 24-hour periodicity (autocorrelation at 24 h is about 0.95 for T and 0.76 for RH).
# - Precip loses memory quickly: about 0.5 at 10 min, about 0.2 at 25 min, about 0.1 at 1 h, and no daily periodicity.
# - T and RH suit residual or forecast detectors. Precip barely predicts itself and needs spatial cross-checks.

# %% [markdown]
# ## 3.6 · Natural flatlines
# Runs of identical consecutive values per station, 2022. Precip: dry zeros excluded.

# %%
fig, ax = plt.subplots(1, 3, figsize=(16, 3.8))
rows = []
for a, (j, v) in zip(ax, enumerate(VARS)):
    x = V[y22, :, j]
    runs = []
    for s in range(x.shape[1]):
        same = np.diff(x[:, s]) == 0
        if j == iP:
            same &= x[1:, s] > 0
        runs.append(run_lengths(same) + 1)
    runs = np.concatenate(runs) * 5
    a.hist(runs, bins=np.logspace(np.log10(10), np.log10(runs.max() + 5), 50), color="#8172B3")
    a.set_xscale("log"); a.set_yscale("log"); a.set_xlabel("run length (min)"); a.set_title(SHORT[v])
    rows.append({"variable": SHORT[v], "runs": len(runs),
                 **{f"p{q} (min)": np.percentile(runs, q) for q in (50, 99, 99.9)}, "max (min)": runs.max(),
                 "station-steps in runs ≥ 30 min": (runs[runs >= 30] / 5).sum() / x.size})
plt.tight_layout(); plt.show()
pd.DataFrame(rows).set_index("variable")

# %% [markdown]
# **Observations**
#
# - T runs of identical values are short (p99 20 min, max 45 min). A T flatline of 1 h or more is not natural.
# - RH runs can be very long (p99 about 17 h, max about 7.5 days). 14 % of station-steps are in runs of at least 30 min, almost all at 100 % saturation.
# - Non-zero Precip runs: p99 25 min, max 205 min.
# - A stuck-sensor rule works for T. For RH it must exclude 100 %, or it will trigger constantly.

# %% [markdown]
# ## 3.7 · What 30-min averaging hides
# Left: one station on a storm day. Right: a 10-min spike of size δ, divided by the p99 step change at each resolution.

# %%
day = (t >= "2022-07-15") & (t < "2022-07-16")
s0 = int(np.argmax(V[day, :, iP].sum(0)))
fig, ax = plt.subplots(3, 2, figsize=(16, 8), gridspec_kw={"width_ratios": [2.2, 1]})
for r, (j, v) in enumerate(enumerate(VARS)):
    x5 = V[day, s0, j]
    x30 = to30(x5[:, None], "sum" if j == iP else "mean")[:, 0]
    k = 12 if j == iP else 1
    ax[r, 0].plot(t[day], x5 * k, lw=1, label="5 min", color="#4C72B0")
    ax[r, 0].step(t[day][::6], x30 * (2 if j == iP else 1), where="post", lw=2, label="30 min", color="#DD8452")
    ax[r, 0].set_title(LABEL[v] if j != iP else "Precip (mm/h)")
ax[0, 0].legend()

p99 = {name: np.percentile(np.abs(np.diff(xx, axis=0)), 99)
       for name, xx in [("5 min", V[y22, :, iT]), ("30 min", to30(V[y22, :, iT], "mean"))]}
delta = np.linspace(.2, 5, 50)
gs = ax[0, 1].get_gridspec()
for a in ax[:, 1]:
    a.remove()
a = fig.add_subplot(gs[:, 1])
a.plot(delta, delta / p99["5 min"], label="5 min: spike seen whole", color="#4C72B0", lw=2)
a.plot(delta, (delta / 3) / p99["30 min"], label="30 min: spike averaged (δ/3)", color="#DD8452", lw=2)
a.axhline(1, ls=":", c="grey"); a.set_xlabel("spike size δ (°C)"); a.set_ylabel("δ / p99 |Δ|")
a.set_title("10-min temperature spike vs normal step changes"); a.legend()
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - Storm day: the 5-min rain peak (about 68 mm/h) becomes about 24 mm/h at 30 min. The sharp T drop and RH jump turn into blocky steps.
# - Right: a 10-min T spike exceeds the normal 5-min p99 change once δ is about 0.6 °C. At 30 min, even δ = 5 °C stays below p99 (ratio about 0.74).
# - Short spike attacks are visible at 5 min and almost disappear at 30 min. This justifies working at 5-min resolution.

# %% [markdown]
# # 4 · Space
# ## 4.1 · Station climatology, 2022

# %%
fig, ax = plt.subplots(1, 3, figsize=(17, 4.2))
for a, (vals, cmap, title) in zip(ax, [(np.nanmean(V[y22, :, iT], 0), "RdYlBu_r", "mean T (°C)"),
                                       (np.nanmean(V[y22, :, iRH], 0), "YlGnBu", "mean RH (%)"),
                                       (np.nansum(V[y22, :, iP], 0), "Blues", "precip 2022 (mm)")]):
    sc = a.scatter(XY[:, 0], XY[:, 1], c=vals, cmap=cmap, s=60, edgecolor="k", lw=.3)
    fig.colorbar(sc, ax=a, shrink=.85); a.set_aspect("equal"); a.set_title(title)
    a.set_xticks([]); a.set_yticks([])
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - Mean T ranges from 10.2 to 11.3 °C (about 1 °C), warmest in the south-centre and coolest in the west and north-west, even after adjusting to 300 m altitude.
# - Mean RH ranges from 76 to 82 %, a patchy pattern that is not simply the inverse of T.
# - 2022 rain ranges from about 600 to 850 mm, highest in the south-west.
# - Spatial differences are small and smooth. Per-station baselines help, but neighbours are very similar.

# %% [markdown]
# ## 4.2 · Correlation vs distance
# Hourly 2022 series. Top: raw. Bottom: area mean removed. Line: median per 1-km bin.

# %%
D = cdist(XY, XY) / 1000
iu = np.triu_indices(len(XY), 1)
hourly = {v: to30(V[y22, :, j], "sum" if j == iP else "mean")[: int(y22.sum()) // 12 * 2].reshape(-1, 2, len(XY)).mean(1)
          for j, v in enumerate(VARS)}
fig, ax = plt.subplots(2, 3, figsize=(16, 7), sharex=True)
bins = np.arange(0, D.max() + 1, 1)
for c, v in enumerate(VARS):
    for r, x in enumerate([hourly[v], hourly[v] - hourly[v].mean(1, keepdims=True)]):
        C = np.corrcoef(x.T)[iu]
        ax[r, c].scatter(D[iu], C, s=2, alpha=.15, color="#4C72B0")
        med = pd.Series(C).groupby(np.digitize(D[iu], bins)).median()
        ax[r, c].plot(bins[med.index - 1] + .5, med.values, color="#C44E52", lw=2)
        ax[r, c].set_title(f"{SHORT[v]}, {'raw' if r == 0 else 'anomaly'}")
    ax[1, c].set_xlabel("distance (km)")
ax[0, 0].set_ylabel("correlation"); ax[1, 0].set_ylabel("correlation")
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - Raw: T correlation is above 0.994 at every distance and RH above 0.96. Precip falls from about 0.97 at 1.5 km to about 0.42 at 20 km or more. The shared weather dominates.
# - Anomalies (area mean removed): all variables reach zero correlation at about 8–10 km and about −0.5 at 20 km or more. The negative part comes from removing the mean.
# - The useful spatial signal is local, within about 5 km (about 3 grid steps).
# - Part of the high correlation at short range is created by the interpolation, because neighbouring pixels share source stations.

# %% [markdown]
# ## 4.3 · Neighbour residual
# Value minus median of the 6 nearest stations. 2022, every 3rd step.

# %%
K = 6
nn = np.argsort(D, 1)[:, 1:K + 1]
nn_dist = np.take_along_axis(D, nn, 1).mean(1)
sub = np.flatnonzero(y22)[::3]
res = {v: V[sub, :, j] - np.median(V[sub][:, nn, j], axis=2) for j, v in enumerate(VARS)}

fig, ax = plt.subplots(2, 3, figsize=(16, 7))
rows = []
for c, v in enumerate(VARS):
    r = res[v]
    lim = np.percentile(np.abs(r), 99.9)
    ax[0, c].hist(r.ravel(), bins=np.linspace(-lim, lim, 121), color="#4C72B0")
    ax[0, c].set_yscale("log"); ax[0, c].set_title(f"{SHORT[v]} − neighbour median")
    sd = r.std(0)
    sc = ax[1, c].scatter(XY[:, 0], XY[:, 1], c=sd, cmap="magma_r", s=60, edgecolor="k", lw=.3)
    fig.colorbar(sc, ax=ax[1, c], shrink=.85, label="residual std")
    ax[1, c].set_aspect("equal"); ax[1, c].set_xticks([]); ax[1, c].set_yticks([])
    rows.append({"variable": SHORT[v], **{f"|r| p{q}": np.percentile(np.abs(r), q) for q in (50, 90, 99, 99.9)},
                 "corr(std, neighbour distance)": np.corrcoef(sd, nn_dist)[0, 1]})
plt.tight_layout(); plt.show()
pd.DataFrame(rows).set_index("variable")

# %% [markdown]
# **Observations**
#
# - |value − median of 6 neighbours|: T p50 0.12 / p99 1.2 °C. RH p50 0.7 / p99 10 %. Precip p50 0 / p99 0.05 mm.
# - T and RH residuals are symmetric with Laplace-like tails. Precip residuals are a spike at 0 with wide shoulders from rain-cell edges.
# - Residual std is highest in the centre and south and lowest at the edges and corners. Its correlation with neighbour distance is negative (−0.13 to −0.21), probably because interpolation is smoother near the network edge.
# - Use per-station thresholds. One global value would be too loose at the edges and too strict in the centre.

# %% [markdown]
# ## 4.4 · Variables together
# 2022, every 12th step.

# %%
s12 = np.flatnonzero(y22)[::12]
Tx, RHx, Px = (V[s12, :, j].ravel() for j in (iT, iRH, iP))
fig, ax = plt.subplots(1, 3, figsize=(16, 4))
hb = ax[0].hexbin(Tx, RHx, gridsize=70, bins="log", cmap="viridis", mincnt=1)
fig.colorbar(hb, ax=ax[0]); ax[0].set_xlabel("T (°C)"); ax[0].set_ylabel("RH (%)"); ax[0].set_title("T vs RH")
for b, c, name in [(Px > 0, "#4C72B0", "raining"), (Px == 0, "#C44E52", "dry")]:
    ax[1].hist(RHx[b], bins=100, density=True, histtype="step", lw=1.5, color=c, label=name)
ax[1].set_xlabel("RH (%)"); ax[1].set_title("RH when raining vs dry"); ax[1].legend()
cm = pd.DataFrame({"T": Tx, "RH": RHx, "Precip": Px, "ΔT": np.diff(V[s12, :, iT], axis=0, prepend=np.nan).ravel(),
                   "ΔRH": np.diff(V[s12, :, iRH], axis=0, prepend=np.nan).ravel()}).corr()
im = ax[2].imshow(cm, cmap="RdBu_r", vmin=-1, vmax=1)
ax[2].set_xticks(range(len(cm)), cm.columns); ax[2].set_yticks(range(len(cm)), cm.columns); ax[2].grid(False)
for (r, c), val in np.ndenumerate(cm.values):
    ax[2].text(c, r, f"{val:.2f}", ha="center", va="center", fontsize=8)
ax[2].set_title("Correlation (Δ over 1 h)")
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T vs RH: RH is capped at 100 % and falls as T rises (r = −0.42).
# - When it rains, RH is almost always at least 99 %. Dry steps span the whole RH range.
# - Hourly ΔT and ΔRH are strongly anti-correlated (r = −0.82). Precip is only weakly related to anything (|r| < 0.15).
# - Joint rules are useful: "rain with low RH" and "ΔT and ΔRH with the same sign" are physically unlikely. An attack on one variable breaks the coupling.

# %% [markdown]
# # 5 · Quality flags on kept stations
# ## 5.1 · Share of QGrid > 0 per month

# %%
qm = pd.DataFrame({SHORT[v]: (Q[..., j] > 0).mean(1) for j, v in enumerate(VARS)}, index=t)
qm = qm[qm.index.year.isin(YEARS)].resample("MS").mean()
fig, ax = plt.subplots(figsize=(15, 3.5))
qm.plot(ax=ax, marker="o", ms=3)
for k, (lo, hi) in CFG["split"].items():
    ax.axvspan(pd.Timestamp(lo), pd.Timestamp(hi), color=SPLIT_C[k], alpha=.06)
ax.set_ylabel("share flagged"); ax.set_title("QGrid > 0, kept stations")
plt.show()
qy = pd.DataFrame({SHORT[v]: pd.Series((Q[..., j] > 0).mean(1)).groupby(year).mean() for j, v in enumerate(VARS)})
qy.loc[YEARS]

# %% [markdown]
# **Observations**
#
# - T and RH are almost always clean (0.4–1.5 % and 2.5–3.2 % flagged per year).
# - Precip flags are strongly seasonal: 50–75 % in Nov–Feb and 2–5 % in summer. A probable cause is snow, frost or unheated gauges (not confirmed).
# - About 24–27 % of Precip is flagged each year, even at kept stations.
# - Winter Precip is the least reliable part of the dataset.

# %% [markdown]
# ## 5.2 · Do flagged values look different?
# |neighbour residual| when QGrid = 0 vs > 0 (from 4.3).

# %%
rows = []
for j, v in enumerate(VARS):
    r, q = np.abs(res[v]), Q[sub, :, j]
    for name, m in [("QGrid = 0", q == 0), ("QGrid > 0", q > 0)]:
        rows.append({"variable": SHORT[v], "flag": name, "share": m.mean(),
                     **{f"|r| p{p}": np.percentile(r[m], p) for p in (50, 90, 99)}})
pd.DataFrame(rows).set_index(["variable", "flag"])

# %% [markdown]
# **Observations**
#
# - Flagged values disagree more with neighbours. T: p90 |r| 0.72 vs 0.49. RH: p50 2.2 vs 0.7, p90 7.5 vs 3.8.
# - Flagged Precip does not look different, because most flags are on dry winter zeros.
# - QGrid > 0 carries real information for T and RH, so it can serve as a weak label or a feature, but not as attack ground truth.

# %% [markdown]
# # 6 · Shift between years
# ## 6.1 · Monthly mean per year

# %%
monthly = area.groupby([area.index.year, area.index.month]).agg({"T": "mean", "RH": "mean", "Precip": "sum"})
fig, ax = plt.subplots(1, 3, figsize=(16, 3.8))
for a, col in zip(ax, ["T", "RH", "Precip"]):
    for y in YEARS:
        a.plot(range(1, 13), monthly.loc[y, col].reindex(range(1, 13)), marker="o", color=YC[y], label=str(y))
    a.set_xticks(range(1, 13), [m[0] for m in MONTHS]); a.set_title(col if col != "Precip" else "Precip (mm/month, area)")
ax[0].legend()
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T: every year follows the same curve. 2024 is warmer in Feb–Apr and Jul–Aug.
# - RH: 2022 is drier in spring and summer (March 2022 at 57 % is the outlier). 2023 is more humid in Jul–Sep.
# - Precip: monthly totals change several-fold between years (Sep: about 100 mm in 2022, 27 mm in 2023, 190 mm in 2024).

# %% [markdown]
# ## 6.2 · Distribution distance to 2022
# Two-sample KS statistic, every 12th step, all stations. Precip: non-zero values.

# %%
rows = []
for j, v in enumerate(VARS):
    base = V[np.flatnonzero(year == 2022)[::12], :, j].ravel()
    base = base[np.isfinite(base) & ((base > 0) if j == iP else True)]
    for y in (2023, 2024):
        x = V[np.flatnonzero(year == y)[::12], :, j].ravel()
        x = x[np.isfinite(x) & ((x > 0) if j == iP else True)]
        rows.append({"variable": SHORT[v], "vs 2022": y, "KS": ks_2samp(base, x).statistic,
                     "mean 2022": base.mean(), "mean that year": x.mean()})
pd.DataFrame(rows).set_index(["variable", "vs 2022"])

# %% [markdown]
# **Observations**
#
# - KS distances to 2022 are small (T 0.03–0.04, RH 0.05–0.07, Precip 0.04–0.09), so the distribution shapes are similar.
# - The levels shift: T +0.8 °C in 2024, RH +2.5 to +3.4 %, non-zero Precip +17 % in 2024.
# - 2024 (test) is the year furthest from train.

# %% [markdown]
# ## 6.3 · Station means, 2022 vs 2024

# %%
y24 = year == 2024
fig, ax = plt.subplots(1, 3, figsize=(15, 4.3))
for a, (j, v) in zip(ax, enumerate(VARS)):
    f = np.nansum if j == iP else np.nanmean
    a22, a24 = f(V[y22, :, j], 0), f(V[y24, :, j], 0)
    a.scatter(a22, a24, s=25, color="#4C72B0", edgecolor="k", lw=.3)
    lo, hi = min(a22.min(), a24.min()), max(a22.max(), a24.max())
    a.plot([lo, hi], [lo, hi], ls=":", c="grey")
    a.set_xlabel("2022"); a.set_ylabel("2024"); a.set_title(SHORT[v] + (" total (mm)" if j == iP else " mean"))
plt.tight_layout(); plt.show()

# %% [markdown]
# **Observations**
#
# - T: every station is about 0.75–0.8 °C warmer in 2024. The points lie on a line parallel to the diagonal, so the shift is uniform and the station ranking is preserved.
# - RH: a uniform increase of about 2–3 %.
# - Precip: about 600–850 mm becomes about 750–1000 mm, with much more scatter. The rain pattern itself changes.
# - Absolute-level detectors trained on 2022 will be biased on 2024. Features relative to neighbours or the area cancel the shift, and per-station offsets learned in 2022 still apply.

# %% [markdown]
# ## Findings
#
# | Finding | Evidence | Next step |
# |---|---|---|
# | | | |
