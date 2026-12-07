# pipeline5 — the Layer 3 detector

pipeline5 decides, every 5 minutes, whether the temperature, humidity and rain readings of the 155
WegenerNet stations have been manipulated, including readings that carry a valid signature. It
compares each reading with its own past, with the whole network (learned-covariance kriging, disc
scan, robust neighbour references), with physics, and with 5 independent stations of another
operator (GeoSphere Austria), turns the evidence into calibrated p-values and alerts under a fixed
false-alarm budget, and hands every alert with its evidence to Layer 4.

- Code: `pipeline5/` (one module per concern, listed at the end)
- Settings: `config/pipeline5.yaml` (every duration in minutes)
- Walkthrough with results: `notebooks/03_train_evaluate.ipynb` (source: `notebooks/.03_train_source.py`);
  data exploration: `notebooks/01_explore_bd.ipynb`, `notebooks/02_eda_stations.ipynb`
- Large arrays and models: `data/processed/pipeline5/` (ignored by git)
- Tables and JSON reports: `reports/pipeline5/`
- Tests: `tests/test_pipeline5.py`; run-time integration with Layers 2 and 4: `core/layer3.py`

## 1. How to run

```bash
python -c "from adapters.wegenernet import extract; extract()"   # 155 stations -> data/cache_bd/ (about 5 min)
python scripts/fetch_geosphere.py           # GeoSphere stations -> data/external/geosphere/
python -m pipeline5.stages all              # every stage in order (about 2.5 h on 16 cores)
python -m pipeline5.stages validation       # one stage; earlier stages must exist
python -m pipeline5.stages all --force      # recompute even when cached
python scripts/p5_live_memory.py            # live scorer memory and latency in a fresh process
python scripts/p5_metric_views.py           # the test result under three scorings
pytest tests/test_pipeline5.py              # unit tests (data tests skip if artifacts are missing)
python scripts/build_notebook.py notebooks/.03_train_source.py notebooks/03_train_evaluate.ipynb --run
```

Every stage stores a record in `data/processed/pipeline5/stages/<stage>.json` with a hash of
the config, the data loader, the modules it depends on and the code of its own and earlier stages.
A stage whose hash is unchanged is skipped. The notebook calls the same stages, so it reuses
these results and runs in minutes.

| Stage | Does | Main outputs |
|---|---|---|
| `reference` | fits the nominal reference and the network check on 2022; component scales | `reference.joblib`, `reference_report.json` |
| `training_set` | 26 episodes × 3 attack draws → sampled rows | `train_rows/v{0,1,2}.npz`, `training_set.json`, `training_events.csv` |
| `models` | Extra Trees, HistGB, Isolation Forest per variable | `models/*.joblib`, `models_report.json` |
| `calibration` | nominal score tails on the 13 calibration blocks; their scores also go to the score bank | `calibration/tails.npz`, `bank/*.npz` |
| `validation` | scores of nominal and attacked validation replays, network-check scores; nominal scores to the bank | `validation/*.npz` |
| `select` | network-check thresholds, then the per-variable rule under the false-alarm budget | `selection.json`, `validation_leaderboard.csv`, `network_thresholds.csv` |
| `validation_report` | metrics of the chosen rule and the baselines | `validation_by_*.csv`, `validation_events.csv` |
| `lofo` | leave-one-family-out | `lofo.csv` |
| `evasion` | detection vs attack size | `evasion.csv` |
| `freeze` | hashes of everything the test uses | `frozen_manifest.json` |
| `live` | snapshot scorer: latency, equality with batch | `live_report.json` |
| `test` | 2024, run once (each block's nominal scores go to the bank for the next blocks) | `test_by_*.csv`, `test_events.csv`, `test_resources.json` |

## 2. Data, time and splits

- WegenerNet L2 BD v8.0, 5-minute grids; 155 virtual stations (one pixel every 1.5 km whose QGrid is
  clean on at least half of 2022, chosen in the EDA). Variables: air temperature at 300 m (°C), relative
  humidity (%), precipitation (mm / 5 min; `log1p` in model space).
- GeoSphere Austria TAWES, 10-minute data of 5 stations in and around the area (CC BY 4.0), for the
  network check only.
- Files are stamped at interval end; an episode owns the intervals that *start* inside it
  (`pipeline5.data.load_period` loads one extra day and slices).
- Episodes are 14 days = 4032 steps. The first 24 h (288 steps) are warmup: history only, never scored.
- Splits:

  | Split | Data | Episodes | Used for |
  |---|---|---|---|
  | train | 2022 | 26 | reference fit, supervised training |
  | calibration | 2023, even two-week blocks | 13 | nominal score tails (p-values) |
  | validation | 2023, odd two-week blocks | 13 | choosing model, calibration, α, confirmation, network threshold |
  | test | 2024 | 26 | run once after freezing |

  Alternating blocks give calibration and validation every season. Days after the last full
  14-day block (31 Dec 2022, 31 Dec 2023, 30–31 Dec 2024) are not used.

All windows are written in minutes and converted with `steps(cfg, minutes)`: 1 h = 12 steps,
6 h = 72, 24 h = 288. Attack durations are 1 h, 6 h, 24 h, 48 h; spikes 1–3 steps.

## 3. Attacks (`pipeline5/attacks.py`)

One event per family per attacked episode, at a random time after the warmup and a random station,
with no two events on the same (time, station, variable). A point is a positive only if its value
actually changed (`changed = observed != nominal`); attacks never create missing values.

| Family | Variable | What it does |
|---|---|---|
| offset | T or RH | + a for the duration |
| drift | T or RH | ramps linearly to + a |
| spike | T or RH | + a for 1–3 steps |
| noise | T or RH | + N(0, a²) |
| flatline | T or RH | replaced by the mean of the previous 30 min, with share ρ ∈ {0, 0.25, 0.5} of the real variation kept |
| stuck | T or RH | frozen at the last value before the attack |
| multi_offset | T or RH | + a on every station of a disc of radius 1.5 / 3 / 6 km (a "patch") |
| gain | T or RH | station mean + g × (x − mean), g ∈ {0.5, 1.5, 2} |
| intermittent_offset | T or RH | + a in on/off blocks of 2, 4 or 6 h |
| realistic_replace | T or RH | replay of the station's own values from 1–7 days earlier (same time of day); the difference at the splice fades out over ~6 h, so there is no jump and the 5-min behaviour is real weather |
| cycle_shaped | T or RH | + a × (1 + 0.5 sin(daily phase)) |
| network_bias | T or RH | + a on all 155 stations (a ∈ ±0.5, 1, 2 °C or ±2.5, 5, 10 %) |
| rain_scale | rain | × 0.5 / 2 / 4, starting on real rain (≥ 0.1 mm / 5 min) |
| rain_suppress | rain | × 0 / 0.1 / 0.25, starting on real rain |
| rain_inject | rain | + 1 / 2 / 4 mm/h on a dry station |
| invalid_range | RH | + 110 % (physically impossible) |
| multivariate | T and RH | T + a and RH + a × (−0.92 %/°C), the 2022 level relation |

Amplitudes a: development T ±0.5, 1, 2, 4 °C and RH ±5, 10, 20 %; test T ±0.75, 1.5, 3 °C and
RH ±7.5, 15 %, so the test includes sizes never trained on. Seeds differ per split.

`realistic_replace` replays real data on purpose: a synthetic series (climatology plus an AR(1)
anomaly) moves about 0.5 °C every 5 minutes where real temperature moves 0.02 °C (median), so it would
be trivially detectable and would not test the detector.

## 4. The nominal reference (`pipeline5/reference.py`, fitted on 2022)

Per variable, on the model-space values x (rain: log1p):

- **Static offsets**: each station's mean difference from the area mean.
- **Kriging.** Σ = covariance of the offset-removed anomalies (every 3rd step), plus a ridge
  0.01 × trace(Σ)/S on the diagonal. Ordinary kriging with unknown mean gives
  Q = Σ⁻¹ − Σ⁻¹11ᵀΣ⁻¹ / (1ᵀΣ⁻¹1). The leave-one-out residual of station i is
  `rᵢ = (Q z)ᵢ / Qᵢᵢ` = zᵢ minus the best linear prediction from all other stations (proved
  numerically in `tests/test_pipeline5.py`). Rows with missing stations use Q of the available
  subset. The ridge trades sensitivity against leakage of an attack into the neighbours' residuals.
- **Disc scan** (T, RH). 463 unique discs (radius 1.5, 3, 6 km, ≥ 3 stations). For disc D the GLR
  statistic `S_D = 1_Dᵀ Q z / √(1_Dᵀ Q 1_D)` is standardised by its 2022 standard deviation; a
  station's `scan` feature is the largest |S_D| among the discs containing it.
- **6-NN median** and **far reference** (median of stations > 8 km away): robust references that a
  local attack cannot pull along.
- **Robust scales.** Every residual is divided by the station's 99th percentile of |x − median| on
  2022, so 1 means "as large as the nominal 99th percentile".
- **Temporal**: AR model of the 5-min change d1 (regressors: d1 at lags 1–3, the 1-h trend,
  yesterday's change at the same time); station × month × hour climatology; typical 1-h noise per
  station and hour; unchanged-run lengths (RH ≥ 99.5 % and dry rain excluded).
- **Physics and network**: ΔRH ≈ β ΔT over 30 and 60 min (β ≈ −3.4 %/°C, r ≈ −0.8; saturation
  excluded); area-median 5-min change and 24-h level change.
- **Component scales**: the 99.9th percentile of each unsupervised component on nominal 2022
  episodes (every 3rd episode, every 4th step).
- **Network check** (section 7): the regression of the network median on the GeoSphere stations.

## 5. Features (`pipeline5/features.py`)

47 causal features per station, variable and step (only the present and past are used; tested).

| # | feature | group | meaning | why |
|---|---|---|---|---|
| 1 | `value` | context | observed value in model space (T degC, RH %, log1p rain) | levels differ by variable and season (2.1) |
| 2 | `d1` | temporal | 5-min change | 5-min changes are narrow: T p99 0.62 degC (3.4) |
| 3 | `z_d1` | temporal | 5-min change / station nominal p99 | spikes and onsets (3.4, 3.7) |
| 4 | `z_d6` | temporal | 30-min change / station nominal p99 | slower steps (3.4) |
| 5 | `z_ar` | temporal | autoregressive forecast residual of the 5-min change / p99 | T and RH are persistent (3.5) |
| 6 | `lvl_1h` | temporal | value minus median of the previous hour | level shift against the recent past |
| 7 | `lvl_24h` | temporal | value minus median of the previous 24 h | level shift against yesterday |
| 8 | `std_1h` | temporal | std of the 5-min changes over the last hour | noise and flatline attacks |
| 9 | `z_noise` | temporal | log(std_1h / typical std at this station and hour) | variability depends on hour (3.2) |
| 10 | `run` | temporal | unchanged-run length in steps, capped at 24 h; RH saturation and dry rain excluded | natural T runs <= 45 min, RH saturation runs last days (3.6) |
| 11 | `z_clim` | temporal | (value - station x month x hour mean) / std, learned on 2022 | normal depends on month and hour (3.2, 3.3) |
| 12 | `z_krig` | spatial | leave-one-out kriging residual / station p99 | learned-covariance kriging is 2-3x more sensitive than the 6-NN median |
| 13 | `z_med6` | spatial | value minus median of the 6 nearest / station p99 | robust: leaks only 0.09 of an attack to neighbours |
| 14 | `z_far` | spatial | value minus median of stations > 8 km away / station p99 | reference that a local patch cannot corrupt |
| 15 | `scan` | spatial | strongest disc-scan statistic among the discs containing the station (T, RH) | patch edges: 0.8-1.1 degC detectable vs 2.8-3.4 for far reference |
| 16 | `krig_1h` | spatial | mean of z_krig over the last hour | accumulates a persistent offset |
| 17 | `krig_6h` | spatial | mean of z_krig over the last 6 h | accumulates a persistent offset / drift |
| 18 | `krig_24h` | spatial | mean of z_krig over the last 24 h | slow drift |
| 19 | `krig_jump` | spatial | z_krig minus its mean over the previous hour | onset of a spatial departure |
| 20 | `med6_6h` | spatial | mean of z_med6 over the last 6 h | robust accumulated offset |
| 21 | `nb_d1` | spatial | 5-min change of the 6-neighbour median | did the neighbours change too? |
| 22 | `d1_vs_nb` | spatial | (own 5-min change - neighbour change) / p99 | spikes that neighbours do not share |
| 23 | `nb_spread` | spatial | std across the 6 neighbours | local heterogeneity (fronts, showers) |
| 24 | `gain` | spatial | log(6-h std own / 6-h std neighbour median) minus its typical value | gain attacks scale variability |
| 25 | `area_d1` | network | 5-min change of the area median / p99 | network-wide step: area p99.9 is 0.56 degC |
| 26 | `area_lvl` | network | area median minus its previous-24-h median / p99 | network-wide level shift |
| 27 | `couple_30m` | cross | (dRH - beta dT) over 30 min / p99 | dT and dRH are anti-correlated (4.4) |
| 28 | `couple_1h` | cross | (dRH - beta dT) over 1 h / p99 | hourly r = -0.82 (4.4) |
| 29 | `wet` | context | rain > 0 at the station | rain explains T drops and RH jumps (1.4) |
| 30 | `nb_wet` | context | fraction of the 6 neighbours with rain | rain is spatially coherent (4.2) |
| 31 | `rh` | context | relative humidity at the station | RH saturation while raining (4.4) |
| 32 | `rh_sat` | context | RH >= 99.5 | saturation runs are natural (3.6) |
| 33 | `hour_sin` | context | time of day (sin) | daily cycle (3.2) |
| 34 | `hour_cos` | context | time of day (cos) | daily cycle (3.2) |
| 35 | `doy_sin` | context | day of year (sin) | seasonal cycle (3.1) |
| 36 | `doy_cos` | context | day of year (cos) | seasonal cycle (3.1) |
| 37 | `flag` | quality | QGrid of this variable (0-2) | flagged values disagree 1.5-3x more (5.2) |
| 38 | `nb_flag` | quality | fraction of the 6 neighbours with QGrid > 0 | regional quality problems (5.1) |
| 39 | `rain_log` | rain | log1p rain at the station | zero-inflated, heavy-tailed (2.4) |
| 40 | `rain_nb` | rain | median log1p rain of the 6 neighbours | neighbour rain |
| 41 | `rain_1h_ratio` | rain | log1p(1-h rain) minus the neighbours' median of the same | rain_scale |
| 42 | `rain_inject_cue` | rain | log rain if wet while all neighbours are dry and RH < 90, else 0 | rain almost always comes with RH >= 99 (4.4) |
| 43 | `rain_suppress_cue` | rain | neighbour log rain if dry while >= half the neighbours are wet, else 0 | rain_suppress |
| 44 | `range_excess` | physics | distance outside the physical range | invalid values |
| 45 | `s_temporal` | family | unsupervised temporal score | unsupervised baseline |
| 46 | `s_spatial` | family | unsupervised spatial score | unsupervised baseline |
| 47 | `s_physics` | family | unsupervised physics score | unsupervised baseline |

Numbers in brackets refer to the sections of the EDA notebook (`notebooks/02_eda_stations.ipynb`).
Windowed means of the kriging residual (`krig_1h/6h/24h`) play the role of a CUSUM: they accumulate
evidence the same way but have a fixed memory, which keeps the live scorer equal to the batch computation.

**Robust kriging.** Kriging is linear: every station's prediction uses every other station with a small
weight, so one impossible value would move the residuals of the whole network. For T and RH, values
outside the physical range and stations with |z_krig| > 8 are left out of the *other* stations'
predictions (a Schur-complement update of Q, no new S × S inverse, `ops.kriging_robust`) and replaced by
their prediction in the disc scan. Each station keeps its own residual, so the outlier itself still
stands out.

**Unsupervised family scores.** Fifteen components (absolute values of the z-features above) are
divided by their nominal 99.9th percentile:

| family | components |
|---|---|
| temporal | AR residual, noise ratio |
| spatial | kriging residual, 6-NN residual, far residual, disc scan, kriging 1 h / 6 h / 24 h means |
| physics | 5-min rate, unchanged run, T/RH coupling, physical range (any violation = decisive), rain-inject cue, rain-suppress cue |

A family score is the largest of its components; the unsupervised detector is the largest family
score. It needs no attack examples at all and serves as the baseline.

## 6. Models (`pipeline5/models.py`)

Training rows (per variable): 26 training episodes × 3 attack draws; per episode up to 250 changed
points per event, 5000 random clean points and 1500 clean points within 3 km of an attacked
station during the attack ("innocent neighbours", which kriging leakage would otherwise teach to
alert).

| Model | Role | Settings |
|---|---|---|
| Extra Trees | supervised, one per variable | 150 trees, ≤ 8192 leaves, min 5 samples per leaf, 50 % of features per split; NaN handled natively |
| HistGradientBoosting | supervised, one per variable | 300 iterations, 31 leaves, learning rate 0.06, L2 5 |
| Isolation Forest | unsupervised comparison | 100 trees on 200 000 clean rows |
| unsupervised | baseline, no training | max of the three family scores |

Which model serves each variable is decided on validation (section 7).

## 7. Calibration, network check and decision (`calibration.py`, `network.py`, `decision.py`)

**p-values.** Each model's score is turned into an empirical p-value `p = (1 + #{calibration ≥ s}) / (n + 1)`,
per variable, from one of three tails:

- **pooled**: the nominal scores of the 13 calibration blocks (every 2nd step);
- **seasonal**: the calibration blocks of the same season (DJF, MAM, JJA, SON; a season with fewer
  than 20 000 scores falls back to pooled);
- **rolling**: the nominal scores of the 28 days before the scored block. The nominal scores of every
  14-day block go into a score bank (`data/processed/pipeline5/bank/`) and each block is calibrated on
  the two blocks before it, as an operator recalibrating every two weeks on data already cleared. It
  follows slow sensor drift: the WegenerNet − GeoSphere RH difference moved by +1.2 % from 2022 to 2023.
  RH is required to use it; T and rain may choose it.

**Network check** (`pipeline5/network.py`). A network-wide bias moves every WegenerNet reference with it,
so it is checked against 5 GeoSphere Austria stations (Feldbach and Bad Gleichenberg inside the area,
Fürstenfeld, Gleisdorf and Bad Radkersburg within 30 km). Per variable (T, RH):

- the median of all WegenerNet stations is predicted from the GeoSphere values, their 1-h changes and
  calendar terms (least squares on 2022). Residual sd on 2022: T 0.47 °C (0.24 °C over 24 h), RH 2.4 %
  (1.3 % over 24 h);
- the residual minus its median over the 28 days before the block is averaged over 1 h, 6 h and 24 h and
  divided by its 2022 sd; the score is the largest of the three;
- the threshold is the smallest with at most 0.01 false alarms per day on the nominal 2023 data
  (calibration and validation blocks; no attacked data): **T 5.5, RH 5.0**;
- an alarm flags every station of the variable, so its false-alarm rate is subtracted from that
  variable's stream budget below.

A GeoSphere value stamped t is used from the WegenerNet interval that ends at or after t, so the check is
causal. Rain is not checked.

**Confirmation rules** on the p-value series of one stream:

- **direct**: alert when p ≤ α;
- **hybrid**: alert at once when p ≤ α/10; otherwise when p ≤ α at this step and at one of the
  two previous steps (2 of the last 3). The rule only looks back, so alerts are never back-dated.

**Selection** (validation only): for each variable, every model × calibration mode × confirmation ×
α (1e-6 … 1e-2) is evaluated. Feasible = at most **0.05 false episodes per stream-day** on the nominal
replays, network-check alarms included, and ≥ 95 % of points scored. The feasible rule with the highest
point F1 on the attacked replays is selected. 0.05 per stream-day × 465 streams ≈ 23 false episodes per
day network-wide. Union rules (tree OR the unsupervised detector at a strict α_u of 1e-6 or 1e-5) are
scored on the leaderboard and in leave-one-family-out, but are not eligible: on validation they cost
more precision than they add recall.

## 8. Evaluation (`metrics.py`, `stages.py`)

- **Point level** (station × variable × 5-min step): TP = alert on a changed value; FP = alert on an
  unchanged value; unscored changed points count as misses; no point adjustment. Precision depends on
  how many attacks were injected and is not a deployment rate.
- **False episodes** on nominal replays: starts of runs of consecutive alerts, per stream-day.
- **Event level**: found if any changed point alerts during the event; delay = minutes from onset to
  the first such alert.
- **Views**: every result is also given without `network_bias` (one such event moves 155 stations and
  holds most attacked points), for the station detectors without the network check, and for the
  network check alone.
- **LOFO**: remove one family from the training rows, refit (100 trees), recalibrate on the same
  calibration rows, measure its validation positives point by point at the Extra Trees operating
  point; also with the unsupervised detector OR-ed in.
- **Evasion**: one attack type and size at a time, 12 separated 6-h events per cell; the chance rate
  (same windows on the unattacked replay) is reported next to it.
- **Test**: after `freeze`, the 2024 episodes are attacked with the test amplitudes and seeds and
  scored once. The test stage verifies the frozen hashes first. Rolling tails and network baselines for
  2024 come from the nominal 2024 data of the blocks before, as in operation.

## 9. Live scoring (`pipeline5/live.py`, `core/layer3.py`)

`LiveScorer.push(start, values, flags)` takes one 5-min snapshot (155 × 3 values and QGrid flags),
keeps the last 300 snapshots (25 h, enough for every look-back of 289 steps), computes the features
of the newest row with the same `build` function as the batch pipeline, scores it with the frozen
models, keeps the last 3 p-values per stream for the 2-of-3 rule and returns p-values and alerts.
A gap in the timestamps clears the buffer (warm-up again rather than computing across a hole).
It loads only the detectors of the selected rule and keeps the upper 1 % of each calibration tail with
its full count (`live.tail_fraction`): p-values above 1 % become a lower bound, every decision with
α ≤ 1 % is unchanged (unit test). `recalibrate(day)` rebuilds the rolling tails and the network baseline
every 14 days.

`explain()` gives Layer 4 the station, variable, interval start, p-value, decision, the rule used,
the family with the strongest evidence and the five largest evidence features. `core/layer3.py` feeds the
scorer from Layer 2's output and returns the Layer 4 rows (`time, site_id, variable, p_value, alert`).

## 10. Results

RESULTS_PLACEHOLDER

## 11. Module map

| Module | Contents |
|---|---|
| `common.py` | config, paths, `steps()`, seasons, hashing, logging |
| `data.py` | episodes, splits, interval-start ownership |
| `ops.py` | rolling windows, unchanged runs, ordinary-kriging LOO (plain and robust), robust scales |
| `reference.py` | everything fitted on nominal 2022 data |
| `features.py` | the 47 features, unsupervised components and family scores |
| `attacks.py` | the 17 attack families and the evasion-sweep placement |
| `models.py` | training-set sampling, model fitting, scoring |
| `calibration.py` | empirical tails (pooled, seasonal, rolling), truncated tails, nominal score bank |
| `decision.py` | direct / hybrid confirmation, union rule, network alarm |
| `network.py` | network-wide bias check against GeoSphere Austria stations |
| `metrics.py` | point, false-episode and event metrics |
| `stages.py` | the cached stages and the command line |
| `live.py` | snapshot scorer, live-vs-batch check, Layer 4 hand-off |
