 add# Layer 3: detection

The detector decides, every 5 minutes, whether the temperature, humidity and rain readings of the 155
WegenerNet stations have been manipulated, including readings that carry a valid signature. It
compares each reading with its own past, with the whole network (learned-covariance kriging, disc
scan, robust neighbour references), with physics, and with 5 independent stations of another
operator (GeoSphere Austria), turns the evidence into calibrated p-values and alerts under a fixed
false-alarm budget, and hands every alert with its evidence to Layer 4.

- Code: `core/detection/` (one module per concern, listed at the end)
- Settings: `config/detection.yaml` (every duration in minutes)
- Walkthrough with results: `notebooks/03_detector_training.ipynb` (source: `notebooks/sources/03_detector_training.py`);
  data exploration: `notebooks/01_raw_data_quality.ipynb`, `notebooks/02_station_eda.ipynb`
- Large arrays and models: `data/processed/detection/` (ignored by git)
- Tables and JSON reports: `reports/detection/`
- Tests: `tests/test_detection.py`; run-time integration with Layers 2 and 4: `core/detection/detector.py`

## 1. How to run

```bash
python -c "from adapters.wegenernet import extract; extract()"   # 155 stations -> data/cache_bd/ (about 5 min)
python scripts/fetch_geosphere.py           # GeoSphere stations -> data/external/geosphere/
python -m core.detection.stages all              # every stage in order (about 1 h 40 min)
python -m core.detection.stages validation       # one stage; earlier stages must exist
python -m core.detection.stages all --force      # recompute even when cached
python scripts/detector_reports.py memory         # live scorer memory and latency in a fresh process
python scripts/detector_reports.py views          # the test result under three scorings
pytest tests/test_detection.py              # unit tests (data tests skip if artifacts are missing)
python scripts/build_notebook.py notebooks/sources/03_detector_training.py notebooks/03_detector_training.ipynb --run
```

Every stage stores a record in `data/processed/detection/stages/<stage>.json` with a hash of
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
  (`core.detection.data.load_period` loads one extra day and slices).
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

## 3. Attacks (`core/detection/attacks.py`)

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

## 4. The nominal reference (`core/detection/reference.py`, fitted on 2022)

Per variable, on the model-space values x (rain: log1p):

- **Static offsets**: each station's mean difference from the area mean.
- **Kriging.** Σ = covariance of the offset-removed anomalies (every 3rd step), plus a ridge
  0.01 × trace(Σ)/S on the diagonal. Ordinary kriging with unknown mean gives
  Q = Σ⁻¹ − Σ⁻¹11ᵀΣ⁻¹ / (1ᵀΣ⁻¹1). The leave-one-out residual of station i is
  `rᵢ = (Q z)ᵢ / Qᵢᵢ` = zᵢ minus the best linear prediction from all other stations (proved
  numerically in `tests/test_detection.py`). Rows with missing stations use Q of the available
  subset. The ridge trades sensitivity against leakage of an attack into the neighbours' residuals.
- **Disc scan** (T, RH). 463 unique discs (radius 1.5, 3, 6 km, ≥ 3 stations). For disc D the GLR
  statistic `S_D = 1_Dᵀ Q z / √(1_Dᵀ Q 1_D)` is standardised by its 2022 standard deviation; a
  station's `scan` feature is the largest |S_D| among the discs containing it. When stations are
  missing (at least 10 present), the weights are rebuilt from Q of the present stations and each disc
  keeps its present members (skipped below 3), so one silent station does not blank the scan for all.
- **6-NN median** and **far reference** (median of stations > 8 km away): robust references that a
  local attack cannot pull along. With missing neighbours the median and spread use the present ones
  (at least 3 of 6). On complete rows both rules give exactly the old values; the 2022-2024 data has
  no gaps, so every published result is unchanged.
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

## 5. Features (`core/detection/features.py`)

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

Numbers in brackets refer to the sections of the EDA notebook (`notebooks/02_station_eda.ipynb`).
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

## 6. Models (`core/detection/models.py`)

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

## 7. Calibration, network check and decision (`calibration.py`, `network_check.py`, `decision.py`)

**p-values.** Each model's score is turned into an empirical p-value `p = (1 + #{calibration ≥ s}) / (n + 1)`,
per variable, from one of three tails:

- **pooled**: the nominal scores of the 13 calibration blocks (every 2nd step);
- **seasonal**: the calibration blocks of the same season (DJF, MAM, JJA, SON; a season with fewer
  than 20 000 scores falls back to pooled);
- **rolling**: the nominal scores of the 28 days before the scored block. The nominal scores of every
  14-day block go into a score bank (`data/processed/detection/bank/`) and each block is calibrated on
  the two blocks before it, as an operator recalibrating every two weeks on data already cleared. It
  follows slow sensor drift: the WegenerNet − GeoSphere RH difference moved by +1.2 % from 2022 to 2023.
  RH is required to use it; T and rain may choose it.

**Network check** (`core/detection/network_check.py`). A network-wide bias moves every WegenerNet reference with it,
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

## 9. Live scoring (`core/detection/live.py`, `core/detection/detector.py`)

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
the family with the strongest evidence and the five largest evidence features. `core/detection/detector.py` feeds the
scorer from Layer 2's output and returns the Layer 4 rows (`time, site_id, variable, p_value, alert,
station_alert, network_alarm`): `alert` is the rule's decision, `station_alert` the station detector
alone and `network_alarm` the network check. Layer 4 withholds every alerted value but counts only
station alerts against a station.

## 10. Results

All numbers come from `reports/detection/` (one full run; stage times in `run_log.txt`). Point metrics
count every changed value of every attack (one station, one variable, one 5-minute step).

### 10.1 Selected rule on 2023 validation

| Variable | Model, calibration, confirmation, α | F1 | Precision | Recall | False episodes / stream-day |
|---|---|---:|---:|---:|---:|
| T | Extra Trees, seasonal, direct, 3·10⁻⁴; network check 5.5 | 0.363 | 0.787 | 0.236 | 0.050 |
| RH | HistGradientBoosting, rolling, hybrid, 10⁻³; network check 5.0 | 0.638 | 0.775 | 0.543 | 0.055 |
| Precip | HistGradientBoosting, seasonal, hybrid, 10⁻⁵ | 0.942 | 0.963 | 0.923 | 0.002 |
| all | | 0.576 | 0.781 | 0.457 | 0.035 |

The RH rate is just above the 0.05 budget: the station detector gives 0.042, and the network check
0.012 on the validation blocks against 0.006 per day on all of 2023, the figure its threshold was set
on.

### 10.2 2024 test (run once, frozen rule)

437 attacks of 17 families in 26 two-week episodes, with sizes and seeds not used in development.

| Variable | F1 | Precision | Recall | False episodes / stream-day |
|---|---:|---:|---:|---:|
| T | 0.482 | 0.806 | 0.344 | 0.034 |
| RH | 0.519 | 0.743 | 0.399 | 0.064 |
| Precip | 0.919 | 0.971 | 0.873 | 0.001 |
| all | **0.513** | **0.760** | **0.387** | **0.033** |

- **Events:** 86 % of attacks get at least one alert while they run. Median delay from attack start to
  first alert: 5 min (quartiles 0 and 37.5 min, 90th percentile 236 min).
- **False alarms:** 0.033 false episodes per stream-day over the 465 streams, about 15 per day across the
  network. RH is over budget in 2024 (0.064): its station detector gives 0.041, and the network check
  0.024 (8 false alarms in 338 days, each one counted on all 155 RH streams).
- **Three ways of counting** (`test_metric_views.csv`): strict point F1 0.513; point-adjusted F1 0.858
  (any alert inside an attack counts the whole attack as found, common in the literature and shown only
  for comparison); event recall 0.858.
- **Baselines** (all variables, F1): selected 0.513, Extra Trees alone 0.220, HistGradientBoosting alone
  0.215, unsupervised scores alone 0.168, Isolation Forest 0.010. Network bias holds 86 % of the changed
  points in 2024. Without it the baselines score 0.775, 0.777, 0.451 and 0.059, and the selected
  station detector 0.777. (The selected rule shows precision 0.45 on that subset only because the network
  check's alerts during network-bias attacks stay counted as false while their hits are removed.)

### 10.3 Per attack family (2024, selected rule)

| Family | Attacks | Event recall | Point recall | Median delay (min) |
|---|---:|---:|---:|---:|
| invalid_range | 26 | 1.00 | 1.00 | 0 |
| rain_inject | 26 | 1.00 | 0.99 | 5 |
| stuck | 24 | 1.00 | 0.97 | 20 |
| noise | 26 | 0.96 | 0.95 | 5 |
| offset | 24 | 0.83 | 0.86 | 0 |
| cycle_shaped | 26 | 0.88 | 0.85 | 0 |
| gain | 26 | 1.00 | 0.81 | 0 |
| spike | 25 | 0.76 | 0.77 | 0 |
| intermittent_offset | 26 | 0.88 | 0.73 | 0 |
| multi_offset | 26 | 0.96 | 0.70 | 0 |
| realistic_replace | 26 | 0.88 | 0.67 | 40 |
| drift | 26 | 0.96 | 0.60 | 260 |
| rain_suppress | 26 | 0.54 | 0.60 | 12.5 |
| multivariate | 26 | 0.85 | 0.58 | 0 |
| flatline | 26 | 0.69 | 0.50 | 60 |
| rain_scale | 26 | 0.65 | 0.44 | 15 |
| network_bias | 26 | 0.73 | 0.33 | 35 |

What is missed: small sizes (±0.75 °C or % offsets and spikes), rain changes in light rain (a factor of
0.5 is found in 2 of 7 attacks), slow drifts in their first hours, and network biases of ±1 or less.

### 10.4 Network check

Without the network check the selected rule finds 2.7 % of network-bias points; with it, 33 %. It
finds every bias of ±10 but almost none of the points of biases of ±1 or less. It costs 3 false alarms on T and 8 on RH in
2024 (338 days).

### 10.5 Families never seen in training (leave-one-family-out, 2023 validation)

Each family is removed from training in turn and the models retrained (`lofo.csv`). Mean drop in point
recall: 0.14; 0.06 when the unsupervised detector is added as a safety net (union at a strict α).

| Largest drops | Trained | Left out | Left out + unsupervised |
|---|---:|---:|---:|
| Precip rain_inject | 0.97 | 0.12 | 0.94 |
| Precip rain_scale | 0.78 | 0.09 | 0.79 |
| T noise | 0.99 | 0.48 | 0.49 |
| RH noise | 0.84 | 0.36 | 0.38 |
| Precip rain_suppress | 0.75 | 0.27 | 0.52 |
| RH multi_offset | 0.53 | 0.30 | 0.32 |
| T multi_offset | 0.47 | 0.26 | 0.37 |
| RH spike | 0.80 | 0.60 | 0.60 |
| RH drift | 0.48 | 0.31 | 0.31 |

The other 20 family–variable pairs lose less than 0.07. Rain detection depends most on having seen the
attack. The unsupervised scores recover it, but on validation the union costs more precision than it adds
recall (section 7), so the frozen rule has no union.

### 10.6 Evasion: how small can an attack be? (2023 validation)

One station (or a disc of stations, or the whole network) per attack, 6 h, sizes swept (`evasion.csv`).
Smallest size found in at least 80 % of attacks, against the chance rate (the same windows without
attack):

| Attack | Smallest size found in ≥ 80 % | Chance rate | Point recall at that size |
|---|---|---:|---:|
| T offset | 1 °C (83 %) | 0 | 0.61 |
| T drift (6 h ramp) | 1 °C (80 %) | 0 | 0.49 |
| T spike | 1.5 °C (92 %) | 0 | 0.92 |
| T offset, all stations within 3 km | 1 °C (82 %) | 0.09 | 0.12 |
| T offset, all stations within 6 km | 1 °C (100 %) | 0.08 | 0.07 |
| T network bias (all 155 stations) | 2 °C (100 %) | 0.55 | 0.23 |
| RH offset | 6 % (89 %) | 0 | 0.62 |

A 0.5 °C offset on one station is found in half of the attacks, 0.25 °C in 42 %; a shift of the whole
network by 1 °C or less is not found above chance.

### 10.7 Live scoring and cost

- **Live = batch.** The 5-minute live scorer (`core/detection/live.py`, used by `core/detection/detector.py`) reproduces
  the batch features within 8·10⁻⁶ and the same alerts on all 255 compared snapshots.
- **Latency:** 0.50 s per 5-minute tick for all 155 stations and 3 variables (95th percentile 0.54 s) in
  a fresh process on an otherwise idle laptop (`live_memory.json`; about 1.1 s while the Docker demo runs
  alongside); 4 ms per tick in batch over a whole episode.
- **Memory:** live scorer 1.3 GB peak resident (0.78 GB after loading models, reference and tails); the
  test stage 3.7 GB. Models on disk: 107 MB for Extra Trees, 1.5 MB for HistGradientBoosting; nominal
  tails 339 MB on disk, 5 MB kept in memory.
- **Run time:** about 1 h 40 min for all stages on an 8-core laptop CPU, 14 GB RAM.

### 10.8 Protocol

Training used 2022 only, calibration and selection 2023 only; the `test` stage reads 2024 once, after
`freeze` has hashed the selection and every file it depends on, and refuses to run if one changed. The
2024 data were part of the data exploration (yearly statistics of 2022–2024), so the authors had seen
them; no stage before `test` reads them.

## 11. Module map

| Module | Contents |
|---|---|
| `common.py` | config, paths, `steps()`, seasons, hashing, logging |
| `data.py` | episodes, splits, interval-start ownership |
| `ops.py` | rolling windows, unchanged runs, ordinary-kriging LOO (plain and robust), robust scales, neighbour statistics and disc scan that tolerate missing stations |
| `reference.py` | everything fitted on nominal 2022 data |
| `features.py` | the 47 features, unsupervised components and family scores |
| `attacks.py` | the 17 attack families and the evasion-sweep placement |
| `models.py` | training-set sampling, model fitting, scoring |
| `calibration.py` | empirical tails (pooled, seasonal, rolling), truncated tails, nominal score bank |
| `decision.py` | direct / hybrid confirmation, union rule, network alarm |
| `network_check.py` | network-wide bias check against GeoSphere Austria stations |
| `metrics.py` | point, false-episode and event metrics |
| `stages.py` | the cached stages and the command line |
| `live.py` | snapshot scorer, live-vs-batch check, Layer 4 hand-off |
| `detector.py` | run time: Layer 2 output to the detector's arrays (`Snapshot`), the Layer 4 rows and alert explanations (`Detector`) |
