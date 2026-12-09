# Jury guide

How to install the system, check it, train and test the detector, attack it with your own data, and run
the four layers with the dashboard. The last part explains every output.

## What the system does

Track 2 (false-data injection), in-situ sensing segment. The data are the 5-minute WegenerNet grids of
the Feldbach region (Austria), sampled every 1.5 km into **155 stations** with **3 variables**: air
temperature (°C), relative humidity (%) and precipitation (mm per 5 min).

| Layer | Question it answers | Code |
|---|---|---|
| 1. Provenance | Did this reading come, unchanged and in order, from the station that signed it? | `core/provenance/` |
| 2. Processing | Is it physically valid, and how does it compare with its own past and its neighbours? | `core/processing/stations.py` |
| 3. Detection | Is a correctly signed reading plausible, given the weather at every other station? | `core/detection/` |
| 4. Response | Which stations can be trusted, and which values may be released? | `core/response/`, `dashboard/` |

A signature proves who sent a reading, not that it is true: a tampered sensor signs false values with a
valid key. Layer 3 is there for that case. Every 5 minutes it returns, per station and variable:

- a **p-value**: the share of nominal scores at least as extreme. Small means unusual; it is not the
  probability of an attack;
- an **alert**: yes or no, from a rule per variable chosen on 2023 data and frozen before the 2024 test.

It computes 47 causal features per reading (past values only: the station against its neighbours by
kriging, a scan for clustered shifts, climatology, the physical link between T and RH) and scores them
with one model per variable. A network check compares the whole network with five independent GeoSphere
Austria stations, which catches a shift applied to every station at once. Design and results:
[layer3-detection.md](layer3-detection.md).

## What you need

**Shortcut:** with only Docker installed, `docker compose up -d` runs the live demo (MQTT broker, signing
stations, Layer 1 receiver, the four layers on 12 h of real data, and the dashboard). See
[docker.md](docker.md). The steps below are the full native walkthrough.

| | Tested with |
|---|---|
| OS | Linux. Layers 1–2 also have Windows instructions ([windows.md](windows.md)) |
| Python | 3.14 |
| CPU / RAM | 8-core laptop CPU (16 threads), 14 GB RAM. No GPU, no cloud service, no paid API |
| Disk | 42 GB for the three years of 5-minute files, 4 GB for the station cache, models and replays |
| Time | About 1 h 40 min to train, calibrate, select and test the detector once (8-core laptop CPU, 14 GB RAM); every stage is cached afterwards |

## 1. Install

From the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate                      # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.txt
python -m pip install -r requirements-detector.txt -r requirements-dashboard.txt -r requirements-wegenernet.txt
python -m pip install -e . --no-deps           # lets the notebooks import the project
```

## 2. Check that everything works (no data needed)

```bash
python -m pytest -q tests
```

Expected without the data: **241 passed, 18 skipped** (about 2 minutes). Each skipped test says why: 11 need a local
Mosquitto broker (`--run-broker`), the others need the data or a trained detector (section 4 and 5). Once
both exist the same command gives **248 passed, 11 skipped** (`reports/test-results.txt`). Among the tests:

- `tests/test_detection.py`: no feature uses a future value (changing a later value never changes an
  earlier feature), and the live scorer gives the batch result exactly;
- `tests/test_station_layers.py`: the station data sent through Layers 1 and 2 reach Layer 3 bit for bit;
- `tests/test_response.py`, `tests/test_dashboard.py`: Layer 4 states, network alarms, restart,
  audit chain and anchor, dashboard.

## 3. Layer 1 under attack (no data needed, a few seconds)

```bash
python -m scripts.demo_offline          # sign, verify and process readings with temporary keys
python -m scripts.demo_attacks          # record attacks: tamper, replay, gap, reorder, chain break, false data
```

`demo_attacks` runs six record attacks and prints the verifier status of every record: a value changed
after signing gives `bad_signature`, an unregistered key `unknown_sensor`, a resent record `replay`, a
deleted or reordered record `gap`, a broken hash chain `chain_anomaly`. Its eight false-data experiments
(bias, drift, spike, …) all come out `valid`: the values are wrong but correctly signed, which only
Layer 3 can see. Transport over mutual-TLS MQTT and key rotation are in [layer1-2-provenance-processing.md](layer1-2-provenance-processing.md).

## 4. Get the data

1. **WegenerNet Level 2 v8.0, release 2025.1, 5-minute grids (BD)** for 2022, 2023 and 2024: free
   registration at <https://wegenernet.org/portal> (doi:10.25364/WEGC/WPS8.0-2025.1, CC BY 4.0). Unzip each
   year into `data/raw/`:

   ```
   data/raw/WN_L2_BD_v8_2025_1_UTM_TF1_UTC_2022/WN_L2_BD_v8_UTM_TF1_UTC_2022-01-01.nc   (365 daily files)
   data/raw/WN_L2_BD_v8_2025_1_UTM_TF1_UTC_2023/...
   data/raw/WN_L2_BD_v8_2025_1_UTM_TF1_UTC_2024/...                                    (366 daily files)
   ```

2. **GeoSphere Austria TAWES stations**, 10-minute data, for the network check (open data, CC BY 4.0; only
   station ids and dates are sent):

   ```bash
   python scripts/fetch_geosphere.py           # 36 monthly files -> data/external/geosphere/ (a few minutes)
   ```

3. **The 155 stations** (one pixel every 1.5 km whose quality flag is clean at least half of 2022):

   ```bash
   python -c "from adapters.wegenernet import extract; extract()"     # -> data/cache_bd/ (about 5 min)
   ```

## 5. Train, freeze and test the detector

```bash
python -m core.detection.stages all
```

The stages run in order and each is cached: it is skipped while its code, the data loader and
`config/detection.yaml` are unchanged (`--force` reruns). One stage alone: `python -m core.detection.stages lofo`. Progress goes to the terminal and to
`reports/detection/run_log.txt`.

| Stage | What it does | Time |
|---|---|---|
| `reference` | learns from 2022 only: neighbours, kriging covariance, climatology, scales; network check reference | 2.5 min |
| `training_set` | attacks 2022 with 17 families and builds the training rows | 11.5 min |
| `models` | unsupervised scores, Isolation Forest, Extra Trees and HistGradientBoosting per variable | 7.5 min |
| `calibration` | nominal score tails of the 2023 calibration blocks (pooled, per season, and a score bank for rolling calibration) | 4 min |
| `validation` | replays the 2023 validation blocks with and without attacks | 7 min |
| `select` | picks per variable the model, calibration, confirmation and alpha with the best F1 under the false-alarm budget | 3 min |
| `validation_report` | validation tables per variable and family | 1 min |
| `lofo` | retrains without each attack family in turn (are unseen families still caught?) | 31 min |
| `evasion` | attacks sized to stay under each station's own alert threshold | 11 min |
| `freeze` | hashes the selection and every file it depends on into `reports/detection/frozen_manifest.json` | seconds |
| `live` | checks that the 5-minute live scorer gives the batch result | 2.5 min |
| `test` | 2024, once, with the frozen selection; refuses to run if a frozen file changed | 15.5 min |

Then:

```bash
python scripts/detector_reports.py memory      # live scorer memory and time per 5-minute tick
python scripts/detector_reports.py views       # the 2024 result under three ways of counting
python -m pytest -q tests/test_detection.py
```

The results are in `reports/detection/` (listed in the output reference below) and in
[layer3-detection.md § 10](layer3-detection.md#10-results). The notebooks in `notebooks/` show the data and every stage
with figures; `notebooks/03_detector_training.ipynb` reads the cached stages and runs nothing long.

## 6. Attack it yourself

`scripts/try_detector.py` takes one 14-day episode of 2024, applies your attack, and scores the episode
twice with the frozen detector: attacked and as recorded. About a minute per run.

### 6.1 With the attack generator

```bash
python -m scripts.try_detector                                          # +2 °C for 6 h on one station
python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440
python -m scripts.try_detector --family spike --amplitude 1.5
python -m scripts.try_detector --family patch --radius-km 3 --amplitude 1.5   # every station within 3 km
python -m scripts.try_detector --family network_bias --amplitude 1           # all 155 stations
python -m scripts.try_detector --family stuck --variable RH --station grid_y113_x053
python -m scripts.try_detector --family rain_scale --amplitude 4
python -m scripts.try_detector --family realistic_replace --days-back 2      # replays real data of 2 days earlier
```

Families: `offset`, `drift`, `spike`, `noise`, `flatline`, `stuck`, `patch`, `gain`, `intermittent_offset`,
`realistic_replace`, `cycle_shaped`, `network_bias`, `rain_scale`, `rain_suppress`, `rain_inject`,
`invalid_range`, `multivariate` (T and RH together, consistent with their physical link). Options:
`--variable T|RH|Precip`, `--amplitude` (°C or % for value attacks, a factor for `gain` and rain scaling,
mm/h for `rain_inject`), `--station` (id or index), `--episode` (0–25; 5 = 11–25 March), `--start-hour`
(after the 24-hour warm-up), `--minutes`. Station ids are listed in `data/cache_bd/selection.parquet`.

Example output:

```
Episode test-05: 2024-03-11 00:00 -> 2024-03-25 00:00 UTC, 155 stations, 3 variables
Attack: offset +2 degC on T at grid_y083_x113, 2024-03-13 12:00 -> 2024-03-13 18:00 UTC (360 min, 72 steps)
Values actually changed: 72 of 72

Attacked stream (T):
  alerted points during the attack : 72 of 72 changed (100%)
  detected                         : YES, first alert 0 min after the first changed value
  lowest p-value                   : 9.8e-07 (alert when p <= 0.0003; extra_trees, seasonal calibration, direct)
  network check                    : no alarm (largest score 0.8, threshold 5.5)
  evidence at the first alert      : temporal 1.7, spatial 2.7, physics 2.0 (unsupervised family scores; 1 = nominal 99.9th percentile)

Everywhere else (false alarms):
  attacked replay, unchanged points : 804 alerts on 1,740,888 scored points
  recorded replay (no attack)       : 804 alerts on 1,740,960 scored points
```

### 6.2 With your own values (a held-out attack)

Any attack that can be written as values works: export a window of recorded values, change them however
you like, and score the result.

```bash
python -m scripts.try_detector --export local/window.csv --station grid_y083_x113 --start-hour 60 --minutes 360
# edit local/window.csv (columns time, site_id, variable, value)
python -m scripts.try_detector --replace-csv local/window.csv
```

The file has one row per value: `time` (the 5-minute interval end, UTC, as in the Layer 3 output),
`site_id`, `variable` (`T`, `RH` or `Precip`) and `value` (°C, %, mm per 5 min). Rows may cover several
stations and variables; rows you leave unchanged, or whose value is empty, keep the recorded value. All
times must fall in one 2024 episode and after its first 24 hours. The same file runs through all four
layers with `scripts/demo_end_to_end.py --replace-csv` (section 7).

## 7. The four layers end to end, and the dashboard

```bash
python -m scripts.demo_end_to_end                                    # 12 h of 2024-03-05, about 5 min
python -m dashboard.app --db local/demo-audit-log.sqlite3           # open http://127.0.0.1:8000
```

The dashboard, HawkEye, opens on a landing screen once per browser session: press the name to enter
(Escape skips it). `--pace 2` makes the demo write one interval every 2 seconds, so the dashboard can be
watched while the attacks unfold; the Docker demo does this and restarts by itself ([docker.md](docker.md)).

Every reading of the 155 stations is signed at its station and checked by the real verifier (Layer 1,
public offline test keys), validated and aligned (Layer 2), scored by the frozen detector (Layer 3) and
turned into a trust decision with a hash-chained audit log (Layer 4). Three attacks run meanwhile:

| Station | Attack | Who catches it |
|---|---|---|
| `grid_y083_x113` | +2 K on temperature for 6 hours, added before signing (valid signatures) | Layer 3, then Layer 4 quarantines the station |
| `grid_y113_x053` | three readings altered in transit | Layer 1 (bad signature) |
| `grid_y038_x158` | one authentic old record sent again | Layer 1 (replay) |

What to expect (`local/demo-audit-log.sqlite3`, 22,635 audit entries, chain and anchor verified):

- `grid_y083_x113`: Layer 3 alerts on 61 of the 72 attacked intervals and nowhere else in the network.
  The station turns suspicious at 03:00 (60 min into the attack) and is quarantined at 04:20 (140 min);
  from then on its values are imputed from 6 trusted neighbours. Anomaly quarantine ends on its own once
  its alerts leave the 24-hour window.
- `grid_y113_x053`: the three forged readings fail their signature at 05:00–05:05. Three failures within
  2 hours quarantine the station; only an analyst can release it (`/release`).
- `grid_y038_x158`: the replayed record is rejected as `replay`. One failure flags the station but does
  not quarantine it.
- The other 152 stations stay trusted for the 12 hours.

The overview shows 153 of 155 stations trusted, the alert and failure counts, and the timeline; the
station pages show raw against released values, the alert counts against their thresholds, and Layer 3's
evidence for each alert. To release `grid_y113_x053`, start the dashboard with `CIS_RELEASE_TOKEN` set,
run the demo with the same value, and use `/release` while it runs: Layer 4 applies the request at its
next tick.

Your own attack instead of these three (the file format of section 6.2):

```bash
python -m scripts.demo_end_to_end --replace-csv local/window.csv
```

Your values replace the recorded ones at the station, before signing, as a compromised sensor would send
them. The demo starts at 00:00 of the first day in the file and runs until 2 hours after its last row.
The dashboard pages are described in [layer4-response.md](layer4-response.md#dashboard).

## 8. Layer 4 thresholds

```bash
python -m evaluation.layer4_thresholds         # needs the test stage; about 8 min
```

Measures how many Layer 3 alerts, over which window, should make a station suspicious or quarantined,
on the 2023 validation replays, then applies the chosen rule once to 2024. Method and result:
[layer4-thresholds.md](layer4-thresholds.md).

## Output reference

### Layer 3 in Python

```python
from core.detection.detector import Detector, Snapshot

detector = Detector.from_disk()            # frozen selection, models and calibration tails
snapshot = Snapshot(site_ids, quantities)  # one 5-minute interval of Layer 2 output
snapshot.start(end)                        # interval end, aware UTC datetime
snapshot.add_window(window)                # one FeatureWindow per station (StationEngine.process)
rows = detector.push(snapshot)             # pandas DataFrame, empty during the first 24 hours
```

| Column | Meaning |
|---|---|
| `time` | Interval end (UTC), the timestamp of the readings |
| `site_id` | Station, `grid_yYYY_xXXX` (row and column of its 100 m pixel); the same id in all four layers |
| `variable` | `temperature_c`, `relative_humidity_pct` or `precip_mm_5min` |
| `p_value` | Empirical p-value of the selected score against nominal scores, `(1 + #nominal ≥ score) / (n + 1)`. Missing when the reading cannot be scored (missing, rejected by Layer 1, flagged, or its history incomplete) |
| `alert` | `True` when the frozen rule fires for this reading: the station detector or the network check. Layer 4 never releases an alerted value raw |
| `station_alert` | The station detector alone (p-value and confirmation rule): evidence against this station, which Layer 4 counts |
| `network_alarm` | The network check fired for this variable: the whole network disagrees with the GeoSphere stations. It sets `alert` on every station; Layer 4 withholds the variable network-wide but blames no station |

`detector.explanations()` gives, for every alert of the last interval, the evidence: the rule that
fired, the network score, the strongest of the three unsupervised families (temporal, spatial, physics)
and the five largest evidence features. A network-check alarm gives one extra entry per variable with
`station: None`, the network score and its threshold. The demo writes them to the audit log
(`layer3_alert`, `layer3_network_alarm`).

The frozen rule (`reports/detection/selection.json`):

| Variable | Model | Calibration | Confirmation | α | Network check threshold | Validation 2023: F1 (precision / recall) | False episodes per stream-day |
|---|---|---|---|---:|---:|---|---:|
| T | Extra Trees | seasonal | direct | 3·10⁻⁴ | 5.5 | 0.363 (0.787 / 0.236) | 0.050 |
| RH | HistGradientBoosting | rolling | hybrid | 10⁻³ | 5.0 | 0.638 (0.775 / 0.543) | 0.055 |
| Precip | HistGradientBoosting | seasonal | hybrid | 10⁻⁵ | none | 0.942 (0.963 / 0.923) | 0.002 |

Calibration: the nominal scores the p-value is computed against (seasonal = the 2023 calibration blocks of
the same season; rolling = the nominal scores of the 28 days before, recalibrated every two weeks). Confirmation: direct = alert when
p ≤ α; hybrid = at once when p ≤ α/10, otherwise when p ≤ α at this step and at a recent one. The RH
false-episode rate, 0.055, is just above the 0.05 budget: the station detector stays at 0.042, and the
network check adds 0.012 on the validation blocks (its threshold was set on all of 2023, where it gives
0.006 false alarms per day). Details: [layer3-detection.md](layer3-detection.md).

### Files in `reports/detection/`

| File | Content |
|---|---|
| `selection.json` | The frozen rule per variable, its validation result, the baselines and the network check |
| `frozen_manifest.json` | SHA-256 of the selection and of every file it depends on; the test stage refuses to run if one changed |
| `validation_leaderboard.csv` | Every candidate rule tried on 2023 validation, with its F1, precision, recall and false-alarm rate |
| `validation_by_variable.csv`, `validation_by_family.csv`, `validation_events.csv` | 2023 validation: per variable, per attack family, per attack |
| `test_by_variable.csv`, `test_by_family.csv`, `test_events.csv` | The same for 2024 |
| `test_metric_views.csv` | 2024 counted per point, per event and per alarm |
| `lofo.csv` | Recall per family when that family is left out of training |
| `evasion.csv` | Detection of attacks sized to stay under the station's threshold |
| `live_report.json`, `live_memory.json`, `test_resources.json` | Live scorer agreement with batch, time per tick, memory |
| `network_thresholds.csv` | Network check: false alarms per day for each threshold on 2023 |
| `reference_report.json`, `models_report.json`, `training_set.json`, `calibration_counts.json` | What each stage learned or counted |
| `run_log.txt` | Every stage run with its timing |

### Metrics

A point is one station, one variable, one 5-minute step. The first 24 hours of each 14-day episode are
warm-up and not scored.

| Metric | Definition |
|---|---|
| precision | alerts on changed values / all alerts. Depends on how many attacks were injected, so it is not a deployment number |
| recall | alerted changed values / all changed values; unscored ones count as missed |
| F1 | harmonic mean of the two |
| false episodes per stream-day | on the replay without attacks: runs of consecutive alerts on one station and variable, per day of that stream. Budget 0.05 (one per stream every 20 days) |
| event detected | at least one changed value of the attack alerted during the attack |
| delay | minutes from the attack start to its first alert |

### `try_detector` output

For each attacked variable: alerted points during the attack, whether and after how long it was detected,
the lowest p-value against the rule's alpha, the network check, and the family scores at the first alert
(1 = the 99.9th percentile of nominal data). Then the alerts outside the attack, with and without it.
`--csv FILE` saves the attacked stations from 6 h before to 6 h after: `time, site_id, variable, nominal,
observed, changed, p_value, alert`.

### Layer 4 decisions

Per station and 5-minute tick, a `TrustDecision`: `state` (trusted / suspicious / quarantined), `cause`
(provenance or anomaly), `category` (`provenance_failure` and `authentic_but_suspicious` are reported
separately, plus `nominal` and `unscored`), `actions` (flag, quarantine, impute, notify), alert counts, an
`explanation`, and per variable the Layer 1 status, raw value, p-value, alert and the value released
downstream (`raw`, `imputed` from trusted neighbours, or `withheld`). See [layer4-response.md](layer4-response.md).

## Limitations

- **RH false alarms** are above budget on 2024: 0.064 false episodes per station-variable-day against
  0.05 (T 0.034, rain 0.001). More than a third of it comes from the network check.
- **Small attacks pass:** single-station offsets below about 0.5 °C or 4 % RH, spikes below 1 °C, rain
  changes in light rain, and network-wide shifts of 1 °C or less ([layer3-detection.md § 10.6](layer3-detection.md)).
- **Slow attacks are found late:** drift, flatline and replayed data need 1–5 hours (median).
- **Families never seen in training** lose 0.14 point recall on average; rain detection depends most on
  having seen the attack.
- **Synthetic attacks:** every Layer 3 attack is generated and injected into real data. Section 6.2 lets
  you test any other.
- **2024 was explored** in the data exploration notebooks; no stage before `test` reads it.
- **Layer 4** thresholds were measured on the same synthetic attacks; short attacks (spikes, most 1-hour
  attacks) end before quarantine and only make the station suspicious.
- **Trust anchor in software:** keys are files; there is no hardware security module.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `FileNotFoundError: data/raw/WN_L2_BD_...` | The yearly folders are not in `data/raw/` under the names of section 4 (`source_glob` in `config/data.yaml`) |
| `Extraction config changed; use force=True to rebuild` | `config/data.yaml` changed after the cache was built: `extract(force=True)` |
| `Freeze first: the test runs only against a frozen selection.` | Run `python -m core.detection.stages all` (or the stages up to `freeze`) |
| `Frozen files changed after selection: [...]` | A file the selection depends on changed after the freeze. Restore it, or rerun the stages from validation |
| `no source file for ...` (demo) | The demo day is not in `data/raw/`; choose another `--day` |
| `unknown station ...` | Station ids are `grid_yYYY_xXXX` and listed in `data/cache_bd/selection.parquet` |
| `the attack must start after the 24-h warm-up ...` | `--start-hour` must be at least 24 and the attack must end inside the 14-day episode |
| `Audit log not found` (dashboard) | The demo has not written its log yet, or a Docker cycle is restarting; the page reloads itself every 5 s |
| `bind: address already in use` (Docker) | Port 8000 is taken: set `DASHBOARD_PORT` in `.env` |
| A release request is logged as `analyst_release_ignored` | Layer 4 runs with another `CIS_RELEASE_TOKEN` than the dashboard (in Docker: set it in `.env`) |
| `The attack changed nothing here` | E.g. rain scaling in a dry spell, or RH already at 100 %: choose another start, station or episode |
