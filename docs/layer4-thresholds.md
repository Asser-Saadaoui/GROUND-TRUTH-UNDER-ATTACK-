# Layer 4 thresholds

Layer 4 (`core/response/trust.py`) turns two inputs into a station state and a release decision:

- **Layer 1 verdicts** (`ResponseEngine.on_verdict`, the `ProvenancePipeline` L4 sink)
- **Layer 3 rows** (`time, site_id, variable, p_value, alert, station_alert, network_alarm`, from
  `core.detection.detector.Detector`)

All thresholds live in `TrustPolicy`. This file gives each value, why it was chosen and how it was
measured. One tick = one 5-minute interval.

## Summary

| Threshold | Value | Meaning |
|---|---:|---|
| `short_window` | 36 ticks (3 h) | Window for the "suspicious" count |
| `suspicious_alerts` | 2 | ≥ 2 alerted ticks in the last 36 → **suspicious** |
| `trusted_exit_alerts` | 0 | Suspicious → **trusted** once the last 36 ticks hold no alert |
| `long_window` | 288 ticks (24 h) | Window for the "quarantine" count |
| `quarantine_alerts` | 18 | ≥ 18 alerted ticks in the last 288 → **quarantined** (cause: anomaly) |
| `quarantine_exit_alerts` | 6 | Anomaly quarantine → **suspicious** once the last 288 ticks hold ≤ 6 alerts |
| `provenance_window` | 24 ticks (2 h) | Window for counting Layer 1 failures |
| `provenance_quarantine_failures` | 3 | ≥ 3 failures in the window → **quarantined** (cause: provenance) |
| `min_neighbors` | 2 | Usable neighbours needed to impute a value; otherwise it is withheld |

A tick counts as *alerted* when Layer 3's station detector (`station_alert`) fired on at least one of
the station's three variables. Ticks that Layer 3 did not score (warm-up, missing history) are skipped:
they neither add an alert nor push old alerts out of the windows. Layer 1 failures count in the tick
they arrive (only a valid reading stamped later than the tick waits for its own tick), and the failure
window keeps moving while a station sends nothing, so old failures age out of it.

## Decisions taken

1. **Alert counts, not a smoothed score.** Layer 3 alerts on part of the attacked points only (2024
   point recall 0.39 over all families), so a smoothed score settles in between and the station hovers
   near a line. Counting alerts in a window lets scattered alerts add up, while a short burst of false
   alerts stays below the line.
2. **One provenance failure does not quarantine.** Anyone can publish junk under a station's id; Layer 1
   rejects it, but quarantining on that would let an attacker silence any station without a key. One
   failure is flagged, notified and audited; the rejected value is never released, and the station's
   genuinely signed readings keep flowing. Quarantine needs **3 failures within 2 hours**, or a failure
   **in the same tick as a Layer 3 alert**.
3. **Recovery.** Anomaly quarantine ends on its own when the alerts age out. A provenance quarantine
   needs an **analyst release** (dashboard or `ResponseEngine.release(sensor, analyst, reason)`),
   recorded in the audit log with the analyst's name and reason.
4. **Gaps are noted, not counted.** A Layer 1 `gap` is not proof of deletion; it appears in the
   explanation only.
5. **Network alarms are not counted against stations.** The network check fires for a whole variable
   when the network disagrees with the independent GeoSphere stations. Layer 4 then withholds that
   variable at every station while the alarm lasts and audits its start and end, but does not count it
   against any station: a network-wide shift is no single station's fault, and quarantining all 155
   would keep them quarantined for hours after the alarm ends.
6. **Budgets, per station-month on nominal data:** at most **0.1 false quarantines** and at most
   **1 false "suspicious"**.

## How the values were measured

`evaluation/layer4_thresholds.py` uses Layer 3's own alerts, not a model of them:

- **Data.** The detector's 2023 validation replays: 13 two-week episodes, each scored once as recorded
  (nominal) and once with attacks, with the frozen selected rule. Only the station detector's alerts are
  used, as in Layer 4.
- **Candidates.** 96 rules: short window 3 or 6 h, suspicious at 2, 3, 4 or 6 alerts; long window 12 or
  24 h, quarantine at 4, 6, 8, 12, 18 or 24 alerts; exit from quarantine at a third of the entry count.
  Each rule runs through Layer 4's state machine (a test checks that the tool reproduces
  `ResponseEngine` exactly).
- **Measured.** On the nominal replays: false "suspicious" and false "quarantined" entries per
  station-month, and the share of station-time not trusted. On the attacked replays, per station-level
  attack: the share of its attacked stations that are quarantined (or suspicious) while the attack runs,
  and the median time to quarantine. Network-bias attacks are measured separately (see below).
- **Choice.** Among the rules within both budgets, the one that quarantines the largest share of
  attacked stations; within 0.01 of the best share, the fewest false quarantines, then the fastest.

Validation results (2023), best rules within the budgets and a few others:

| Rule (suspicious \| quarantine) | False suspicious / station-month | False quarantines / station-month | Nominal time not trusted | Attacked stations quarantined | Attacked stations suspicious | Median time to quarantine |
|---|---:|---:|---:|---:|---:|---:|
| **2 in 3 h \| 18 in 24 h (chosen)** | **0.77** | **0.093** | **0.8 %** | **67 %** | **88 %** | **97.5 min** |
| 6 in 3 h \| 18 in 24 h | 0.36 | 0.093 | 0.6 % | 67 % | 82 % | 97.5 min |
| 3 in 3 h \| 24 in 24 h | 0.61 | 0.070 | 0.6 % | 65 % | 85 % | 125 min |
| 4 in 6 h \| 12 in 24 h (over budget) | 0.50 | 0.165 | 1.0 % | 73 % | 84 % | 60 min |
| 3 in 6 h \| 6 in 12 h (over budget) | 0.62 | 0.388 | 1.0 % | 82 % | 85 % | 35 min |
| 2 in 3 h \| 4 in 24 h (over budget) | 0.72 | 0.483 | 2.0 % | 84 % | 88 % | 22.5 min |

24 of the 96 rules stay within both budgets; the quarantine budget is the binding one. Every
"18 in 24 h" rule quarantines the same 67 % of attacked stations with the same false quarantines: the
suspicious threshold does not change quarantines. The tool keeps the first of these ties, 2 in 3 h,
which also marks the most attacked stations suspicious (88 %): a suspicious station's values are
already imputed or withheld instead of released. Its cost is 0.77 false "suspicious" entries per
station-month, within the budget; "6 in 3 h" halves that if analysts find it too noisy.

**Exit values.** `quarantine_exit_alerts = 6` and `trusted_exit_alerts = 0` are below the entry values
(18 and 2), so a station does not flap between states on one alert. After an anomaly quarantine, a
clean station returns to suspicious once its last 24 h hold at most 6 alerts, and to trusted once its
last 3 h are clean.

## 2024 test

The chosen rule was then run once on the 2024 test replays (26 episodes, attack sizes and seeds not
used in development; `reports/layer4-thresholds.json`):

| | Validation 2023 | Test 2024 |
|---|---:|---:|
| False suspicious per station-month | 0.77 | 0.67 |
| False quarantines per station-month | 0.093 | 0.066 |
| Nominal station-time not trusted | 0.81 % | 0.66 % |
| Station-level attacks | 200 | 411 |
| Attacked stations quarantined during the attack | 67 % | 64 % |
| Attacked stations suspicious during the attack | 88 % | 84 % |
| Median time to quarantine | 97.5 min | 90 min |
| Quarantines of stations no station-level attack touched, attacked replays | 0.34 per station-month | 0.40 per station-month |

The last line is higher than on nominal data: an attacked station also moves its neighbours'
spatial features, so neighbours collect alerts too. Their values are imputed or withheld for a while,
which costs availability, not safety.

By attack family (2024):

| Family | Attacks | Stations quarantined | Stations suspicious | Median time to quarantine (min) |
|---|---:|---:|---:|---:|
| rain_inject | 26 | 85 % | 100 % | 90 |
| gain | 26 | 81 % | 100 % | 85 |
| intermittent_offset | 26 | 81 % | 92 % | 85 |
| cycle_shaped | 26 | 81 % | 88 % | 85 |
| stuck | 24 | 79 % | 100 % | 105 |
| invalid_range | 26 | 77 % | 100 % | 85 |
| drift | 26 | 77 % | 96 % | 312.5 |
| offset | 24 | 75 % | 83 % | 85 |
| noise | 26 | 73 % | 96 % | 95 |
| realistic_replace | 26 | 73 % | 88 % | 175 |
| multivariate | 26 | 62 % | 85 % | 85 |
| flatline | 26 | 58 % | 65 % | 150 |
| multi_offset | 26 | 51 % | 75 % | 115 |
| rain_suppress | 26 | 31 % | 50 % | 97.5 |
| rain_scale | 26 | 27 % | 69 % | 105 |
| spike | 25 | 8 % | 60 % | 0 |

Attacks shorter than the time to quarantine end first: spikes (5–15 min) and most 1-hour attacks
reach "suspicious" at best. That is the intended trade-off: their values are imputed or withheld while
the station is suspicious, and a few alerts must not take a station out of service.

## Network check alarms

| | Validation 2023 (169 days) | Test 2024 (338 days) |
|---|---|---|
| False alarms, T | 2 (0.36 per month), 0.6 h withheld | 3 (0.27 per month), 2.3 h withheld |
| False alarms, RH | 2 (0.36 per month), 8.3 h withheld | 8 (0.72 per month), 40.3 h withheld |
| Network-bias attacks withheld, T | 1 of 4 | 1 of 9 |
| Network-bias attacks withheld, RH | 4 of 8 | 7 of 17 |

A false alarm withholds one variable at every station (about 0.5 % of RH time in 2024). Network bias
is the hardest family: the GeoSphere check sees large biases (±5 to ±10 °C or %) and misses small
ones; Layer 3's report gives the detail.

## How the provenance values were chosen

Genuine operation produces almost no Layer 1 failures (TLS transport, signed records), so the window can
be generous without adding false quarantines. **3 failures within 24 ticks (2 h)** catches a sustained
forgery within 2 h, while one stray message only flags the station.

## Caveats

- **Synthetic attacks.** The values were measured on attacks injected into real 2023 data. Re-measure
  them on deployment data with the same tool.
- **Restart.** The demo keeps the trust state in memory. A deployment gives the engine an
  `EngineStore` (`core/response/state.py`) so windows and quarantines survive a restart.
- **`trust_score` is for display.** It summarises the same counts on a 0–1 scale
  (`1 − max(0.5·short/2, long/18)`, each term capped at 1, scaled down by recent provenance failures;
  0 under provenance quarantine). The state is decided by the count thresholds, not by the score.

Reproduce: `python -m evaluation.layer4_thresholds` (about 8 minutes; needs the trained detector).
