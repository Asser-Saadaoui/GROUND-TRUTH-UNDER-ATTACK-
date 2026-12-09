# Attack catalogue

Every attack the system is tested against, what it does to the data, which layer catches it, and what it
would corrupt downstream if it reached the analyst.

## Category A — false values with a valid signature (Layer 3 must catch)

A compromised or physically tampered station signs false values with its own key, so Layer 1 accepts
them. These are the 17 families of `core/detection/attacks.py`, injected into real 5-minute data. A value
counts as attacked only if it actually changed. Durations are 1 h, 6 h, 24 h or 48 h (spikes 5–15 min).
Test sizes (2024) differ from the development sizes: T ±0.75, 1.5, 3 °C and RH ±7.5, 15 %, against
±0.5, 1, 2, 4 °C and ±5, 10, 20 %.

The last three columns are the 2024 test with the frozen rule (`reports/detection/test_by_family.csv`):
event recall = share of attacks with at least one alert while they run; point recall = share of their
changed values alerted; delay = median minutes from the attack start to the first alert.

| Family | Variable | What changes | Evidence that catches it | Downstream harm | Events | Event recall | Point recall | Delay (min) |
|---|---|---|---|---|---:|---:|---:|---:|
| `offset` | T or RH | + a for the duration | kriging residual against neighbours, step at onset | biased ground truth for satellite land-surface temperature and humidity products | 24 | 0.83 | 0.86 | 0 |
| `drift` | T or RH | ramps linearly to + a | kriging residual as the ramp grows, climatology | slow bias that calibration against the station absorbs | 26 | 0.96 | 0.60 | 260 |
| `spike` | T or RH | + a for 1–3 steps | step change and AR residual (temporal) | false extremes, spurious alerts downstream | 25 | 0.76 | 0.77 | 0 |
| `noise` | T or RH | + N(0, a²) | short-term variability against the station's own norm | noisier ground truth, wider validation errors | 26 | 0.96 | 0.95 | 5 |
| `flatline` | T or RH | mean of the previous 30 min, part of the variation kept | variance and unchanged-run statistics, neighbours keep moving | hides real events (fronts, storms) | 26 | 0.69 | 0.50 | 60 |
| `stuck` | T or RH | frozen at the last value | unchanged run longer than the station's nominal p99.9 | hides real events | 24 | 1.00 | 0.97 | 20 |
| `multi_offset` | T or RH | + a on every station of a 1.5 / 3 / 6 km disc | disc scan and the stations outside the disc | a regional bias that neighbour checks alone accept | 26 | 0.96 | 0.70 | 0 |
| `gain` | T or RH | station mean + g × (x − mean) | daily amplitude against neighbours | exaggerated or damped daily cycle | 26 | 1.00 | 0.81 | 0 |
| `intermittent_offset` | T or RH | + a in on/off blocks of 2–6 h | steps at each switch, kriging residual | intermittent bias, hard to reproduce | 26 | 0.88 | 0.73 | 0 |
| `realistic_replace` | T or RH | the station's own values of 1–7 days earlier | disagreement with today's neighbours | plausible but wrong weather | 26 | 0.88 | 0.67 | 40 |
| `cycle_shaped` | T or RH | + a, stronger at the daily maximum | kriging residual, climatology | distorted daily cycle | 26 | 0.88 | 0.85 | 0 |
| `network_bias` | T or RH | + a on all 155 stations | network check against 5 GeoSphere Austria stations | the whole network biased; internal references move with it | 26 | 0.73 | 0.33 | 35 |
| `rain_scale` | rain | × 0.5 / 2 / 4 during real rain | rain at neighbours, the disc scan | wrong rain totals, false or missed flood signals | 26 | 0.65 | 0.44 | 15 |
| `rain_suppress` | rain | × 0 / 0.1 / 0.25 during real rain | neighbours wet, station dry | missed rain events | 26 | 0.54 | 0.60 | 12.5 |
| `rain_inject` | rain | + 1 / 2 / 4 mm/h on a dry station | neighbours dry, RH not saturated | false rain events | 26 | 1.00 | 0.99 | 5 |
| `invalid_range` | RH | + 110 % (impossible) | physical range | impossible values reach the archive | 26 | 1.00 | 1.00 | 0 |
| `multivariate` | T and RH | T + a and RH moved consistently (−0.92 %/°C) | kriging residuals of both variables; the T–RH relation itself is kept | a consistent false weather state | 26 | 0.85 | 0.58 | 0 |

The network check (`core/detection/network_check.py`) is the only reference an attacker inside the WegenerNet feed
cannot move: five GeoSphere Austria stations of another operator. It exists for `network_bias`, which
moves every internal reference together with the stations.

Hard cases by design: `multi_offset` (the neighbours move too), `realistic_replace` (real 5-minute
behaviour, only disagreement with today's neighbours reveals it), `cycle_shaped` (follows the daily
cycle), `network_bias` (no internal reference sees it). The evasion stage measures, per attack type, the
largest size that still goes unnoticed ([layer3-detection.md § 10](layer3-detection.md#10-results)).

## Category B — record faults in transit (Layer 1 must catch)

| Family | What changes | Layer 1 status |
|---|---|---|
| `tamper_value` | reading altered after signing | `bad_signature` |
| `replay` | old authentic record sent again | `replay` |
| `drop` | record(s) removed | `gap` (on the next kept record) |
| `reorder` | records swapped | `gap` / `replay` |
| `shift_timestamp` | timestamp changed | `bad_signature` |
| topic hijack (live broker) | a station's own TLS identity publishes on another station's topic | refused by the broker ACL; never reaches Layer 1 |

## Category C — stored-data faults (Layer 1 must catch)

| Family | What changes | Layer 1 status |
|---|---|---|
| `rewrite_stored` | stored reading edited after verification | `bad_signature` (stage: storage) |
| `unknown_sensor` | record from an unregistered station id | `unknown_sensor` |

## Category D — attacks on the response and its records (Layer 4 must resist)

| Attack | What it tries | What happens | Test |
|---|---|---|---|
| Release row written straight into the audit database | free a quarantined station without an analyst | no valid HMAC under `CIS_RELEASE_TOKEN`: logged `analyst_release_ignored`, station stays quarantined | `test_response.py` |
| Cross-site release request | make an analyst's browser release a station | refused with 403 (Origin and Sec-Fetch-Site checked) | `test_dashboard.py` |
| Audit entry edited | rewrite a past decision | SQLite triggers refuse it; forced, the chain breaks and every page shows a red banner | `test_response.py`, `test_dashboard.py` |
| Newest audit entries deleted | erase the latest decisions | the chain alone stays valid; the HMAC head anchor reports `truncated` | `test_response.py`, `test_dashboard.py` |
| Stations silenced | blind the neighbour comparison | neighbour features and disc scan use the stations still reporting | `test_detection.py` |

B and C faults are caught deterministically by the Ed25519 signature, the per-station hash chain and
sequence numbers: about 0.13 ms to verify a record on one laptop core (7,500 per second) and 104 bytes per record. `python -m scripts.demo_attacks`
shows each status; `docker compose run --rm attack` (or `python -m scripts.live_attacks`) runs the topic
hijack and an in-transit tamper against the live broker ([docker.md](docker.md)). After a `gap`, the stream
resumes only by an operator decision (`manage_recovery recover` or `accept-loss`), logged with name and
reason. Category A carries a valid signature (a signature proves *who sent* a reading, not
that it is *true*), which is why Layers 2 and 3 exist. Layer 4 combines both: a Layer 1 failure is
never released and repeated failures quarantine the station until an analyst releases it; repeated
Layer 3 alerts make it suspicious, then quarantined, and its values are imputed from trusted neighbours.
