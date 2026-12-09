# Layer 4: trust and response

Layer 4 decides, for every station at every 5-minute tick, whether the sensor is **trusted**,
**suspicious** or **quarantined**, which actions to take (flag, quarantine, impute, notify) and which
value downstream consumers may receive. Every decision is written to a hash-chained audit log, and an
analyst dashboard, **HawkEye** (FastAPI, plain HTML/CSS), reads that log.

| File | Role |
|---|---|
| `core/response/trust.py` | `ResponseEngine`: the decision rule; `TrustPolicy`: its thresholds |
| `core/response/auditlog.py` | `AuditLog`: append-only SQLite table with its own SHA-256 chain and a head anchor |
| `core/response/state.py` | `EngineStore`: engine state that survives a restart (`ResponseEngine.restore`) |
| `core/response/geo.py` | Station coordinates (UTM 33N grid → longitude/latitude) for the map |
| `core/contracts.py` | `TrustDecision`, `VariableEvidence` |
| `dashboard/app.py`, `dashboard/static/` | FastAPI analyst dashboard: server-rendered pages, inline SVG charts, Leaflet map |
| `config/stations.csv` | The 155 monitored stations, drawn on the map even before their first decision |
| `scripts/demo_end_to_end.py` | The four layers over 12 h of real data with three attacks: a demo audit log for the dashboard |
| `docs/layer4-thresholds.md` | Every threshold, its value and how it was measured |
| `evaluation/layer4_thresholds.py` | Measures the thresholds on the detector's validation replays |

## Inputs

Layer 4 uses only two inputs:

1. **Layer 1 verdicts.** Every `VerifiedReading`, through `ResponseEngine.on_verdict(event_id, verdict)`,
   which is the existing L4 sink of `ProvenancePipeline`. These verdicts supply the provenance status,
   the raw signed value and, for imputation, the neighbours' values.
2. **Layer 3 output.** The rows `core.detection.detector.Detector.push` returns for each interval:
   `time, site_id, variable, p_value, alert, station_alert, network_alarm`. The station id is the Layer 1
   `sensor_id`. `alert` is the frozen rule's decision; `station_alert` is the station detector alone;
   `network_alarm` says the network check fired for the variable (it alerts every station at once).

**Network alarms.** The network check compares the whole network with independent GeoSphere stations.
When it fires, every reading of that variable is alerted, so none is released raw and none can serve to
impute another: the variable is withheld network-wide while the alarm lasts. The alarm is not counted
against any station (only `station_alert` is): a network-wide shift is not one station's fault, and
quarantining all 155 stations would keep them in quarantine for hours after the alarm ends. Layer 4
audits the start and the end of each alarm once (`network_alarm`), and every decision's explanation names
it.

Layer 2 output is not an input. Layer 3 already consumes it.

## Wiring

```python
import json

from core.pipeline import ProvenancePipeline
from core.response.auditlog import AuditLog
from adapters.wegenernet_stations import nearest, stations
from core.response.trust import ResponseEngine, alphas_from_selection

selected = json.load(open("reports/detection/selection.json"))["selected"]
audit = AuditLog("local/layer4-audit.sqlite3")
engine = ResponseEngine(audit=audit, alphas=alphas_from_selection(selected),
                        neighbors=nearest(stations()))         # 6 nearest stations, for imputation
pipeline = ProvenancePipeline(verifier, layer4=engine.on_verdict, layer2=layer2_callback)

# once per tick, after Layer 3 has scored it (core.detection.detector.Detector.push):
decisions = engine.step(tick_time, layer3_rows)        # list[TrustDecision]
released = ResponseEngine.released(decisions)          # only trusted or imputed values
```

For offline replays, `engine.run(ticks, scores)` takes `(ts, [(event_id, verdict), ...])` per tick.

## What a decision contains

- `state`, `previous_state`, `cause` (`provenance` or `anomaly`), `trust_score` (a 0–1 summary for display)
- `category`, which keeps the two cases the architecture requires reporting separately:
  `provenance_failure` (Layer 1 rejected a reading) and `authentic_but_suspicious`
  (valid signature, Layer 3 alerted), plus `nominal` and `unscored`
- `actions`, the alert counts (`alert_count_short`, `alert_count_long`) and `provenance_failures_recent`
- one `evidence` entry per variable: Layer 1 status and event ID, raw value (always kept), p-value,
  alert, and what was released (`raw`, `imputed` from the median of trusted neighbours, or `withheld`).
  Imputation uses only neighbours that are trusted, report a valid reading this tick in the same unit,
  and whose reading is not alerted; with fewer than `min_neighbors` of them the value is withheld
- `explanation`: a sentence an analyst can read

The rule and its thresholds are in [layer4-thresholds.md](layer4-thresholds.md).

## Audit log

`audit_log(seq, ts, kind, sensor_id, dedup_key, payload, prev_hash, hash)`. Each hash covers the
previous hash and the entry. SQLite triggers reject `UPDATE` and `DELETE`. `AuditLog.verify()`
recomputes the chain and returns the first modified entry.

A chain stays consistent when its newest entries are deleted, so every append also writes the head
(`seq`, `hash`, HMAC) to an anchor file next to the database (`<db>.head`). A log shorter than its
anchor, or with another hash at the anchored entry, was truncated or rewritten. The HMAC key comes from
`CIS_AUDIT_ANCHOR_KEY` and is kept outside the database; keep the anchor on storage the writer cannot
rewrite for stronger protection. Entry kinds:

| kind | Written by | Content |
|---|---|---|
| `trust_decision` | engine | the full `TrustDecision` |
| `provenance_event` | engine | every non-valid Layer 1 verdict, including malformed and unknown-sensor messages |
| `analyst_release` | dashboard | a release request: analyst and reason |
| `analyst_release_applied` / `analyst_release_ignored` | engine | outcome of a request |
| `network_alarm` | engine | start and end of a network-check alarm for one variable |
| `engine_restored` | engine | a restart: whether a snapshot was found, buffered verdicts, stations still quarantined |
| `layer3_alert`, `layer3_network_alarm` | demo | Layer 3's explanation of each alert (strongest evidence family and features) |
| `demo_notice` | demo | what the demo log contains and which attacks were planted |

**Restart.** Given an `EngineStore`, the engine writes every buffered Layer 1 verdict to it before
`on_verdict` returns, and saves its state (alert and failure windows, tick clock, release cursor,
open network alarms) after every tick. `ResponseEngine.restore(store, audit)` resumes from it,
provenance quarantines included, and refuses to resume when the audit log no longer contains the head
saved with the snapshot.

## Dashboard

HawkEye is FastAPI with server-rendered HTML/CSS and inline SVG charts. Every page works without
JavaScript; the scripts only add to it:

- `static/intro.js`: the landing screen, once per browser session. HAWKEYE is drawn in dots over falling
  binary; pressing it scatters the dots and opens the dashboard (Escape skips it). Never shown with
  reduced motion or without JavaScript.
- `static/live.js`: updates the page in place when the log changes (Live/Paused toggle).
- `static/map.js`: the interactive map, with a bundled copy of Leaflet.
- `static/motion.js`: scroll reveals, rolling numbers and the map's zoom from the world to Feldbach.

The logo is `static/img/hawkeye-logo.png`; the beacon mark `static/img/hawkeye-mark.svg` is the rail icon
and the browser-tab icon.

```bash
pip install -r requirements-dashboard.txt
python -m scripts.demo_end_to_end                                  # optional: demo log in local/demo-audit-log.sqlite3
python -m dashboard.app --db local/demo-audit-log.sqlite3         # http://127.0.0.1:8000
```

`uvicorn dashboard.app:app` also works and reads the path from the `CIS_AUDIT_DB` environment variable.
`--host` and `--port` change the address. The dashboard can follow a log that is still being written:
pages poll `/api/state-version` every 10 s and update in place, and until the log exists the page
reloads every 5 s.

| Page | Shows |
|---|---|
| `/` Overview | Trusted share of the network, alerts and Layer 1 failures over the last 24 h, network trend (held sensors, alerts, mean trust), evidence funnel, watchlist and latest events |
| `/sensors` | Every station's state, trust, alert counts against their thresholds, filters and search, and a grid of the 155 stations |
| `/sensors/{id}` | Why the station is in its state (counts against thresholds, evidence per variable); raw signed vs released values with Layer 3 alerts and Layer 1 failures marked; trust state over time; Layer 3 evidence for each alert (p-value, strongest evidence family: temporal, spatial or physics; strongest features); decisions with explanations |
| `/map` | The stations as 1.5 km blocks coloured by state on an OpenStreetMap background, with the real WegenerNet weather stations as an optional layer |
| `/provenance` | Layer 1 rejections (bad signature, replay, malformed, ...) |
| `/suspicious` | Layer 3 alerts on validly signed readings |
| `/release` | Release form for stations in provenance quarantine, and the release history |
| `/audit` | The latest entries with their hashes, chain and anchor status |

A red banner appears on every page if the audit chain no longer verifies or the anchor shows a
truncation, and while a network-check alarm is open (the variable is withheld at every station).

The map background is loaded by the browser from OpenStreetMap. `CIS_MAP_TILES=off` removes it, so the
browser makes no request outside this server.

| Setting | Default | Effect |
|---|---|---|
| `--db` or `CIS_AUDIT_DB` | `local/demo-audit-log.sqlite3` | The audit log to read |
| `--host`, `--port` | `127.0.0.1`, `8000` | Where the dashboard listens |
| `CIS_RELEASE_TOKEN` | random, printed at start | Signs release requests; Layer 4 must have the same value |
| `CIS_AUDIT_ANCHOR_KEY` | none | HMAC key of the head anchor (see Audit log) |
| `CIS_MAP_TILES` | OpenStreetMap | Basemap tile URL template; `off` disables it |
| `CIS_MAP_NETWORK` | `config/stations.csv` | The monitored stations drawn before their first decision |
| `CIS_STATIONS_GEOJSON` | `data/raw/wegenernet/stations.geojson` | The weather-station layer (optional) |

**JSON API**, for the analyst tools and downstream consumers the architecture mentions:

| Endpoint | Returns |
|---|---|
| `GET /api/sensors` | Latest decision per sensor, worst first |
| `GET /api/sensors/{id}/decisions?limit=` | A sensor's decisions, newest first |
| `GET /api/released?after=` | Released values only (raw from trusted sensors, or imputed); poll with the last `seq` |
| `GET /api/chain` | `{ok, chain_ok, entries, first_bad_seq, anchor}` |
| `GET /api/map` | The stations as GeoJSON with their latest state |
| `GET /api/stations` | The real WegenerNet weather stations as GeoJSON (active or retired), when `stations.geojson` is available |
| `GET /api/state-version` | A token that changes when the log changes (used by `live.js`) |
| `GET /api/docs` | Interactive API documentation |

**Analyst release flow.** A provenance quarantine never ends on its own. The analyst enters a name and
the reason on `/release`, which appends an `analyst_release` entry carrying an HMAC of the station,
analyst, reason and time under `CIS_RELEASE_TOKEN`. At its next tick the engine reads new requests
(`sync_releases`), ignores any whose HMAC does not match its own `CIS_RELEASE_TOKEN` (so a row written
straight into the database cannot release a station), and either applies them (the sensor returns to trusted with empty
history) or logs why it ignored them.

**Security.** Browsing only reads the database (read-only SQLite connection); the release form is the
only write. Every value is HTML-escaped. There is no user login: the server binds to 127.0.0.1 by
default. Releases need `CIS_RELEASE_TOKEN` (else a random token printed at start; Layer 4 must run with the same value), and cross-origin
requests are refused. In the Docker demo, set `CIS_RELEASE_TOKEN` in `.env`: the dashboard and the replay,
which runs Layer 4, both read it. Put the dashboard behind an authenticating proxy (with HTTPS) before exposing it on a network.

## Demo data

`scripts/demo_end_to_end.py` runs the four layers over 12 hours of real 2024 data (5 March by default,
inside the test year) for all 155 stations, about 4 minutes (`--pace 2` slows it to one interval every
2 s so the dashboard can follow it live, as the Docker demo does):

- every reading is signed at its station (public offline test keys) and checked by the production verifier;
- Layer 2 (`StationEngine`) builds the 5-minute windows;
- the frozen detector selection scores each interval (`core.detection.detector.Detector`); its 25-hour buffer is
  filled from the archive first; each alert is logged with its explanation (strongest evidence family:
  temporal, spatial or physics; strongest features);
- Layer 4 decides for every station and writes the audit log.

Three attacks are planted: +2 K on one station's temperature for 6 hours, added before signing (valid
signatures, so only Layer 3 can see it); three readings of another station altered in transit
(signature broken); and one authentic old record of a third station sent again (replay). The banner
on the dashboard lists them.

`--replace-csv FILE` replaces the three with your own attack: rows `time, site_id, variable, value`
(5-minute interval end in UTC; T, RH or Precip; °C, %, mm per 5 min) whose values are sent instead of the
recorded ones, before signing. The demo then covers the days of the file. `scripts/try_detector.py
--export` writes a window of recorded values in this format to start from ([jury guide § 6.2](jury-guide.md)).

## Limitations

- The demo runs without an `EngineStore`, so its trust state lives in memory; a deployment passes one
  to keep quarantines across restarts.
- The thresholds were measured on synthetic attacks in 2023 validation data; re-measure them on
  deployment data (see the threshold document).
- Released raw values are the signed values as Layer 1 received them, in source units. Layer 2's unit
  and plausibility checks are not part of Layer 4's input (a deliberate choice).
