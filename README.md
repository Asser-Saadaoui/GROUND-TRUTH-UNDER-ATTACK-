<div align="center">

<img src="dashboard/static/img/hawkeye-logo.png" alt="HawkEye" width="360">

# HawkEye

**Ground truth under attack: detecting false-data injection in in-situ weather sensing**

Track 2 · Earth-observation chain, in-situ segment

![Python 3.14](https://img.shields.io/badge/python-3.14-257de0)
![Tests](https://img.shields.io/badge/tests-248%20passed%2C%2011%20skipped-00b894)
![Data](https://img.shields.io/badge/data-WegenerNet%20%2B%20GeoSphere%20(CC%20BY%204.0)-666666)

</div>

---

A digital signature proves **who** sent a weather reading, not that the reading is **true**. An attacker
who holds a valid key, or who controls a station, can still inject a fake value that passes every
cryptographic check. This project defends against both threats on **155 virtual stations** sampled
from WegenerNet's 100 m weather grid, a product built from about 155 real sensors:

- every reading is **signed and verified** (provenance);
- it is **validated and aligned** (signal processing);
- it is **scored every 5 minutes** by a detector trained on real data (false-data detection);
- the score becomes a **trust decision** recorded in a tamper-evident audit trail (response).

It is built entirely on public data and a software trust anchor, and tested on attacks it never saw
during development.

<p align="center">
  <img src="docs/figures/architecture.svg" alt="The four layers: stations send signed records to Layer 1 (provenance), then Layer 2 (signal processing), Layer 3 (detection) and Layer 4 (trust and response); every Layer 1 verdict also reaches Layer 4 directly." width="100%">
</p>

## Contents

- [Key results](#key-results)
- [Architecture](#architecture)
- [How detection works](#how-detection-works)
- [Trust and response](#trust-and-response)
- [Quick start](#quick-start)
- [Data](#data)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)

## Key results

<table>
<tr>
<td align="center" width="25%"><h2>86 %</h2>of unseen attacks caught</td>
<td align="center" width="25%"><h2>5 min</h2>median time to first alert</td>
<td align="center" width="25%"><h2>100 %</h2>of forged, replayed or deleted records detected</td>
<td align="center" width="25%"><h2>3.1×</h2>the F1 of standard detection</td>
</tr>
<tr>
<td align="center"><h2>0.92</h2>F1 on rain, 97 % precision</td>
<td align="center"><h2>8 / 17</h2>attack families alerted at onset</td>
<td align="center"><h2>64 %</h2>of attacked stations quarantined automatically</td>
<td align="center"><h2>0.5 s</h2>to score all 155 stations every 5 minutes</td>
</tr>
</table>

The evaluation is strict. The detector was trained on 2022, its rule was chosen and **frozen** on 2023,
and it was then tested **once** on 2024 against **437 attacks of 17 families**, with sizes and random
seeds never used during development. No number below was tuned on the test year.

| 2024 test | Result |
|---|---|
| Attacks with at least one alert while they run | **86 %** (standard anomaly detection: 30 %) |
| Median delay from attack start to first alert | **5 min**: one reporting interval |
| Families caught in every case | stuck sensor, out-of-range values, injected rain, gain (**100 %**) |
| Precision of the alerts, all families | **76 %**, and **97 %** on rain |
| Point F1, all families | **0.51**: 3.1× standard statistical thresholds, 53× standard anomaly detection (Isolation Forest) |
| False alarm episodes per station-variable-day | **0.033**, under the 0.05 budget |
| Network-wide bias, checked against independent GeoSphere stations | **33 %** of the attacked points found |
| Attacked stations quarantined by Layer 4 while the attack runs | **64 %**, median 90 min, only 0.07 false quarantines per station-month |
| Layer 1: forged, replayed, reordered, deleted or unknown records | **all detected**, at 104 bytes per signed record |
| Live detector on a laptop CPU | **0.5 s** per 5-minute tick for all stations, **1.3 GB** peak memory |
| Test suite | **248 passed**, 11 skipped (they need a local MQTT broker) |

<p align="center">
  <img src="docs/figures/detector-vs-baselines.png" alt="On the 2024 test our detector catches 86 % of attacks against 64 % for standard statistical thresholds and 30 % for standard anomaly detection (Isolation Forest), and reaches a point F1 of 0.51, 3.1 and 53 times higher." width="100%">
</p>

<p align="center">
  <img src="docs/figures/detection-by-family.png" alt="Share of 2024 test attacks detected, by attack family: 100 % for stuck, injected rain, out-of-range values and gain, 96 % for drift, noise and multi-station offsets; first alert at onset for 8 families." width="80%">
</p>

<details>
<summary><b>How to read the F1 score, and the known limits</b></summary>

Point F1 is a strict measure. It scores **every 5-minute value** an attack changes, so a 24-hour attack
caught after 2 hours already counts 8 % of its points as missed, even though the attack was found. The
attack-level number (86 % caught, median 5 minutes) is the one an operator experiences.

The detector is weakest on:
- small offsets (±0.75 °C or %);
- rain changes during light rain;
- slow drifts in their first hours;
- network-wide biases of 1 °C or less.

Humidity false alarms (0.064 per station-variable-day) are above the 0.05 budget; the other variables
are well under it.

Full results: [layer3-detection.md § 10](docs/layer3-detection.md#10-results) and
[layer4-thresholds.md](docs/layer4-thresholds.md).
</details>

## Architecture

| Layer | Role | Code | Documentation |
|---|---|---|---|
| **1. Provenance** | Ed25519 signature, sequence number and hash chain per station; mutual-TLS MQTT; key registry with rotation and revocation | `core/provenance/`, `adapters/` | [signing protocol](docs/layer1-signing-protocol.md), [verification](docs/layer1-verification.md), [provenance and processing](docs/layer1-2-provenance-processing.md) |
| **2. Signal processing** | Unit and physical validation, 5-minute alignment, temporal and spatial features per station | `core/processing/` | [signal processing](docs/layer2-signal-processing.md), [contracts](docs/contracts.md) |
| **3. Detection** | 47 causal features (kriging against neighbours, disc scan, climatology, temperature–humidity physics); one supervised model per variable; empirical p-values; a network check against independent GeoSphere Austria stations; rule frozen before the test | `core/detection/` | [detection](docs/layer3-detection.md), [notebooks](notebooks/) |
| **4. Trust & response** | Trusted / suspicious / quarantined states, imputation from trusted neighbours, hash-chained audit log, analyst dashboard | `core/response/`, `dashboard/` | [response](docs/layer4-response.md), [thresholds](docs/layer4-thresholds.md) |

The monitored network is the WegenerNet grid in the Feldbach region of Austria, sampled every 1.5 km:

<p align="center">
  <img src="docs/figures/station-map.png" alt="Map of the 155 monitored stations on a 1.5 km grid covering about 23 by 15 km." width="70%">
</p>

## How detection works

The detector learns from attacks injected into real station data. It covers 17 families, among them
offsets, drifts, spikes, flatlines, replays of earlier days, multi-station attacks, rain injection or
suppression, and a network-wide bias. Some examples, each showing the observed series against the
true one:

<p align="center">
  <img src="docs/figures/attack-examples.png" alt="Eight injected attacks on validation data: offset, drift, spike, multi-station offset, network-wide bias, realistic replay, flatline and rain injection, each showing the nominal and the attacked series." width="100%">
</p>

For each station and variable, the detector turns its features into a calibrated p-value every
5 minutes. It raises an alert when the p-value falls below the frozen threshold α:

<p align="center">
  <img src="docs/figures/detection-timeline.png" alt="Three attacks (offset, drift, multi-station offset): the attacked temperature series above, and the detector's minus log10 p-value below, crossing the alpha threshold soon after onset, with alerts marked in red." width="100%">
</p>

## Trust and response

Layer 4 turns alerts and Layer 1 verdicts into a state per station: **trusted**, **suspicious** or
**quarantined**. Values from a station that is not trusted are never released raw. They are replaced
by the median of trusted neighbours or withheld, and every decision is written to a hash-chained audit
log. The thresholds were measured on 2023 and checked once on 2024:

<p align="center">
  <img src="docs/figures/layer4-response.png" alt="Share of attacked stations marked suspicious and quarantined during the attack, by family, with the median time to quarantine." width="80%">
</p>

The analyst dashboard, **HawkEye**, shows the network state, a live map, every decision with its
explanation, and the audit trail; an analyst releases a station quarantined for a provenance failure
from it (`python -m dashboard.app`, see [Quick start](#quick-start)).

## Quick start

**Live demo with Docker only:**

```bash
cp .env.example .env          # set DEMO_PACK_SHA256 (and DEMO_PACK_URL, or put the pack in dist/)
docker compose up -d          # then open http://127.0.0.1:8000
```

Broker, signing stations, Layer 1 receiver, the 155-station replay and the dashboard start together. The
dashboard follows the attacks as they happen, and the replay starts again after each run, so the demo
keeps going until `docker compose down`. Settings and live attacks: [docs/docker.md](docs/docker.md).

Requirements for the native setup: Python 3.14. The full walkthrough, with every output explained, is the
**[jury guide](docs/jury-guide.md)**.

```bash
python3 -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.txt
python -m pip install -r requirements-detector.txt -r requirements-dashboard.txt -r requirements-wegenernet.txt
python -m pip install -e . --no-deps

python -m pytest -q tests                                 # full test suite, no data needed
python -m scripts.demo_attacks                            # Layer 1 under attack, no data needed
```

With the data in `data/` (see [jury guide § 4](docs/jury-guide.md#4-get-the-data)):

```bash
python scripts/fetch_geosphere.py                                   # GeoSphere reference stations
python -c "from adapters.wegenernet import extract; extract()"     # the 155 stations (about 5 min)
python -m core.detection.stages all                                 # train, calibrate, select, freeze, test 2024 (about 1 h 40 min)
python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440   # attack it yourself
python -m scripts.demo_end_to_end                                   # all four layers on 12 h of real data, three attacks (about 5 min)
python -m dashboard.app --db local/demo-audit-log.sqlite3           # http://127.0.0.1:8000
```

**Attack lab**: a separate console for launching attacks live and watching which layer catches them.

```bash
python -m scripts.attack_lab                                        # runner + console on http://127.0.0.1:8001 (Ctrl+C stops)
python -m dashboard.app --db local/attack-lab.sqlite3               # optional: the analyst dashboard on the same run
```

With no data it runs on synthetic weather with a stand-in Layer 3 (neighbour z-score), and the console says
so. With the data and frozen detector, `--source wegenernet` runs the real Layer 3. Layers 1 and 4 are the
production code in both modes.

The figures in this README are drawn from the saved results in `reports/` and need no data:

```bash
python -m scripts.make_readme_figures                               # -> docs/figures/
```

## Data

- **WegenerNet Level 2 v8.0** (release 2025.1): 5-minute grids of the Feldbach region, Austria, from the
  Wegener Center, University of Graz. DOI
  [10.25364/WEGC/WPS8.0-2025.1](https://doi.org/10.25364/WEGC/WPS8.0-2025.1), CC BY 4.0. Years
  2022–2024, sampled every 1.5 km into 155 virtual stations (one 100 m pixel each).
- **GeoSphere Austria TAWES** stations, 10-minute data (Data Hub `klima-v2-10min`, CC BY 4.0). These are
  used by the network check.

## Repository layout

| Path | Content |
|---|---|
| `core/` | The four layers, one package each: `provenance/` (1), `processing/` (2), `detection/` (3), `response/` (4), and their contracts |
| `dashboard/` | Layer 4 analyst dashboard (FastAPI, server-rendered HTML, map) |
| `adapters/` | The 5-minute data as a station cache and as signed Layer 1 records; MQTT transport; replay |
| `attacks/` | Attacks on Layer 1 (the attacks the detector learns from are in `core/detection/attacks.py`) |
| `evaluation/` | Layer 4 thresholds, cost and overhead measurements |
| `scripts/` | Command-line tools: demos, training helpers, sensor and MQTT programs, figures |
| `tests/` | The test suite (`python -m pytest`) |
| `notebooks/` | Executed notebooks: raw data quality, station EDA, detector training and results |
| `config/` | Data, detector and station settings |
| `docs/` | Guides and design documents; [project-structure.md](docs/project-structure.md) describes every folder |
| `reports/` | Every measured result; [reports/README.md](reports/README.md) lists them |
| `Dockerfile`, `docker-compose.yml` | The live demo in one command ([docs/docker.md](docs/docker.md)) |

## Documentation

| Topic | Document |
|---|---|
| Running and checking the project | [Jury guide](docs/jury-guide.md) |
| Live demo with Docker | [Docker demo](docs/docker.md) |
| Every folder and file | [Project structure](docs/project-structure.md) |
| Data passed between layers | [Contracts](docs/contracts.md) |
| What we defend against | [Threat model](docs/threat-model.md), [attack catalogue](docs/attack-catalogue.md) |
| Design choices | [Architecture decisions](docs/architecture-decisions.md), [requirement status](docs/requirements.md) |
| Security testing and performance | [Security testing](docs/layer1-2-security-testing.md), [performance and reliability](docs/layer1-2-performance-reliability.md) |
| Windows | [Windows notes](docs/windows.md) |
