<div align="center">

# Ground Truth Under Attack

**Detecting false-data injection in in-situ weather sensing**

Track 2 · Earth-observation chain, in-situ segment

![Python 3.14](https://img.shields.io/badge/python-3.14-257de0)
![Tests](https://img.shields.io/badge/tests-520%20passed-00b894)
![CPU only](https://img.shields.io/badge/hardware-laptop%20CPU-666666)
![Data](https://img.shields.io/badge/data-WegenerNet%20%2B%20GeoSphere%20(CC%20BY%204.0)-666666)

</div>

---

A digital signature proves **who** sent a weather reading, not that the reading is **true**. An attacker
who holds a valid key, or who controls a station, can still inject a fake value that passes every
cryptographic check. This project defends against both threats on a real network of **155 weather
stations**:

- every reading is **signed and verified** (provenance);
- it is **validated and aligned** (signal processing);
- it is **scored every 5 minutes** by a detector trained on real data (false-data detection);
- the score becomes a **trust decision** recorded in a tamper-evident audit trail (response).

Everything runs on a laptop CPU with public data and a software trust anchor. No GPU and no paid
service are needed.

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

The detector was trained on 2022 data and its rule was chosen on 2023. It was then tested **once** on
2024 with **437 attacks of 17 families**, whose sizes and random seeds were never used during
development.

| 2024 test | Result |
|---|---|
| Attacks with at least one alert while they run | **85 %** |
| Median delay from attack start to first alert | **5 min** |
| Point F1 / precision / recall, all families | 0.513 / 0.763 / 0.386 |
| Point F1 by variable: temperature / humidity / rain | 0.48 / 0.52 / 0.92 |
| False alarm episodes per station-variable-day (budget 0.05) | 0.034 (humidity 0.066, over budget) |
| Network-wide bias found by the GeoSphere check (points) | 33 %, against 3 % without it |
| Attacked stations quarantined by Layer 4 while the attack runs | 63 %, median 92 min; 0.05 false quarantines per station-month |
| Live scoring of all 155 stations, one 5-minute tick | 1.1 s, 1.3 GB peak memory |
| Layer 1: forged, replayed, reordered, deleted or unknown records | all detected (rejected or flagged as a gap); 104 bytes per signed record |

<p align="center">
  <img src="docs/figures/detection-by-family.png" alt="Share of 2024 test attacks detected, by attack family: 100 % for stuck, rain injected and out-of-range values, down to 54 % for rain suppressed." width="80%">
</p>

The selected detector is compared below with three alternatives on the same 2024 test: the same
detector without the GeoSphere network check, an unsupervised scorer, and an isolation forest. It has
the best F1 on every variable; on rain it ties with the version without the network check. Its false alarm rate stays within the budget overall, but humidity is
over it.

<p align="center">
  <img src="docs/figures/detector-vs-baselines.png" alt="Point F1 and false alarm rate per variable for the selected detector, the detector without network check, an unsupervised scorer and an isolation forest." width="100%">
</p>

**Limits.** Point recall counts every changed 5-minute value, so a 24-hour attack found after 2 hours
has already lost 8 %. The detector misses:
- small offsets (±0.75 °C or %);
- rain changes in light rain;
- slow drifts in their first hours;
- network-wide biases of 1 °C or less.

Full results: [layer3-detection.md § 10](docs/layer3-detection.md#10-results) and
[layer4-thresholds.md](docs/layer4-thresholds.md).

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

The analyst dashboard shows the network state, a live map, every decision with its explanation, and
the audit trail:

<p align="center">
  <img src="docs/figures/dashboard.png" alt="Analyst dashboard: overview of station trust states and recent decisions." width="100%">
</p>

## Quick start

Requirements: Python 3.14. The full walkthrough, with every output explained, is the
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
python -m core.detection.stages all                                 # train, calibrate, select, freeze, test 2024 (about 2 h 20 min)
python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440   # attack it yourself
python -m scripts.demo_end_to_end                                   # all four layers on 12 h of real data, three attacks (about 5 min)
python -m dashboard.app --db local/demo-audit-log.sqlite3           # http://127.0.0.1:8000
```

The figures in this README are drawn from the saved results in `reports/` and need no data:

```bash
python -m scripts.make_readme_figures                               # -> docs/figures/
```

## Data

- **WegenerNet Level 2 v8.0** (release 2025.1): 5-minute grids of the Feldbach region, Austria, from the
  Wegener Center, University of Graz. DOI
  [10.25364/WEGC/WPS8.0-2025.1](https://doi.org/10.25364/WEGC/WPS8.0-2025.1), CC BY 4.0. Years
  2022–2024, sampled every 1.5 km into 155 stations.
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

## Documentation

| Topic | Document |
|---|---|
| Running and checking the project | [Jury guide](docs/jury-guide.md) |
| What we defend against | [Threat model](docs/threat-model.md), [attack catalogue](docs/attack-catalogue.md) |
| Design choices | [Architecture decisions](docs/architecture-decisions.md), [requirement status](docs/requirements.md) |
| Security testing and performance | [Security testing](docs/layer1-2-security-testing.md), [performance and reliability](docs/layer1-2-performance-reliability.md) |
| Windows | [Windows notes](docs/windows.md) |
