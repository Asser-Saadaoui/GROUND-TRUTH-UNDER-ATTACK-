# Ground Truth Under Attack — Track 2: False-Data Injection

A defensive prototype for the **in-situ sensing segment** of the Earth-observation chain. A digital
signature proves *who* sent a weather reading, not that it is *true*. This system checks both: every
reading of 155 weather stations is signed and verified (provenance), validated and aligned (signal
processing), scored every 5 minutes by a detector trained on real data (false-data detection), and
turned into a trust decision with a tamper-evident audit trail (response). Everything runs on a laptop
CPU with public data and a software trust anchor.

## The four layers

```
station ──signed record──▶ L1 provenance ──verdict──▶ L2 processing ──5-min windows──▶ L3 detector ──p-values, alerts──▶ L4 trust & response
          (Ed25519, MQTT/TLS)  core/provenance          core/processing/stations.py     core/detection              core/response + dashboard
                                     └───────────────────────── every verdict, including rejections ──────────────────────▲
```

| Layer | What it does | Code | Documentation |
|---|---|---|---|
| 1. Provenance | Ed25519 signature, sequence number and hash chain per station; mutual-TLS MQTT; key registry with rotation and revocation | `core/provenance/`, `adapters/` | [layer1-2-provenance-processing.md](docs/layer1-2-provenance-processing.md), [layer1-signing-protocol.md](docs/layer1-signing-protocol.md), [layer1-verification.md](docs/layer1-verification.md) |
| 2. Signal processing | Unit and physical validation, 5-minute alignment, temporal and spatial features per station | `core/processing/` | [layer1-2-provenance-processing.md](docs/layer1-2-provenance-processing.md), [layer2-signal-processing.md](docs/layer2-signal-processing.md), [contracts.md](docs/contracts.md) |
| 3. Detection | 47 causal features (kriging against neighbours, disc scan, climatology, T–RH physics), one supervised model per variable, empirical p-values, network check against independent GeoSphere Austria stations, rule frozen before the test | `core/detection/` | [layer3-detection.md](docs/layer3-detection.md), [notebooks/](notebooks/) |
| 4. Trust & response | Trusted / suspicious / quarantined state, imputation from trusted neighbours, hash-chained audit log, analyst dashboard | `core/response/`, `dashboard/` | [layer4-response.md](docs/layer4-response.md), [layer4-thresholds.md](docs/layer4-thresholds.md) |

## Headline results

Trained on 2022, rule chosen on 2023, tested once on 2024 with 437 attacks of 17 families (sizes and
seeds not used in development).

| 2024 test | Value |
|---|---|
| Attacks with at least one alert while they run | 85 % |
| Median delay from attack start to first alert | 5 min |
| Point F1 / precision / recall, all families | 0.513 / 0.763 / 0.386 |
| Point F1 by variable: T / RH / rain | 0.48 / 0.52 / 0.92 |
| False alarm episodes per station-variable-day (budget 0.05) | 0.034 (RH 0.066, over budget) |
| Network-wide bias found by the GeoSphere check (points) | 33 %, against 3 % without it |
| Attacked stations quarantined by Layer 4 while the attack runs | 63 %, median 92 min; 0.05 false quarantines per station-month |
| Live scoring of all 155 stations, one 5-minute tick | 1.1 s, 1.3 GB peak memory |
| Layer 1: forged, replayed, reordered, deleted or unknown records | all detected (rejected or flagged as a gap); 104 bytes per signed record |

Point recall counts every changed 5-minute value, so a 24-hour attack found after 2 hours already loses
8 %. What is missed: small offsets (±0.75 °C or %), rain changes in light rain, slow drifts in their
first hours, and network-wide biases of 1 °C or less. Full results:
[layer3-detection.md § 10](docs/layer3-detection.md#10-results), [layer4-thresholds.md](docs/layer4-thresholds.md).

## Quick start

Python 3.14, no GPU, no paid service. Full instructions and every output explained:
**[docs/jury-guide.md](docs/jury-guide.md)**.

```bash
python3 -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.txt
python -m pip install -r requirements-detector.txt -r requirements-dashboard.txt -r requirements-wegenernet.txt
python -m pip install -e . --no-deps

python -m pytest -q tests                      # no data needed
python -m scripts.demo_attacks                            # Layer 1 under attack, no data needed
```

With the data in `data/` ([jury guide § 4](docs/jury-guide.md#4-get-the-data)):

```bash
python scripts/fetch_geosphere.py                         # GeoSphere reference stations
python -c "from adapters.wegenernet import extract; extract()"   # the 155 stations (about 5 min)
python -m core.detection.stages all                            # train, calibrate, select, freeze, test 2024 (about 2 h 20 min)
python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440   # attack it yourself
python -m scripts.demo_end_to_end                             # the four layers on 12 h of real data, three attacks (about 5 min)
python -m dashboard.app --db local/demo-audit-log.sqlite3    # http://127.0.0.1:8000
```

## Data

- WegenerNet Level 2 v8.0 (release 2025.1), 5-minute grids of the Feldbach region, Austria, Wegener
  Center, University of Graz. DOI [10.25364/WEGC/WPS8.0-2025.1](https://doi.org/10.25364/WEGC/WPS8.0-2025.1),
  CC BY 4.0. 2022–2024, sampled every 1.5 km into 155 stations.
- GeoSphere Austria TAWES stations, 10-minute data (Data Hub `klima-v2-10min`, CC BY 4.0), for the network
  check.

## Repository map

| Path | Content |
|---|---|
| `core/` | The four layers, one package each: `provenance/` (1), `processing/` (2), `detection/` (3), `response/` (4), and their contracts |
| `dashboard/` | Layer 4 analyst dashboard (FastAPI, server-rendered HTML, map) |
| `adapters/` | The 5-minute data as a station cache and as signed Layer 1 records; MQTT transport; replay |
| `attacks/` | Attacks on Layer 1 (the attacks the detector learns from are in `core/detection/attacks.py`) |
| `evaluation/` | Layer 4 thresholds, cost and overhead measurements |
| `scripts/` | Command-line tools: demos, training helpers, sensors and MQTT programs |
| `tests/` | The whole test suite (`python -m pytest`) |
| `notebooks/` | Executed notebooks: raw data quality, station EDA, detector training and results |
| `config/` | Data, detector and station settings |
| `docs/` | Guides and design documents; [project-structure.md](docs/project-structure.md) describes every folder |
| `reports/` | Every measured result; [reports/README.md](reports/README.md) lists them |

More: [threat model](docs/threat-model.md), [attack catalogue](docs/attack-catalogue.md),
[requirement status](docs/requirements.md), [architecture decisions](docs/architecture-decisions.md).
