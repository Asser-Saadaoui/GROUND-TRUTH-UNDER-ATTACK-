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
          (Ed25519, MQTT/TLS)  core/provenance          core/processing/stations.py     core/layer3.py + pipeline5/   core/response + dashboard
                                     └───────────────────────── every verdict, including rejections ──────────────────────▲
```

| Layer | What it does | Code | Documentation |
|---|---|---|---|
| 1. Provenance | Ed25519 signature, sequence number and hash chain per station; mutual-TLS MQTT; key registry with rotation and revocation | `core/provenance/`, `adapters/` | [layer1-2.md](docs/layer1-2.md), [phase2-security.md](docs/phase2-security.md), [phase3-security.md](docs/phase3-security.md) |
| 2. Signal processing | Unit and physical validation, 5-minute alignment, temporal and spatial features per station | `core/processing/` | [layer1-2.md](docs/layer1-2.md), [phase4-processing.md](docs/phase4-processing.md), [contracts.md](docs/contracts.md) |
| 3. Detection | 47 causal features (kriging against neighbours, disc scan, climatology, T–RH physics), one supervised model per variable, empirical p-values, network check against independent GeoSphere Austria stations, rule frozen before the test | `pipeline5/`, `core/layer3.py` | [PIPELINE5.md](docs/PIPELINE5.md), [notebooks/](notebooks/) |
| 4. Trust & response | Trusted / suspicious / quarantined state, imputation from trusted neighbours, hash-chained audit log, analyst dashboard | `core/response/`, `dashboard/` | [layer4.md](docs/layer4.md), [layer4-thresholds.md](docs/layer4-thresholds.md) |

## Headline results

Trained on 2022, rule chosen on 2023, tested once on 2024 with attacks of 17 families (sizes and seeds
not used in development).

⟨TBD⟩

## Quick start

Python 3.14, no GPU, no paid service. Full instructions and every output explained:
**[docs/jury-guide.md](docs/jury-guide.md)**.

```bash
python3 -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.txt
python -m pip install -r requirements-detector.txt -r requirements-dashboard.txt -r requirements-wegenernet.txt
python -m pip install -e . --no-deps

python -m pytest -q tests core/tests                      # no data needed
python -m scripts.demo_attacks                            # Layer 1 under attack, no data needed
```

With the data in `data/` ([jury guide § 4](docs/jury-guide.md#4-get-the-data)):

```bash
python scripts/fetch_geosphere.py                         # GeoSphere reference stations
python -c "from adapters.wegenernet import extract; extract()"   # the 155 stations (about 5 min)
python -m pipeline5.stages all                            # train, calibrate, select, freeze, test 2024 (⟨TBD⟩)
python -m scripts.try_detector --family drift --amplitude 3 --minutes 1440   # attack it yourself
python -m scripts.demo_layer4                             # the four layers on 12 h of real data, three attacks
python -m dashboard.app --db local/layer4-demo.sqlite3    # http://127.0.0.1:8000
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
| `core/` | The four layers at run time, their contracts and the Layer 3–4 tests |
| `pipeline5/` | The Layer 3 detector: cached stages from reference to test, live scorer |
| `notebooks/` | Executed notebooks: data exploration, station EDA, training and evaluation |
| `adapters/` | The 5-minute data as a station cache and as signed Layer 1 records; MQTT transport |
| `attacks/` | Layer 1 record attacks (Layer 3 attacks are in `pipeline5/attacks.py`) |
| `eval/` | Layer 4 thresholds, cost and overhead measurements |
| `dashboard/` | Layer 4 analyst dashboard (FastAPI, server-rendered HTML) |
| `scripts/` | Command-line tools and demonstrations |
| `config/` | Data, detector, processing and transport settings |
| `docs/` | Report, guides and design documents; [project-structure.md](docs/project-structure.md) describes every folder |
| `reports/` | Measurement outputs; [reports/README.md](reports/README.md) lists them |
| `tests/` | Layer 1–2, station path and detector tests |

More: [threat model](docs/threat-model.md), [attack catalogue](docs/attack_catalogue.md),
[requirement status](docs/requirements.md), [architecture decisions](docs/architecture-decisions.md).
