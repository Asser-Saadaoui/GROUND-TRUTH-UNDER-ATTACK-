# Project structure

What every folder is for. The four layers run in one Python process, on one data path: the 5-minute
readings of 155 WegenerNet stations, with the same station id from Layer 1 to Layer 4.

```
station ──signed record──▶ L1 provenance ──verdict──▶ L2 processing ──5-min windows──▶ L3 detector ──p-values, alerts──▶ L4 trust & response
          (Ed25519, MQTT/TLS)  core/provenance          core/processing/stations.py     core/layer3.py + pipeline5/   core/response + dashboard
                                     └───────────────────────── every verdict, including rejections ──────────────────────▲
```

To test the system as a jury member, read **[jury-guide.md](jury-guide.md)**.

## Top level

| Path | Purpose |
|---|---|
| `README.md` | Entry point: overview, headline results, quick start, links to every layer |
| `pyproject.toml` | Package definition and pytest settings (`tests/` is the default test folder) |
| `requirements.txt` | Hash-pinned core dependencies (Layers 1–2, tests): `pip install --require-hashes -r requirements.txt` |
| `requirements-detector.txt` | Layer 3 (pipeline5) dependencies: scikit-learn, xarray, pyarrow, matplotlib, notebook tools |
| `requirements-dashboard.txt` | Layer 4 dashboard (FastAPI, uvicorn; httpx for its tests) |
| `requirements-wegenernet.txt` | NetCDF and projection libraries for the Layer 1–2 station export and its independent validator |
| `requirements.in` | Unpinned source list behind `requirements.txt` |
| `sensor.py` | Multi-sensor Layer 1 simulator: signs readings and publishes them over MQTT/TLS |
| `generate_keys.py` | Creates encrypted Ed25519 sensor keys in a new folder (never overwrites) |
| `benchmark.py` | Measures signing, verification and processing cost (optionally over a real broker) |
| `stability.py` | Soak test: three sensors over mutual TLS with injected failures and recovery |
| `attack_test.py` | Entry point for the controlled Layer 1 security demonstration |

## `core/` — the four layers

| Path | Purpose |
|---|---|
| `core/contracts.py` | Typed data contracts passed between layers: `SignedReading`, `VerifiedReading`, `ProcessedReading`, `FeatureWindow`, `TrustDecision`, `VariableEvidence` |
| `core/pipeline.py` | Wiring: `ProvenancePipeline` sends every Layer 1 verdict to Layer 4 (and eligible ones to Layer 2); `WindowPipeline` sends FeatureWindows to Layer 3 |
| `core/utils.py` | Repository root, YAML config, SHA-256, JSON output (used by pipeline5 and its loader) |
| `core/local_config.py`, `core/secure_files.py` | Local provisioning manifest; files created with restrictive permissions |
| **`core/provenance/`** | **Layer 1 — provenance.** `signer.py` signs each reading (Ed25519, sequence number, hash of the previous record); `verifier.py` checks signature, sequence, time window and hash chain and returns a status (`valid`, `bad_signature`, `replay`, `gap`, …); `keyregistry.py` holds trusted sensor keys (rotation, revocation); `codec.py` is the canonical CBOR wire format; `state.py`, `replay_protection.py`, `recovery.py`, `keys.py`, `pki.py` handle durable sequence state, time policy, retained bytes, key storage and the local TLS CA |
| **`core/processing/`** | **Layer 2 — signal processing.** `stations.py` (`StationEngine`) validates each 5-minute interval of the 155 stations and builds one FeatureWindow per station: temporal features (changes, runs, 1-h / 6-h spread, 24-h mean), spatial features against its 6 nearest stations, and the QGrid quality value; `validator.py` checks units and physical meaning after verification; `engine.py`, `alignment.py`, `features.py` are the generic window engine; `references.py` matches external reference data; `journal.py` reads the verifier's evidence; `policy.py` holds the processing settings |
| **`core/layer3.py`** | **Layer 3 at run time.** `Snapshot` turns one interval of Layer 2 output into pipeline5's arrays (only readings Layer 1 verified and Layer 2 accepted); `Detector` scores it with the frozen pipeline5 selection and returns the Layer 4 rows `time, site_id, variable, p_value, alert` |
| **`core/response/`** | **Layer 4 — trust and response.** `trust.py` turns Layer 1 verdicts and Layer 3 alerts into a station state (trusted / suspicious / quarantined), actions (flag, quarantine, impute, notify) and released values; `auditlog.py` is the append-only, hash-chained SQLite audit log |
| `core/tests/` | Tests for Layers 3 and 4 and the dashboard |

## `pipeline5/` — the Layer 3 detector

Design and results: [PIPELINE5.md](PIPELINE5.md).

| Path | Purpose |
|---|---|
| `pipeline5/stages.py` | The cached stages, reference to test (`python -m pipeline5.stages all`); a stage is skipped while the hash of its code, the loader and the config is unchanged; `freeze` writes the manifest the test stage checks |
| `pipeline5/data.py`, `common.py` | Splits (train 2022, calibration and validation alternating two-week blocks of 2023, test 2024), 14-day episodes, paths, config |
| `pipeline5/reference.py`, `features.py`, `ops.py` | What is learned from nominal 2022 data (neighbours, kriging covariance, disc scan, climatology, scales) and the 47 causal features built on it |
| `pipeline5/attacks.py` | Attack generator and injector: 17 families |
| `pipeline5/models.py`, `calibration.py`, `decision.py`, `metrics.py` | Models per variable, empirical p-values (pooled, seasonal, rolling), alert rules, scoring |
| `pipeline5/network.py` | Network check against the GeoSphere TAWES stations (catches a shift of the whole network) |
| `pipeline5/live.py` | `LiveScorer`: scores one snapshot every 5 minutes with the frozen rule, identical to batch scoring |
| `notebooks/` | Executed notebooks: `01_explore_bd` (quality grids, clean-pixel mask), `02_eda_stations` (EDA of the 155 stations; notes in `02_eda_findings.md`), `03_train_evaluate` (stages and results). `.02_eda_source.py` and `.03_train_source.py` are the sources: `python scripts/build_notebook.py <source> <notebook> --run` |

## Other code

| Path | Purpose |
|---|---|
| `adapters/` | Input/output boundaries: `wegenernet.py` (5-minute BD loader and station cache), `wegenernet_stations.py` (the same files as signed Layer 1 records, with file, row and SHA-256 evidence), `feature_export.py` (writes FeatureWindows, compact CSV and lineage), `live_mqtt.py` and `mqtt_transport.py` (mutual-TLS MQTT), `replay.py` (offline replay of recorded wire bytes through the real code), `dataset.py`, `reconnect.py` |
| `attacks/` | Layer 1 attacks: `records.py`, `build_records.py` (record-level faults: drop, tamper, reorder, replay, timestamp shift, stored rewrite, unknown sensor); `false_data.py`, `wire.py`, `security_demo.py`, `scenario.py`, `offline_state.py` (signed-stream experiments). Layer 3 attacks are in `pipeline5/attacks.py` |
| `eval/` | `layer4_thresholds.py` (Layer 4 thresholds measured on pipeline5's replays); `overhead.py`, `performance.py`, `bench_crypto.py`, `transport_benchmark.py`, `local_broker.py` (cost and transport measurements); `metrics.py` |
| `dashboard/` | Layer 4 analyst dashboard: `app.py` (FastAPI, server-rendered HTML, JSON API) and `static/style.css` |
| `scripts/` | Command-line tools. **End to end:** `demo_layer4.py` (the four layers over 12 h of real data with three attacks, for the dashboard). **Layers 1–2:** `export_stations.py` (sign, verify and process a date range into FeatureWindows), `validate_station_export.py` (independent check of that export), `setup_local.py`, `manage_registry.py`, `manage_recovery.py`, `receive_mqtt.py`, `observe_mqtt.py`, `demo_signing.py`, `demo_processing.py`, `demo_attacks.py`, `build_feature_window.py`, `export_schemas.py`. **pipeline5:** `fetch_geosphere.py` (GeoSphere reference stations), `p5_live_memory.py` (live scorer memory and latency), `p5_metric_views.py` (test result under three scorings), `build_notebook.py` (py-percent source to executed notebook). `check_environment.py` checks dependencies |
| `tests/` | Tests for Layers 1–2, the station path and pipeline5 (`python -m pytest tests`); broker tests need `--run-broker` and a local Mosquitto |

## Configuration — `config/`

| File | Purpose |
|---|---|
| `data.yaml` | The 5-minute data: source folders, station spacing, quality mask, variables, year split |
| `pipeline5.yaml` | Every Layer 3 setting: splits, features, attack families, models, calibration modes, selection rule, network check, live scorer |
| `development.json` | Design defaults for the MQTT/TLS transport (not read by the current code) |
| `processing.example.json` | Example Layer 2 processing policy (window size, rolling samples, spatial and reference limits) |

## Documentation — `docs/`

| File(s) | Content |
|---|---|
| `report.pdf`, `report/` | The report (IEEE conference format) and its LaTeX source |
| `jury-guide.md` | How to install, test and read the output of the system |
| `PIPELINE5.md` | Layer 3: design, stages, validation and test results |
| `layer1-2.md` | Layers 1–2: signing demo, MQTT/TLS demo, delivery semantics, the station path |
| `layer4.md`, `layer4-thresholds.md` | Layer 4 design, dashboard, thresholds and how they were measured |
| `contracts.md`, `schemas/*.json` | Inter-layer contracts (prose and JSON Schema) |
| `attack_catalogue.md` | Every attack and the layer that catches it |
| `architecture-decisions.md`, `threat-model.md`, `requirements.md`, `anonymity.md` | Design decisions, threat model, requirement status against the challenge, submission anonymity |
| `phase2-security.md` … `phase6-performance-reliability.md` | Design notes for Layers 1–2 per development phase |
| `windows-*.md` | Windows (PowerShell) instructions per development phase |
| `project-structure.md` | This file |

## Evidence — `reports/`

`reports/pipeline5/` is written by pipeline5's stages and `scripts/p5_*.py`; `layer4-thresholds.*` by
`python -m eval.layer4_thresholds`; `test-results.txt` is the last full test run. The `phase*` files are
recorded Layer 1–2 verification runs. `reports/README.md` lists them.

## Not in git (created locally)

| Path | Created by | Content |
|---|---|---|
| `.venv/` | `python3 -m venv .venv` | Python environment |
| `data/raw/WN_L2_BD_*` | you (download) | 5-minute BD NetCDF files, 2022–2024 |
| `data/cache_bd/` | `adapters.wegenernet.extract()` | The 155-station cache (Parquet) and the station selection |
| `data/processed/pipeline5/` | `python -m pipeline5.stages` | Reference, models, calibration tails, score bank, replays, stage records |
| `data/external/geosphere/` | `python scripts/fetch_geosphere.py` | GeoSphere TAWES 10-minute data for the network check |
| `data/interim/` | `notebooks/01_explore_bd.ipynb` | Clean-pixel mask read by the EDA notebook |
| `local/` | demo and helper scripts | Demo audit log, exports, logs |
