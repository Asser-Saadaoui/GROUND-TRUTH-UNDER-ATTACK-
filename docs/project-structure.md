# Project structure

What every folder is for. The four layers run in one Python process, on one data path: the 5-minute
readings of 155 WegenerNet stations, with the same station id from Layer 1 to Layer 4.

```
station ──signed record──▶ L1 provenance ──verdict──▶ L2 processing ──5-min windows──▶ L3 detection ──p-values, alerts──▶ L4 response
          (Ed25519, MQTT/TLS)  core/provenance          core/processing                 core/detection                    core/response + dashboard
                                     └───────────────────────── every verdict, including rejections ──────────────────────▲
```

To test the system as a jury member, read **[jury-guide.md](jury-guide.md)**.

```
core/            the four layers, one package each, and the contracts between them
  provenance/      Layer 1: signing, verification, key registry, hash chain
  processing/      Layer 2: validation, 5-minute windows, features
  detection/       Layer 3: the anomaly detector (training stages, live scorer, run-time detector)
  response/        Layer 4: trust states, actions, value release, audit log
dashboard/       Layer 4 analyst dashboard (web)
adapters/        data sources and transport: WegenerNet files, MQTT/TLS, replay, exports
attacks/         attacks on Layer 1 (record faults) and signed-stream experiments
evaluation/      measurement tools: Layer 4 thresholds, crypto and transport benchmarks, metrics
scripts/         command-line tools: demos, training helpers, provisioning, MQTT programs
tests/           the test suite (python -m pytest)
notebooks/       executed notebooks: data quality, station EDA, detector training and results
config/          settings: data, detector, stations, Layer 2 policy example
docs/            documentation (this file)
reports/         every measured result the documentation quotes
```

## Top level

| Path | Purpose |
|---|---|
| `README.md` | Entry point: overview, headline results, quick start, links to every layer |
| `pyproject.toml` | Package definition (`ground-truth-under-attack`) and pytest settings |
| `requirements.txt` | Hash-pinned core dependencies (Layers 1, 2 and 4, tests): `pip install --require-hashes -r requirements.txt` |
| `requirements-detector.txt` | Layer 3 dependencies: scikit-learn, xarray, pyarrow, matplotlib, notebook tools |
| `requirements-dashboard.txt` | Layer 4 dashboard (FastAPI, uvicorn; httpx for its tests) |
| `requirements-wegenernet.txt` | NetCDF and projection libraries for the station export and its independent validator |
| `requirements.in` | Unpinned source list behind `requirements.txt` |
| `Dockerfile`, `docker-compose.yml`, `.dockerignore`, `.env.example` | The live demo in one `docker compose up -d`: broker, signing stations, Layer 1 receiver, replay and dashboard ([docker.md](docker.md)) |

## `core/`: the four layers

| Path | Purpose |
|---|---|
| `core/contracts.py` | Typed data contracts passed between layers: `SignedReading`, `VerifiedReading`, `ProcessedReading`, `FeatureWindow`, `TrustDecision`, `VariableEvidence` |
| `core/pipeline.py` | Wiring: `ProvenancePipeline` sends every Layer 1 verdict to Layer 4 (and eligible ones to Layer 2); `WindowPipeline` sends FeatureWindows to Layer 3 |
| `core/utils.py` | Repository root, YAML config, SHA-256, JSON output |
| `core/local_config.py`, `core/secure_files.py` | Local provisioning manifest; files created with restrictive permissions |
| **`core/provenance/`** | **Layer 1: provenance.** `signer.py` signs each reading (Ed25519, sequence number, hash of the previous record); `verifier.py` checks signature, sequence, time window and hash chain and returns a status (`valid`, `bad_signature`, `replay`, `gap`, …); `keyregistry.py` holds trusted sensor keys (rotation, revocation); `codec.py` is the canonical CBOR wire format; `state.py`, `replay_protection.py`, `recovery.py`, `keys.py`, `pki.py` handle durable sequence state, time policy, retained bytes, key storage and the local TLS CA |
| **`core/processing/`** | **Layer 2: signal processing.** `stations.py` (`StationEngine`) validates each 5-minute interval of the 155 stations and builds one FeatureWindow per station: temporal features (changes, runs, 1-h / 6-h spread, 24-h mean), spatial features against its 6 nearest stations, and the QGrid quality value; `validator.py` checks units and physical meaning after verification; `engine.py`, `alignment.py`, `features.py` are the generic window engine; `references.py` matches external reference data; `journal.py` reads the verifier's evidence; `policy.py` holds the processing settings |
| **`core/detection/`** | **Layer 3: detection.** Design and results: [layer3-detection.md](layer3-detection.md). Modules below |
| **`core/response/`** | **Layer 4: trust and response.** `trust.py` turns Layer 1 verdicts and Layer 3 alerts into a station state (trusted / suspicious / quarantined), actions (flag, quarantine, impute, notify) and released values (a network-check alarm withholds the variable everywhere without blaming a station); `auditlog.py` is the append-only, hash-chained SQLite audit log with an HMAC head anchor; `state.py` keeps the engine state across restarts; `geo.py` places the stations on the map |

### `core/detection/`

| Module | Purpose |
|---|---|
| `stages.py` | Training and evaluation, reference to test (`python -m core.detection.stages all`); a stage is skipped while the hash of its code, the loader and the config is unchanged; `freeze` writes the manifest the test stage checks |
| `data.py`, `common.py` | Splits (train 2022, calibration and validation alternating two-week blocks of 2023, test 2024), 14-day episodes, paths, config |
| `reference.py`, `features.py`, `ops.py` | What is learned from nominal 2022 data (neighbours, kriging covariance, disc scan, climatology, scales) and the 47 causal features built on it |
| `attacks.py` | The false-data attacks the detector is trained and tested on: 17 families |
| `models.py`, `calibration.py`, `decision.py`, `metrics.py` | Models per variable, empirical p-values (pooled, seasonal, rolling), alert rules, scoring |
| `network_check.py` | Network check against the GeoSphere TAWES stations (catches a shift of the whole network) |
| `live.py` | `LiveScorer`: scores one snapshot every 5 minutes with the frozen rule, identical to batch scoring |
| `detector.py` | Run time: `Snapshot` turns one interval of Layer 2 output into the detector's arrays (only readings Layer 1 verified and Layer 2 accepted); `Detector` scores it and returns the Layer 4 rows `time, site_id, variable, p_value, alert, station_alert, network_alarm` |

## Other code

| Path | Purpose |
|---|---|
| `dashboard/` | HawkEye, the Layer 4 analyst dashboard: `app.py` (FastAPI, server-rendered HTML, JSON API), `static/` (style, landing screen `intro.js`, live updates, motion, map script, bundled Leaflet, `img/` logo and icons) |
| `adapters/` | `wegenernet.py` (5-minute BD loader and station cache), `wegenernet_stations.py` (the same files as signed Layer 1 records, with file, row and SHA-256 evidence), `feature_export.py` (writes FeatureWindows, compact CSV and lineage), `live_mqtt.py` and `mqtt_transport.py` (mutual-TLS MQTT), `reconnect.py` (bounded retries), `replay.py` (offline replay of recorded wire bytes through the real code), `dataset.py` (the `Measurement` every source produces) |
| `attacks/` | `records.py`, `build_records.py`: record-level faults against Layer 1 (drop, tamper, reorder, replay, timestamp shift, stored rewrite, unknown sensor). `false_data.py`, `wire.py`, `security_demo.py`, `scenario.py`, `offline_state.py`: signed-stream experiments. The attacks the detector learns from are in `core/detection/attacks.py` |
| `evaluation/` | `layer4_thresholds.py` (Layer 4 thresholds measured on the detector's replays); `crypto_benchmark.py`, `overhead.py`, `performance.py`, `transport_benchmark.py`, `local_broker.py` (cost and transport measurements); `metrics.py` |

## `scripts/`

Run from the project folder as `python -m scripts.<name>`.

| Group | Scripts |
|---|---|
| End to end | `demo_end_to_end.py`: the four layers over 12 h of real data with three attacks, or your own attack from a CSV, for the dashboard (`--pace` to watch it live) |
| Docker demo | `compose_init.py` (fetch and verify the data pack, provision keys and certificates once), `build_demo_pack.py` (build the data pack and print its SHA-256) |
| Layer 3 | `try_detector.py` (plant an attack, or your own values, in a 2024 episode and score it with the frozen detector; `--export` writes recorded values to edit); `fetch_geosphere.py` (reference stations for the network check); `detector_reports.py` (`memory`: live scorer memory and latency; `views`: the test result under three scorings) |
| Layers 1–2 | `export_stations.py` (sign, verify and process a date range into FeatureWindows), `validate_station_export.py` (independent check of that export), `demo_offline.py` (sign, verify and process with temporary keys), `demo_attacks.py`, `build_feature_window.py` |
| Sensors and MQTT | `setup_local.py` (provision a local bundle), `simulate_sensors.py` (sign and publish readings over MQTT/TLS), `receive_mqtt.py` (Layer 1 receiver), `observe_mqtt.py` (diagnostic observer), `live_attacks.py` (topic hijack and a record altered after signing, on the live broker), `manage_keys.py` (generate keys; import, enroll or revoke in the receiver trust store), `manage_recovery.py` (resend, recover, accept-loss) |
| Measurement | `benchmark_layers1_2.py` (signing, verification and processing cost), `soak_test.py` (three sensors over mutual TLS with injected failures and recovery) |
| Tooling | `build_notebook.py` (py-percent source to executed notebook), `make_readme_figures.py` (README figures from `reports/`), `check_environment.py` (dependency check) |

## `tests/`

One suite, `python -m pytest` (about 2 minutes). Broker tests need `--run-broker` and a local
Mosquitto; tests that need the data or the trained detector are skipped, with the reason, until both exist.

| Layer | Tests |
|---|---|
| Contracts and wiring | `test_contracts.py`, `test_integration.py`, `test_layer_wiring.py`, `test_security_boundaries.py`, `test_environment.py` |
| Layer 1 | `test_signing.py`, `test_record_codec.py`, `test_signature_vectors.py`, `test_provisioning.py`, `test_verifier.py`, `test_recovery.py`, `test_records.py`, `test_offline_state.py`, `test_attack_experiments.py`, `test_mqtt_broker.py`, `test_mqtt_verification.py` |
| Layer 2 | `test_processing.py`, `test_processing_integration.py`, `test_validator.py`, `test_station_layers.py` (station data through Layers 1–2, bit for bit) |
| Layer 3 | `test_detection.py` (no feature reads the future; live equals batch), `test_detection_handoff.py`, `test_try_detector.py` |
| Layer 4 | `test_response.py`, `test_dashboard.py` (with the synthetic log of `dashboard_log.py`), `test_geo.py` |
| Measurement | `test_benchmark_soak.py`, `test_overhead.py`, `test_evaluation_metrics.py` |

## `notebooks/`

| Notebook | Content |
|---|---|
| `01_raw_data_quality.ipynb` | The raw 5-minute files: quality grids, the clean-pixel mask |
| `02_station_eda.ipynb` | EDA of the 155 stations; notes in `02_station_eda_findings.md` |
| `03_detector_training.ipynb` | The detector's stages and every result |

`sources/` holds the notebook sources: `python -m scripts.build_notebook <source> <notebook> --run`.

## `config/`

| File | Purpose |
|---|---|
| `data.yaml` | The 5-minute data: source folders, station spacing, quality mask, variables, year split |
| `detection.yaml` | Every Layer 3 setting: splits, features, attack families, models, calibration modes, selection rule, network check, live scorer |
| `stations.csv` | The 155 stations (id, grid indices, UTM 33N coordinates) for the dashboard map |
| `processing.example.json` | Example Layer 2 processing policy (window size, rolling samples, spatial and reference limits) |

## `docs/`

| File(s) | Content |
|---|---|
| `jury-guide.md` | How to install, test and read the output of the system |
| `docker.md` | The live demo with Docker only: services, live attacks, recovery, data pack |
| `project-structure.md` | This file |
| `layer1-2-provenance-processing.md` | Layers 1–2 overview: signing demo, MQTT/TLS demo, delivery semantics, the station path |
| `layer1-signing-protocol.md`, `layer1-verification.md` | Layer 1 design: signed bytes and transport; receiver verification, registry and recovery |
| `layer2-signal-processing.md` | Layer 2 design: the generic window engine and its features |
| `layer1-2-security-testing.md`, `layer1-2-performance-reliability.md` | Attack experiments and replay; benchmark, soak test and recovery |
| `layer3-detection.md` | Layer 3: design, stages, validation and test results |
| `layer4-response.md`, `layer4-thresholds.md` | Layer 4 design, dashboard, thresholds and how they were measured |
| `attack-catalogue.md` | Every attack and the layer that catches it |
| `contracts.md`, `schemas/*.json` | Inter-layer contracts (prose and JSON Schema) |
| `architecture-decisions.md`, `threat-model.md`, `requirements.md`, `anonymity.md` | Design decisions, threat model, requirement status against the challenge, submission anonymity |
| `windows.md` | Running Layers 1–2 on Windows (PowerShell) |
| `report.pdf`, `report/` | The report (IEEE conference format) and its LaTeX source |

## `reports/`

`detection/` is written by the detector's stages and `scripts/detector_reports.py`; `layer4-thresholds.*`
by `python -m evaluation.layer4_thresholds`; `test-results.txt` is the last full test run;
`layer1-2-*` are the Layer 1–2 measurements; `development-log/` holds the verification records
written while Layers 1–2 were built. [reports/README.md](../reports/README.md) lists every file.

## Not in git (created locally)

| Path | Created by | Content |
|---|---|---|
| `.venv/` | `python3 -m venv .venv` | Python environment |
| `data/raw/WN_L2_BD_*` | you (download) | 5-minute BD NetCDF files, 2022–2024 |
| `data/cache_bd/` | `adapters.wegenernet.extract()` | The 155-station cache (one `.npz` per day), its manifest and the station selection (`selection.parquet`) |
| `data/processed/detection/` | `python -m core.detection.stages` | Reference, models, calibration tails, score bank, replays, stage records |
| `data/external/geosphere/` | `python -m scripts.fetch_geosphere` | GeoSphere TAWES 10-minute data for the network check |
| `data/interim/` | `notebooks/01_raw_data_quality.ipynb` | Clean-pixel mask read by the EDA notebook |
| `local/` | demo and helper scripts | Demo audit log, exports, logs |
| `dist/demo-pack.tar.gz` | `python -m scripts.build_demo_pack` | Data pack for the Docker demo |
| `.env` | you (copy of `.env.example`) | Docker demo settings: data pack URL and SHA-256, dashboard port, pace, hold, release token |
