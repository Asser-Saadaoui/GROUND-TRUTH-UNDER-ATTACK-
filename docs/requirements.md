# Requirement status against the challenge

Every requirement of the challenge brief (Track 2: False-Data Injection), with the code, test or result
that supports it.

## Six mandatory deliverables

| Deliverable | Status | Evidence |
| --- | --- | --- |
| 1. Threat model & segment analysis | Done | [threat-model.md](threat-model.md), [attack-catalogue.md](attack-catalogue.md) |
| 2. Platform / architecture / trust anchor | Done (software trust anchor) | Ed25519 signatures, sequence numbers, hash chain and key registry in `core/provenance/`; mutual-TLS MQTT; hash-chained audit log: [layer1-2-provenance-processing.md](layer1-2-provenance-processing.md), [architecture-decisions.md](architecture-decisions.md), [project-structure.md](project-structure.md) |
| 3. Signal processing | Done | `core/processing/stations.py`: unit and physical validation, 5-minute alignment, temporal and spatial features per station; the detector's 47 causal features (kriging residuals, disc scan, climatology, T–RH coupling): [layer3-detection.md § 4–5](layer3-detection.md) |
| 4. AI or statistical detection | Done | Extra Trees or HistGradientBoosting per variable on top of unsupervised scores, empirical p-values, network check against independent stations, rule frozen before the test: [layer3-detection.md](layer3-detection.md) |
| 5. Adversarial validation & response | Done | 17 attack families; leave-one-family-out; evasion attacks sized to each station's threshold; a single run on 2024; Layer 4 trust states, quarantine and imputation: [layer3-detection.md § 10](layer3-detection.md#10-results), [layer4-response.md](layer4-response.md) |
| 6. Documentation with the reference datasets | Done | WegenerNet L2 v8.0 (5-minute grids, 2022–2024) and GeoSphere Austria TAWES; [jury-guide.md](jury-guide.md), executed notebooks in `notebooks/` |

## Challenge goals

| Goal | Status | Evidence |
| --- | --- | --- |
| Use authentic public data | Done | WegenerNet Level 2 v8.0 (doi:10.25364/WEGC/WPS8.0-2025.1), 155 virtual stations (one 100 m pixel every 1.5 km) sampled from the 5-minute grids; GeoSphere Austria Data Hub `klima-v2-10min`; both CC BY 4.0 |
| Apply the common standard scenario | Done | One chronological protocol: train 2022, calibrate and select on 2023, test 2024 once with the frozen rule. Any further attack can be scored with the same frozen detector: `scripts/try_detector.py --replace-csv` and, through all four layers, `scripts/demo_end_to_end.py --replace-csv` ([jury-guide.md § 6–7](jury-guide.md)) |
| Detect or prevent the attack | Done | Layer 1 prevents tampering in transit and in storage; Layer 3 detects correctly signed false data; Layer 4 withholds or imputes the values of suspicious stations |
| Report detection quality | Done | 2024 test, run once: 86 % of 437 attacks found while they run, median delay 5 min; point F1 0.513 (precision 0.760, recall 0.387); per variable, family, size and delay in [layer3-detection.md § 10](layer3-detection.md#10-results) |
| Report false alarms | Done | 0.033 false episodes per station-variable-day on 2024 without attacks (budget 0.05; RH 0.064, over budget); Layer 4: 0.07 false quarantines and 0.67 false "suspicious" per station-month ([layer4-thresholds.md](layer4-thresholds.md)) |
| Report latency | Done | Layer 3 scores one 5-minute tick of all 155 stations in 0.5 s (95th percentile 0.54 s); detection delay median 5 min; Layer 4 quarantine median 90 min after the attack starts |
| Report memory | Done | Live scorer 1.3 GB peak resident; models 109 MB on disk; full test stage 3.7 GB ([live_memory.json](../reports/detection/live_memory.json)) |
| Report security overhead | Done | 104 bytes per signed record, about 7,500 verifications/s and 23,000 signatures/s on one laptop core (0.13 ms to verify one record; one 5-minute tick of 465 readings takes about 62 ms) ([crypto-benchmark.json](../reports/crypto-benchmark.json)); Layer 1–2 cost in [layer1-2-benchmark.json](../reports/layer1-2-benchmark.json) |
| No purchase; local laptop execution | Done | CPU only, no GPU, cloud service or paid API; software trust anchor |

## Phase 2 criteria

| Criterion | Where to look |
| --- | --- |
| End-to-end functional prototype | `python -m scripts.demo_end_to_end` then the dashboard: real 2024 data of 155 stations through the four layers, with three attacks or your own ([jury-guide.md § 7](jury-guide.md)). With Docker only, `docker compose up -d` runs it live next to an MQTT broker, three signing stations and the Layer 1 receiver ([docker.md](docker.md)) |
| Provenance / security control | Layer 1 record attacks (`python -m scripts.demo_attacks`); on the live broker, a topic hijack refused by the ACL and a record altered after signing rejected (`docker compose run --rm attack`), then operator recovery with `manage_recovery accept-loss`; key registry with rotation and revocation, mutual TLS, hash-chained audit log ([layer1-2-provenance-processing.md](layer1-2-provenance-processing.md), [threat-model.md](threat-model.md)) |
| Processing & local detection | Layer 2 `StationEngine`, Layer 3 live scorer: 0.5 s per 5-minute tick for 465 streams on a laptop CPU, identical alerts to the batch run; neighbour features and disc scan keep working when stations go silent |
| Held-out standard attack & evasion | Your attack as a CSV of values (`--replace-csv`); 17 families in the generator; leave-one-family-out and evasion results in [layer3-detection.md § 10](layer3-detection.md#10-results) |
| Metrics, efficiency & accessibility | Precision, recall, F1, false episodes per stream-day, detection delay, latency, memory ([jury-guide.md, metrics](jury-guide.md#metrics)); HawkEye dashboard in a browser, usable without JavaScript; the whole demo runs with Docker only and restarts by itself |
| Documentation & reproducibility | One command per step; cached stages; frozen manifest checked before the test; one-command Docker demo with a SHA-256-checked data pack; 259 tests (241 pass without the data, 248 with it; the rest need a local MQTT broker); executed notebooks |

## Rules

| Rule | Status |
| --- | --- |
| Exactly one track | Track 2 |
| Team of at most 5 | Team matter |
| Anonymous Phase 1 submission (no names, unit names, logos, identifying metadata) | Authored files checked; the only logo is the system's own (HawkEye); submit without the development Git history ([anonymity.md](anonymity.md)) |

## Known limitations

- **RH false alarms over budget in 2024.** 0.064 false episodes per stream-day against a budget of 0.05
  (0.055 on 2023 validation). The network check adds 0.024 of it.
- **Small and network-wide attacks.** Offsets of ±0.75 °C or % on one station, rain changes in light rain,
  the first hours of slow drifts, and network-wide biases of 1 °C or less are mostly missed.
- **Synthetic attacks.** All Layer 3 attacks are injected into real data by `core/detection/attacks.py`. Real
  attacks may look different; `--replace-csv` lets anyone test their own.
- **Families never seen in training** lose 0.14 point recall on average (0.06 with the unsupervised
  safety net); rain detection depends most on having seen the attack.
- **2024 was explored.** The data exploration covers 2022–2024, so the test year was seen, though no
  stage before `test` reads it and the rule was frozen before the test ran.
- **Software trust anchor.** Keys live in files; a hardware anchor (TPM, secure element) is out of scope.
- **Layer 4 thresholds** were measured on synthetic attacks; re-measure them on deployment data.
