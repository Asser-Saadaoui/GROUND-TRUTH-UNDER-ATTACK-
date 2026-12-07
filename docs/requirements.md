# Requirement status against the challenge

Every requirement of the challenge brief (Track 2: False-Data Injection), with the code, test or result
that supports it.

## Six mandatory deliverables

| Deliverable | Status | Evidence |
| --- | --- | --- |
| 1. Threat model & segment analysis | Done | [threat-model.md](threat-model.md), [attack_catalogue.md](attack_catalogue.md) |
| 2. Platform / architecture / trust anchor | Done (software trust anchor) | Ed25519 signatures, sequence numbers, hash chain and key registry in `core/provenance/`; mutual-TLS MQTT; hash-chained audit log: [layer1-2.md](layer1-2.md), [architecture-decisions.md](architecture-decisions.md), [project-structure.md](project-structure.md) |
| 3. Signal processing | Done | `core/processing/stations.py`: unit and physical validation, 5-minute alignment, temporal and spatial features per station; pipeline5's 47 causal features (kriging residuals, disc scan, climatology, T–RH coupling): [PIPELINE5.md § 4–5](PIPELINE5.md) |
| 4. AI or statistical detection | Done | Extra Trees or HistGradientBoosting per variable on top of unsupervised scores, empirical p-values, network check against independent stations, rule frozen before the test: [PIPELINE5.md](PIPELINE5.md) |
| 5. Adversarial validation & response | Done | 17 attack families; leave-one-family-out; evasion attacks sized to each station's threshold; a single run on 2024; Layer 4 trust states, quarantine and imputation: [PIPELINE5.md § 10](PIPELINE5.md#10-results), [layer4.md](layer4.md) |
| 6. Documentation with the reference datasets | Done | WegenerNet L2 v8.0 (5-minute grids, 2022–2024) and GeoSphere Austria TAWES; [jury-guide.md](jury-guide.md), executed notebooks in `notebooks/` |

## Challenge goals

| Goal | Status | Evidence |
| --- | --- | --- |
| Use authentic public data | Done | WegenerNet Level 2 v8.0 (doi:10.25364/WEGC/WPS8.0-2025.1), 155 stations sampled from the 5-minute grids; GeoSphere Austria Data Hub `klima-v2-10min`; both CC BY 4.0 |
| Apply the common standard scenario | Done | One chronological protocol: train 2022, calibrate and select on 2023, test 2024 once with the frozen rule. Any further attack can be scored with the same frozen detector: `scripts/try_detector.py --replace-csv` and, through all four layers, `scripts/demo_layer4.py --replace-csv` ([jury-guide.md § 6–7](jury-guide.md)) |
| Detect or prevent the attack | Done | Layer 1 prevents tampering in transit and in storage; Layer 3 detects correctly signed false data; Layer 4 withholds or imputes the values of suspicious stations |
| Report detection quality | Done | ⟨TBD⟩ |
| Report false alarms | Done | ⟨TBD⟩ |
| Report latency | Done | ⟨TBD⟩ |
| Report memory | Done | ⟨TBD⟩ |
| Report security overhead | Done | 104 bytes per signed record, about 8,000 verifications/s and 17,700 signatures/s on one core ([crypto-benchmark.json](../reports/crypto-benchmark.json)); Layer 1–2 cost in [phase6-benchmark-linux.json](../reports/phase6-benchmark-linux.json) |
| No purchase; local laptop execution | Done | CPU only, no GPU, cloud service or paid API; software trust anchor |

## Phase 2 criteria

| Criterion | Where to look |
| --- | --- |
| End-to-end functional prototype | `python -m scripts.demo_layer4` then the dashboard: real 2024 data of 155 stations through the four layers, with three attacks or your own ([jury-guide.md § 7](jury-guide.md)) |
| Provenance / security control | Layer 1 record attacks (`python -m scripts.demo_attacks`), key registry with rotation and revocation, mutual TLS, hash-chained audit log ([layer1-2.md](layer1-2.md), [threat-model.md](threat-model.md)) |
| Processing & local detection | Layer 2 `StationEngine`, Layer 3 live scorer: ⟨TBD⟩ per 5-minute tick for 465 streams on a laptop CPU |
| Held-out standard attack & evasion | Your attack as a CSV of values (`--replace-csv`); 17 families in the generator; leave-one-family-out and evasion results in [PIPELINE5.md § 10](PIPELINE5.md#10-results) |
| Metrics, efficiency & accessibility | Precision, recall, F1, false episodes per stream-day, detection delay, latency, memory ([jury-guide.md, metrics](jury-guide.md#metrics)); dashboard in a browser |
| Documentation & reproducibility | One command per step; cached stages; frozen manifest checked before the test; ⟨TBD⟩ tests; executed notebooks |

## Rules

| Rule | Status |
| --- | --- |
| Exactly one track | Track 2 |
| Team of at most 5 | Team matter |
| Anonymous Phase 1 submission (no names, unit names, logos, identifying metadata) | Authored files checked; submit without the development Git history ([anonymity.md](anonymity.md)) |

## Known limitations

⟨TBD⟩
