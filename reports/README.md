# Measurement reports

Every number in the documentation comes from a file here.

| File | Content | Produced by |
|---|---|---|
| `detection/` | Layer 3: selection, frozen manifest, 2023 validation, leave-one-family-out, evasion, live scorer, 2024 test ([docs/layer3-detection.md](../docs/layer3-detection.md)) | `python -m core.detection.stages all`, `scripts/detector_reports.py` |
| `layer4-thresholds.csv`, `layer4-thresholds.json` | Layer 4: every candidate rule on 2023 validation, the chosen rule and its 2024 result ([docs/layer4-thresholds.md](../docs/layer4-thresholds.md)) | `python -m evaluation.layer4_thresholds` |
| `test-results.txt` | Full test-suite log | `python -m pytest -q` |
| `crypto-benchmark.json` | Ed25519 sign/verify throughput, bytes per record, tamper rejection (8-core laptop, one core used) | `python -m evaluation.crypto_benchmark --n 10000`, then copy `results/<run>/crypto.json` |
| `layer1-2-benchmark.json` | Layer 1–2 cost: signing, verification, durable state, processing, message sizes | `python -m scripts.benchmark_layers1_2` |
| `layer1-2-soak-test.json` | Soak test: three sensors over mutual TLS with injected faults and recovery | `python -m scripts.soak_test` |
| `layer1-2-environment.json` | Interpreter and dependency versions of the machine that ran the two files above | recorded with the benchmark |
| `development-log/` | Verification records written while Layers 1–2 were built ([its README](development-log/README.md)) | — |
