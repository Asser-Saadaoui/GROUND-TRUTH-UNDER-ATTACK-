# Measurement reports

## Current

| File | Content | Produced by |
|---|---|---|
| `pipeline5/` | Layer 3: selection, frozen manifest, 2023 validation, leave-one-family-out, evasion, live scorer, 2024 test ([docs/PIPELINE5.md](../docs/PIPELINE5.md)) | `python -m pipeline5.stages all`, `scripts/p5_*.py` |
| `layer4-thresholds.csv`, `layer4-thresholds.json` | Layer 4: every candidate rule on 2023 validation, the chosen rule and its single 2024 result ([docs/layer4-thresholds.md](../docs/layer4-thresholds.md)) | `python -m eval.layer4_thresholds` |
| `test-results.txt` | Full test-suite log | `python -m pytest -q tests core/tests` |
| `crypto-benchmark.json` | Ed25519 sign/verify throughput, bytes per record, tamper rejection (2-core machine) | `python -m eval.bench_crypto --n 10000` |
| `phase6-benchmark-linux.json` | Layer 1–2 cost: signing, verification, durable state, processing, message sizes | `python benchmark.py` |
| `phase6-stability-linux.json` | Soak test: three sensors over mutual TLS with injected faults and recovery | `python stability.py` |
| `environment.json` | Interpreter and dependency versions of the Layer 1–2 measurement machine | recorded with the Phase 6 benchmark |

## Development logs

`phase*-verification.md`, `phase*-test-results.txt`, `verification.md` and `windows-*` were written while
Layers 1–2 were built. Their "pending" statements describe that moment; current status is in
[docs/requirements.md](../docs/requirements.md).
