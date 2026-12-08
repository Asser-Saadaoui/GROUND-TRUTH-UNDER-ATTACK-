# Development log of Layers 1–2

Verification records written while Layers 1 and 2 were built, in the order they were written. Each
step has its notes (`.md`) and its test-suite output (`-tests.txt`). Inside, the steps are called
"Phase 1" to "Phase 6". Statements about work still "pending" describe that moment; the current
status is in [docs/requirements.md](../../docs/requirements.md).

| Step | Files | Content |
|---|---|---|
| 1 | `1-contracts*` | Data contracts and environment, with a Windows validation run |
| 2 | `2-signing-transport*` | Ed25519 signing, canonical CBOR, mutual-TLS MQTT transport |
| 3 | `3-verifier*` | Receiver-side verification: registry, replay, hash chain, audit |
| 4 | `4-processing*` | Signal processing: validation, windows, features |
| 5 | `5-security-testing*` | Signed-stream attack experiments and offline replay |
| 6 | `6-performance-reliability*` | Benchmark, soak test and retained-byte recovery |
| — | `windows-test-name-fix*` | Test ids shortened for Windows path limits |
