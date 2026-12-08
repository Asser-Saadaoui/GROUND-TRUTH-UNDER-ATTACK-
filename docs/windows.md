# Running on Windows (PowerShell)

Layers 1 and 2, their demos and their tests run natively on Windows. Run every command from the
project folder (the one with `pyproject.toml`). The detector training and the end-to-end demo are
documented for Linux in the [jury guide](jury-guide.md); they need the 5-minute data and about
2 hours 20 minutes of training.

## 1. Install and test

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q tests
```

The default run skips the real-broker tests and one POSIX-only symlink test. With a local
Mosquitto installed, run the broker tests too:

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests --run-broker --broker-executable "C:\Program Files\mosquitto\mosquitto.exe"
```

These tests start and stop their own broker on a temporary loopback port with temporary identities;
they do not touch an installed Mosquitto service or an existing `local/` bundle. In VS Code, select
`.venv\Scripts\python.exe` with **Python: Select Interpreter**.

## 2. Demos without a broker

```powershell
.\.venv\Scripts\python.exe -m scripts.demo_signing      # Layer 1: sign and verify synthetic readings
.\.venv\Scripts\python.exe -m scripts.demo_processing   # Layer 2: 48 signed readings -> FeatureWindow
.\.venv\Scripts\python.exe -m scripts.demo_attacks      # signed-stream attack experiments
```

Each demo creates temporary keys and removes them when it finishes.

## 3. Live demo over MQTT/TLS

Provision a private bundle once:

```powershell
.\.venv\Scripts\python.exe -m scripts.setup_local --output local --port 8883
.\.venv\Scripts\python.exe -m scripts.manage_registry --state local/receiver.sqlite3 init --bundle local/sensors
```

Enter a key password of at least 16 characters and keep it; the simulator needs it. Setup uses
`whoami` and `icacls` to restrict the new files to your account (no administrator rights needed).
Existing bundles are never overwritten, and `local/` must not be moved afterwards: the broker
configuration refers to its location. Initialise the receiver before the first sensor publication.

Then use three terminals:

```powershell
# A: broker
& "C:\Program Files\mosquitto\mosquitto.exe" -c ".\local\mosquitto.conf"
# B: Layer 1 receiver; wait for VERIFIER_READY
.\.venv\Scripts\python.exe -m scripts.receive_mqtt --local local --count 9 --timeout 120
# C: three sensors, three readings each
.\.venv\Scripts\python.exe -m scripts.simulate_sensors --local local --count 3
```

Terminal B prints one JSON verdict per reading, `status: "valid"` for the nine readings. To repeat,
restart B before C and keep both SQLite databases: sequences continue. Readings sent while the
receiver is stopped are reported as `gap`. If port 8883 is taken, provision another bundle with
`--output local-other --port 8884` and pass `--local local-other` to both programs. Never work around
a TLS failure with a plaintext or anonymous broker.

`scripts.observe_mqtt` is a diagnostic CBOR observer only; it reports `provenance_verified: false`.

Key administration (replace the placeholders with enrolled identifiers):

```powershell
.\.venv\Scripts\python.exe -m scripts.manage_registry --state local/receiver.sqlite3 revoke --sensor sensor_01 --key-id "ENROLLED_KEY_ID"
```

Rotation: `enroll --sensor sensor_01 --public-key PATH --stream NEW_STREAM --retire-key OLD_KEY_ID`
authorises the replacement key and revokes the old one in one step. See
[layer1-verification.md](layer1-verification.md) before changing time tolerances or recovering a stream.

## 4. Layer 2 on a recorded receiver journal

After the live demo, build one FeatureWindow from the receiver's journal. Choose a UTC interval
that contains the signed readings and an `--as-of` at or after its end:

```powershell
.\.venv\Scripts\python.exe -m scripts.build_feature_window --state local/receiver.sqlite3 --start "2026-10-20T12:00:00Z" --end "2026-10-20T12:01:00Z" --as-of "2026-10-20T12:02:00Z"
```

The journal is read, not modified. To change the processing policy, copy
`config/processing.example.json` and pass `--policy` with your copy.

## 5. Benchmark and soak test

```powershell
.\.venv\Scripts\python.exe -m scripts.benchmark_layers1_2 --iterations 50 --series 3 --broker-executable "C:\Program Files\mosquitto\mosquitto.exe" --output reports\my-benchmark.json
.\.venv\Scripts\python.exe -m scripts.soak_test --broker-executable "C:\Program Files\mosquitto\mosquitto.exe" --duration 120 --output reports\my-soak-test.json
```

Both create temporary keys and their own broker, and never overwrite an output file. In the soak
report, check `all_planned_faults_exercised`, `sender_receiver_heads_match` and the pending counts;
`gap` and `replay` counts are the injected faults, not failures. Timings vary by machine.

Never put generated private keys or databases in a public submission.
