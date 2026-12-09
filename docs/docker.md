# Live demo with Docker

One command runs the whole demo: the MQTT broker, three signing stations, the Layer 1 receiver, the
155-station replay through all four layers, and the HawkEye analyst dashboard. Nothing but Docker is needed.

```bash
cp .env.example .env          # then fill in DEMO_PACK_URL and DEMO_PACK_SHA256
docker compose up -d
```

Open **http://127.0.0.1:8000** (set `DASHBOARD_PORT` in `.env` if 8000 is taken). The dashboard follows the
replay as it runs: 12 h of data in about 5 minutes, with the spoofed station going trusted → suspicious →
quarantined around the second minute. The replay then holds its final state for `DEMO_HOLD` seconds
(default 60) and starts again from a fresh audit log, so the demo renews itself until `docker compose down`.
While a new cycle starts, the dashboard shows "Audit log not found" for a few seconds and reloads itself.

## Settings (`.env`)

| Variable | Default | Effect |
|---|---|---|
| `DEMO_PACK_URL` | empty | Where `init` downloads the data pack when `dist/demo-pack.tar.gz` is absent |
| `DEMO_PACK_SHA256` | empty (required) | SHA-256 the pack must match, or `init` refuses it |
| `DASHBOARD_PORT` | 8000 | Host port of the dashboard (bound to 127.0.0.1 only) |
| `DEMO_PACE` | 2 | Seconds per replayed 5-minute interval: 2 gives 12 h in about 5 min |
| `DEMO_HOLD` | 60 | Seconds the finished replay stays on screen before it starts again |
| `CIS_RELEASE_TOKEN` | empty | Token for the `/release` form, read by both the dashboard and the replay (Layer 4). Set it to release a quarantined station; left empty, Layer 4 ignores every release (`analyst_release_ignored`) |

After changing `.env`, run `docker compose up -d` again. After changing the code, add `--build`.

## What runs

| Service | Role |
|---|---|
| `init` | Downloads the data pack and checks its SHA-256; generates the station keys, the certificate authority, one TLS certificate per station and the broker's ACL. First start only; keys never leave the `bundle` volume. |
| `broker` | Mosquitto. Mutual TLS only, no anonymous access, each station may publish only on its own topic. |
| `receiver` | Layer 1 verifier: prints a verdict for every record that arrives through the broker. |
| `sensors` | Three stations signing a reading every 5 s and publishing it over mutual TLS. |
| `replay` | Layers 1 to 4 over 12 h of the 155 WegenerNet stations with three attacks (spoofed sensor, records altered in transit, replayed record), one 5-minute interval every `DEMO_PACE` seconds (default 2). Writes the hash-chained audit log as it goes, holds the result `DEMO_HOLD` seconds, then starts again. |
| `dashboard` | Layer 4 analyst dashboard on that audit log; it refreshes itself every 10 s. |

The live MQTT part and the 155-station replay are separate: the replay feeds Layer 1 in memory, because
the 2024 data would fail the receiver's 120-second freshness check.

## Watch and attack it

```bash
docker compose logs -f receiver                 # one verdict per record, all "valid"
docker compose run --rm attack                  # topic hijack + record altered after signing
```

The broker refuses the hijack (sensor_01's certificate publishing as sensor_02), and the receiver
rejects the altered record as `bad_signature`. The two attacks used up two of sensor_01's sequence
numbers, so its next genuine records arrive as `gap`. An operator resumes the stream, and the skip is
logged:

```bash
docker compose run --rm --no-deps receiver python -m scripts.manage_recovery accept-loss \
  --local /bundle/mqtt --sensor sensor_01 --operator analyst-1 --reason "records used by the attack demo"
```

**Release a quarantined station.** About 2.5 minutes into each cycle, `grid_y113_x053` is quarantined for
forged readings. With `CIS_RELEASE_TOKEN` set, open `/release`, enter an analyst name, a reason and the
token: at the next tick Layer 4 logs `analyst_release_applied` and the station is trusted again.

## The data pack

The detector needs about 265 MB that are not in the repository: the frozen models, the upper 1 % of
the calibration tails, the rolling score history, the GeoSphere reference data and three days of
WegenerNet files (2024-03-05 to 2024-03-07, plus two days of history). Build it from a full checkout
that has `data/`:

```bash
python -m scripts.build_demo_pack            # writes dist/demo-pack.tar.gz and prints its SHA-256
```

`init` uses `dist/demo-pack.tar.gz` when it exists (offline), otherwise downloads `DEMO_PACK_URL`. It
refuses to extract a pack whose SHA-256 differs from `DEMO_PACK_SHA256`. WegenerNet and GeoSphere
Austria data are CC BY 4.0; the pack carries the attribution in `data/ATTRIBUTION.txt`.

## Reset

```bash
docker compose down -v        # removes containers and volumes: keys, receiver state, audit log, pack
```
