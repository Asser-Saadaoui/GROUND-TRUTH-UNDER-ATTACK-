# Attack catalogue

Every attack the system is tested against, what it does to the data, which layer catches it, and what it
would corrupt downstream if it reached the analyst.

## Category A — false values with a valid signature (Layer 3 must catch)

A compromised or physically tampered station signs false values with its own key, so Layer 1 accepts
them. These are the 17 families of `pipeline5/attacks.py`, injected into real 5-minute data. A value
counts as attacked only if it actually changed. Durations are 1 h, 6 h, 24 h or 48 h (spikes 5–15 min).
Test sizes (2024) differ from the development sizes: T ±0.75, 1.5, 3 °C and RH ±7.5, 15 %, against
±0.5, 1, 2, 4 °C and ±5, 10, 20 %.

The last three columns are the 2024 test with the frozen rule (`reports/pipeline5/test_by_family.csv`):
event recall = share of attacks with at least one alert while they run; point recall = share of their
changed values alerted; delay = median minutes from the attack start to the first alert.

| Family | Variable | What changes | Evidence that catches it | Downstream harm | Events | Event recall | Point recall | Delay (min) |
|---|---|---|---|---|---:|---:|---:|---:|
⟨TBD: one row per family⟩

The network check (`pipeline5/network.py`) is the only reference an attacker inside the WegenerNet feed
cannot move: five GeoSphere Austria stations of another operator. It exists for `network_bias`, which
moves every internal reference together with the stations.

Hard cases by design: `multi_offset` (the neighbours move too), `realistic_replace` (real 5-minute
behaviour, only disagreement with today's neighbours reveals it), `cycle_shaped` (follows the daily
cycle), `network_bias` (no internal reference sees it). The evasion stage measures, per attack type, the
largest size that still goes unnoticed ([PIPELINE5.md § 10](PIPELINE5.md#10-results)).

## Category B — record faults in transit (Layer 1 must catch)

| Family | What changes | Layer 1 status |
|---|---|---|
| `tamper_value` | reading altered after signing | `bad_signature` |
| `replay` | old authentic record sent again | `replay` |
| `drop` | record(s) removed | `gap` (on the next kept record) |
| `reorder` | records swapped | `gap` / `replay` |
| `shift_timestamp` | timestamp changed | `bad_signature` |

## Category C — stored-data faults (Layer 1 must catch)

| Family | What changes | Layer 1 status |
|---|---|---|
| `rewrite_stored` | stored reading edited after verification | `bad_signature` (stage: storage) |
| `unknown_sensor` | record from an unregistered station id | `unknown_sensor` |

B and C faults are caught deterministically by the Ed25519 signature, the per-station hash chain and
sequence numbers: ⟨TBD: verification cost⟩ and 104 bytes per record. `python -m scripts.demo_attacks`
shows each status. Category A carries a valid signature (a signature proves *who sent* a reading, not
that it is *true*), which is why Layers 2 and 3 exist. Layer 4 combines both: a Layer 1 failure is
never released and repeated failures quarantine the station until an analyst releases it; repeated
Layer 3 alerts make it suspicious, then quarantined, and its values are imputed from trusted neighbours.
