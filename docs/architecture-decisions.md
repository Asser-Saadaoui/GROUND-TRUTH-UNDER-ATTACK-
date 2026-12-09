# Architecture decisions

## Detection, response and the demo (current)

| Decision | Reason and consequence |
| --- | --- |
| Chronological split: train on 2022, calibrate and select on 2023, test 2024 once | No number is tuned on the test year; the `freeze` manifest makes this checkable |
| One supervised model per variable, trained on attacks injected into real data, on top of unsupervised scores | Learns the shapes of attacks; the unsupervised scores keep unseen families visible (leave-one-family-out costs 0.14 recall, 0.06 with them) |
| Empirical p-values against nominal scores, one α per variable under a budget of 0.05 false episodes per stream-day | An alert means the same at every station; false alarms are budgeted before the test, not tuned after it |
| Network check against independent GeoSphere Austria stations | A shift applied to every station is invisible to comparisons between neighbours |
| Neighbour features and disc scan use the stations present | A silent station must not blind the spatial checks of the others; on complete data the values are unchanged |
| Live scorer identical to batch scoring | The detector that was evaluated is the one deployed (same alerts on 255 compared snapshots) |
| Layer 4 counts station alerts only; a network alarm withholds the variable without blaming a station | A network-wide shift is no station's fault, and quarantining all 155 would outlast the alarm by hours |
| A provenance quarantine ends only by an analyst release signed with `CIS_RELEASE_TOKEN` | Write access to the database alone cannot release a station |
| Hash-chained audit log plus an HMAC head anchor | The chain reveals rewritten entries; the anchor reveals deleted newest entries |
| Dashboard server-rendered and read-only while browsing; every page works without JavaScript | Small attack surface; scripts only add live updates, the map and the landing screen |
| Docker demo from a SHA-256-checked data pack, replay restarting by itself | Runs with Docker only; the pack is verified before use; the demo keeps going unattended |

Details: [layer3-detection.md](layer3-detection.md), [layer4-response.md](layer4-response.md),
[layer4-thresholds.md](layer4-thresholds.md), [docker.md](docker.md).

## Layers 1 and 2 (development log)

> Written while these layers were built; statements about work "pending" or "not yet" implemented
> describe that moment and are superseded. Current status: [README](../README.md) and
> [requirements.md](requirements.md).

| Decision | Reason and consequence |
| --- | --- |
| L1a signs, L1b verifies, L2 processes | Keeps authentication independent from physical plausibility |
| Core logic independent of MQTT | Live and deterministic replay can share verification and processing |
| Direct Python contracts to L3/L4 | Avoids an unnecessary internal broker round trip; optional exports can be adapters |
| Canonical CBOR signing | Implemented with fixed test vectors; JSON remains diagnostic |
| Preserve original signed objects | Cleaning cannot erase attack evidence or change signed fields |
| Separate key and stream IDs | Supports explicit rotation/restart policy without changing sensor identity |
| Separate signature verdict, findings and eligibility | Authentication success does not establish data truth |
| Immutable nested models | Prevents accidental mutation through collections and derived records |
| Generic quantity/value fields | Dataset columns remain adapter concerns; temperature is the first simulator use case |
| Explicit feature availability | Missing geography or references cannot appear as fabricated evidence |
| Explicit event time and availability time | Supports causal replay and prevents accidental future-data evaluation advantages |
| Locks include platform markers and hashes | Enables reproducible Python dependency installation across supported targets |

The key registry must authorize streams and rotations. An attacker-selected new
stream ID must not reset replay protection. Authentication failure must never
advance sequence/hash-chain state. The verifier implements atomic state updates as detailed below, with
bounded persistence, clock injection, crash recovery, duplicate delivery,
reordering, gaps and resynchronization.

All eight advanced signed attack families remain planned: bias/offset, slow
drift, spike/pulse, noise/flatten, stuck-at/freeze, synthetic mimicry, pattern
masking and colluding neighbors. Spectral features remain conditional on
sampling suitability; spatial/reference features remain conditional on real
metadata and source availability. The conditional features are implemented in Layer 2; the eight signed attack
families are in `attacks/false_data.py`.

TLS, ACLs, secure key files, bounded CBOR and persistent provenance are
implemented and tested.

### Verification decisions (Layer 1)

Keep the v1 wire and internal contracts unchanged. Use a separate receiver SQLite
store with explicit key/stream enrollment, immutable replay history, atomic head
and verdict commits, irreversible revocation and explicit rotation. Do not advance
a stream on gaps, invalid signatures, expired messages or wrong hashes. Missing
predecessors may restore continuity; automatic reanchoring is deferred.

Provide a shared pipeline seam because every provenance status must reach L4. L2/L4 callbacks are injectable; stdout is only the demo sink.
Consumers must deduplicate event IDs for at-least-once delivery. Detailed
policy, limitations and recovery instructions are in `layer1-verification.md`.

### Processing decisions (Layer 2)

Keep SignedReading/VerifiedReading/FeatureWindow schemas unchanged. Use a pure,
bounded ProcessingEngine with explicit UTC interval and availability cutoff.
Retain full raw provenance; never coerce strings into signed numbers, fabricate
samples, shift signed timestamps or silently discard conflicting evidence.
Snapshot IDs include policy and contents. Rolling statistics stop at missing or
ineligible samples and stream discontinuities. Spectral calculations require
regular sampling; absent neighbors/references yield explicit unavailable groups.

Read the complete trusted verifier journal for processing snapshots because the
optional verifier analytical callback omits null and rejected observations.
WindowResult carries excluded evidence, selected reference lineage and immutable
policy alongside the unchanged FeatureWindow.

### Isolated replay and detector hand-off

The production verifier and ProcessingEngine are reused for offline evaluation.
An explicit historical arrival clock preserves freshness semantics without
altering signed timestamps. Replay uses a fresh, exclusively owned registry;
production sequence state is never rewound. L4 receives every verdict through
the existing durable journal, while L2 receives the complete replay event batch
so missing/rejected evidence remains visible. WindowPipeline passes validated
FeatureWindow objects directly to a Python L3 callable. Callback exceptions
propagate; L3 delivery is synchronous and consumers must deduplicate retries.

Attack transformations occur before normal signing. Post-sign wire mutations
are a separate experiment. Attack labels and original baseline values remain
outside the detector input contract to prevent evaluation label leakage.
Fresh experiment keys are random; reproducibility is defined over the saved
recording, enrollment, policies and references. The shared
SignedReading, VerifiedReading and FeatureWindow schemas have not changed.

### Measurements and conservative recovery

Transport retry wrappers preserve the production mTLS requirement and resend
identical signed bytes. Receiver reconnects keep the original registry and
head state. Clean-session transport still needs explicit recovery for records
missed during receiver outages. An optional separately provisioned bounded
archive retains exact signed bytes before sender publication. Its full condition
stops sending rather than dropping evidence. Original timestamps and replay
policy remain enforced during explicit sequence-range retransmission.

Performance controls are confined to evaluation code and owned temporary
loopback brokers. Plaintext is not a production setting. Reports distinguish
primitive crypto, durable filesystem work, broker ACK and subscriber callback
latency. Resource reports identify Python-only CPU/RSS and separately traced
Python allocations. The data contracts and attack experiments are unchanged.
Metrics accept explicit evaluation labels/predictions with exact ID matching;
no real L3 results are synthesized.
