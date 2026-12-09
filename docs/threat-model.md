# Threat model

The defended segment is in-situ sensor ingestion into an Earth-observation
analysis pipeline (Track 2: false-data injection). The Layer 3 attack families,
splits and leakage controls are in [layer3-detection.md](layer3-detection.md) (sections 2, 3 and 8); the full
attack catalogue with expected catching layer is in [attack-catalogue.md](attack-catalogue.md).

Protected assets are measurement integrity, sensor identity, freshness,
processing evidence, detector inputs and security decisions. Trusted components
are the verifier host, provisioned registry, local policy/state, processing code
and configured trust roots. A software trust anchor is the initial target.

| Attacker capability | Control (implemented) | Residual limitation |
| --- | --- | --- |
| Modify a measurement in transit | Ed25519 integrity verification and TLS | Endpoint compromise remains possible |
| Publish under an unknown sensor/key | Authorized key registry and broker ACLs | Registry provisioning must be protected |
| Replay an authentic record | Per-stream sequence/time checks; a resend of the record already accepted is marked as a duplicate | An operator resync (`manage_recovery accept-loss`) is a trusted decision; it is logged with operator and reason |
| Delete or reorder messages | Hash-chain and sequence findings; buffered records are re-verified once the missing ones arrive (`manage_recovery recover`) | Network loss and malicious deletion cannot always be distinguished; skipping lost records needs an operator (`accept-loss`) |
| Publish on another station's topic with valid credentials | Per-station broker ACL on the topic, plus the signature check in Layer 1 | Broker configuration must be protected |
| Release a quarantined station by writing to the audit database | Releases carry an HMAC under `CIS_RELEASE_TOKEN`; Layer 4 ignores unsigned or mismatched ones | The token must be kept from the database writer |
| Control a legitimate signing sensor | Temporal/spatial/reference features and L3 detection | Valid signatures do not imply accurate observations |
| Coordinate neighboring compromised sensors | Disc scan over groups of stations (1.5–6 km), network check against independent GeoSphere stations, patch and network-wide attacks in the evaluation | Shared-source compromise can weaken consensus; small network-wide shifts stay below the network check |
| Silence stations (or a station drops out) to blind the neighbour comparison | Neighbour median and spread use the neighbours still reporting (at least 3 of 6); the disc scan is rebuilt from the stations present (at least 10), so one gap does not blank the scan network-wide | With most neighbours silent, the spatial features are missing and the station is scored on the others; a silent station is itself visible as missing readings |
| Send malformed or oversized payloads | Bounded decoder and schema validation | Resource limits must precede parsing |
| Poison replay state with forged messages | Authenticate before atomic state updates | Persistence and concurrency require verification |
| Introduce evaluation labels into detection | Separate evaluation metadata and audit features | Schema exclusion alone cannot stop all leakage |

The prototype does not promise protection from a compromised verifier host,
unlimited denial-of-service, theft of all trust anchors, perfect detection of
physically plausible falsifications, or a provable distinction between every
network fault and attack. These limitations guide evaluation rather than
excusing missing controls.

All controls in the table are implemented and tested: Layer 1 controls in
`core/provenance/` (tests `tests/test_signing.py`, `tests/test_verifier.py`, `tests/test_record_codec.py`,
`tests/test_security_boundaries.py`), Layer 3 detection in `core/detection/` (`tests/test_detection.py`, including the causality tests,
and `tests/test_detection_handoff.py`) and the Layer 4 response in `core/response/` (`tests/test_response.py`,
`tests/test_dashboard.py`). Status per requirement: [requirements.md](requirements.md).
