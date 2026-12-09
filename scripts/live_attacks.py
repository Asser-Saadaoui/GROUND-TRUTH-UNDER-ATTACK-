"""Two attacks on the live broker, using sensor_01's real credentials.

    python -m scripts.live_attacks --local local/mqtt      # needs CIS_KEY_PASSWORD

1. Topic hijack: sensor_01's TLS identity publishes as sensor_02. The broker ACL refuses it.
2. In-transit tampering: a genuine sensor_01 record is changed after signing and published on its own
   topic. The Layer 1 receiver rejects it as ``bad_signature``.

Both attacks consume one sequence number each, so sensor_01's next genuine record arrives as a ``gap``:
resume it with ``scripts.manage_recovery accept-loss``.
"""
import argparse
import json
from pathlib import Path

from adapters.mqtt_transport import MQTTConnection
from core.contracts import SignedReading
from core.local_config import connection_settings, contained_file, load_manifest
from core.provenance.codec import encode_reading
from core.provenance.keys import key_password, load_private_key
from core.provenance.signer import SensorSigner
from core.provenance.state import SignerState


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--local", type=Path, default=Path("local"))
    args = parser.parse_args()
    manifest = load_manifest(args.local)
    item = next(s for s in manifest["sensors"] if s["sensor_id"] == "sensor_01")
    state = SignerState(contained_file(args.local, "signer.sqlite3"))
    key = load_private_key(contained_file(args.local, "sensors/" + item["private_key"]), key_password())
    signer = SensorSigner(item["sensor_id"], item["stream_id"], key, state)
    with MQTTConnection(connection_settings(args.local, manifest, "sensor_01")) as connection:
        reading = signer.sign(22.0)
        state.acknowledge(reading)
        try:
            connection.publish("sensor_02", encode_reading(reading))
            outcome = "ACCEPTED by the broker (ACL not enforced!)"
        except PermissionError:
            outcome = "refused by the broker ACL"
        print(json.dumps({"attack": "topic_hijack", "as": "sensor_02", "sequence": reading.sequence,
                          "result": outcome}), flush=True)
        reading = signer.sign(22.0)
        state.acknowledge(reading)
        tampered = SignedReading(**{**reading.model_dump(), "value": 35.0})
        connection.publish("sensor_01", encode_reading(tampered))
        print(json.dumps({"attack": "tampered_in_transit", "sequence": reading.sequence, "signed_value": 22.0,
                          "sent_value": 35.0, "result": "published; see the receiver: bad_signature"}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
