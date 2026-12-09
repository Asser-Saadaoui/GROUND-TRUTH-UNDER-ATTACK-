"""Sensor keys and the receiver trust store: generate, import, enroll or revoke; never overwrites or resets."""
import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from core.provenance.keyregistry import KeyRegistry
from core.provenance.keys import generate_key_pair, key_password, safe_sensor_id
from core.secure_files import new_private_directory, read_private, write_new_private


def generate_sensor_bundle(output: Path, sensor_ids: list[str], password: bytes) -> list[dict]:
    if not sensor_ids or len(set(sensor_ids)) != len(sensor_ids):
        raise ValueError("unique sensor IDs required")
    for identifier in sensor_ids:
        safe_sensor_id(identifier)
    if len(password) < 16:
        raise ValueError("password too short")
    directory = new_private_directory(output)
    sensors = [generate_key_pair(directory, identifier, password) for identifier in sensor_ids]
    public = [{k: v for k, v in item.items() if k != "private_key"} for item in sensors]
    write_new_private(directory / "public_registry.json",
                      (json.dumps({"schema_version": "1.0", "sensors": public}, indent=2) + "\n").encode())
    return sensors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state', type=Path, default=Path('local/receiver.sqlite3'))
    commands = parser.add_subparsers(dest='command', required=True)
    generate = commands.add_parser('generate', help='new encrypted Ed25519 sensor keys')
    generate.add_argument('--output', type=Path, default=Path('keys/sensors'))
    generate.add_argument('--sensors', nargs='+', default=['sensor_01', 'sensor_02', 'sensor_03'])
    init = commands.add_parser('init', help='import a key bundle into the receiver')
    init.add_argument('--bundle', type=Path, default=Path('local/sensors'))
    revoke = commands.add_parser('revoke')
    revoke.add_argument('--sensor', required=True)
    revoke.add_argument('--key-id', required=True)
    enroll = commands.add_parser('enroll')
    enroll.add_argument('--sensor', required=True)
    enroll.add_argument('--public-key', type=Path, required=True)
    enroll.add_argument('--stream', required=True)
    enroll.add_argument('--retire-key')
    args = parser.parse_args()
    if args.command == 'generate':
        generate_sensor_bundle(args.output, args.sensors, key_password())
        print('KEYS GENERATED (encrypted private keys; directory must be retained locally)')
    elif args.command == 'init':
        KeyRegistry.import_bundle(args.state, args.bundle)
        print('KEY REGISTRY READY; retain receiver database across restarts')
    elif args.command == 'revoke':
        KeyRegistry(args.state).revoke(args.sensor, args.key_id)
        print('KEY REVOKED')
    else:
        key = serialization.load_pem_public_key(read_private(args.public_key))
        kid = KeyRegistry(args.state).enroll(args.sensor, key, args.stream, retire_key=args.retire_key)
        print('KEY ENROLLED:', kid)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
