"""Provision, inspect, resend or recover retained signed measurements; skip records that are lost."""
import argparse
import json
from pathlib import Path
from adapters.reconnect import ReconnectingPublisher
from core.local_config import load_manifest, connection_settings
from core.provenance.codec import encode_reading
from core.provenance.keyregistry import KeyRegistry
from core.provenance.recovery import RecoveryArchive
from core.provenance.verifier import Verifier


def verdicts(results):
    return [{'event_id': e, 'sequence': v.reading.sequence if v.reading else None, 'status': v.status,
             'findings': list(v.findings)} for e, v in results]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive',type=Path)
    sub=parser.add_subparsers(dest='command',required=True)
    create=sub.add_parser('create');create.add_argument('--capacity',type=int,default=10000)
    sub.add_parser('status')
    resend=sub.add_parser('resend',help='republish over MQTT; only records younger than the receiver max age pass')
    recover=sub.add_parser('recover',help='on the receiver: verify archived records without the age limit')
    skip=sub.add_parser('accept-loss',help='on the receiver: declare missing records lost and resume the stream')
    for command in (resend,recover,skip):
        command.add_argument('--local',type=Path,required=True)
        command.add_argument('--sensor',required=True)
    for command in (resend,recover):
        command.add_argument('--start',type=int,required=True)
        command.add_argument('--stop',type=int,required=True)
    for command in (recover,skip):
        command.add_argument('--state',type=Path,help='receiver database (default: <local>/receiver.sqlite3)')
    skip.add_argument('--operator',required=True)
    skip.add_argument('--reason',required=True)
    args=parser.parse_args()
    if args.command!='accept-loss' and args.archive is None:
        parser.error('--archive is required for this command')
    identity=None
    if args.command in ('resend','recover','accept-loss'):
        manifest=load_manifest(args.local)
        item=next((s for s in manifest['sensors'] if s['sensor_id']==args.sensor),None)
        if item is None: parser.error('sensor absent from local bundle')
        identity=(item['sensor_id'],item['key_id'],item['stream_id'])
    if args.command in ('recover','accept-loss'):
        verifier=Verifier(KeyRegistry(args.state or args.local/'receiver.sqlite3'))
    if args.command=='accept-loss':
        print(json.dumps({'verdicts':verdicts(verifier.accept_loss(identity,operator=args.operator,reason=args.reason))}))
        return 0
    archive=RecoveryArchive.create(args.archive,capacity=args.capacity) if args.command=='create' else RecoveryArchive(args.archive)
    if args.command=='resend':
        records=archive.records(identity,args.start,args.stop)
        publisher=ReconnectingPublisher(connection_settings(args.local,manifest,args.sensor))
        try:
            for reading in records: publisher.publish(reading.sensor_id,encode_reading(reading))
        finally:
            publisher.close()
        print(json.dumps({'resent':len(records),'receiver_acceptance_confirmed':False,
                          'note':'Original timestamps/signatures retained; inspect receiver verdicts.'}))
    elif args.command=='recover':
        head=verifier.next_sequence(identity)
        results=[verifier.recover(encode_reading(r)) for r in archive.records(identity,args.start,args.stop)
                 if r.sequence>=head]
        results+=verifier.drain_backlog(identity)
        print(json.dumps({'verdicts':verdicts(results)}))
    else:
        print(json.dumps(archive.status()))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
