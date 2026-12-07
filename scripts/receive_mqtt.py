"""Run Layer 1b using the local observer TLS identity and a separate trust store.

With ``--layer4 AUDIT.sqlite3`` every verdict goes to a restart-safe Layer 4 engine (state in
``--layer4-state``, default ``<audit>.state.sqlite3``), which decides at every 30-minute boundary (plus
``--tick-grace`` seconds for late messages). ``--detector`` adds Layer 3 scores from the frozen detector in
``artifacts/``, computed from the received readings. Without ``--layer4`` verdicts are printed as JSON.
"""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from adapters.reconnect import ReconnectingReceiver, RetryPolicy
from core.local_config import connection_settings, load_manifest
from core.pipeline import ProvenancePipeline
from core.provenance.keyregistry import KeyRegistry
from core.provenance.replay_protection import ReplayPolicy
from core.provenance.verifier import Verifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local', type=Path, default=Path('local'))
    parser.add_argument('--state', type=Path)
    parser.add_argument('--count', type=int, default=9)
    parser.add_argument('--timeout', type=float, default=60.0)
    parser.add_argument('--max-age', type=float, default=120.0)
    parser.add_argument('--future-skew', type=float, default=5.0)
    parser.add_argument("--reconnect-attempts", type=int, default=5)
    parser.add_argument('--layer4', type=Path, help='Layer 4 audit log; enables the trust engine')
    parser.add_argument('--layer4-state', type=Path, help='Layer 4 engine state (default: <audit>.state.sqlite3)')
    parser.add_argument('--detector', action='store_true', help='score Layer 3 with the frozen detector')
    parser.add_argument('--tick-grace', type=float, default=60.0, help='seconds after a boundary before deciding')
    args = parser.parse_args()
    retry_policy = RetryPolicy(attempts=args.reconnect_attempts)
    if not 1 <= args.count <= 1000000 or not 0 < args.timeout <= 3600:
        parser.error('count and timeout must be positive and bounded')
    manifest = load_manifest(args.local)
    registry = KeyRegistry(args.state or args.local / 'receiver.sqlite3')
    verifier = Verifier(registry, policy=ReplayPolicy(args.max_age, args.future_skew))

    def layer4_sink(event_id, verdict):
        # Without --layer4: print the verdict for an external consumer.
        print(json.dumps({'event_id': event_id, 'provenance': verdict.model_dump(mode='json')}), flush=True)

    runner = clock = None
    if args.layer4:
        runner, closers = build_layer4(args)
        layer4_sink = runner.on_verdict
        clock = TickClock(timedelta(seconds=args.tick_grace))
    pipeline = ProvenancePipeline(verifier, layer4_sink)
    try:
        while pipeline.drain():
            pass
        with ReconnectingReceiver(connection_settings(args.local, manifest, 'observer'), pipeline, policy=retry_policy) as receiver:
            print('VERIFIER_READY', flush=True)
            for _ in range(args.count):
                receiver.receive(args.timeout)
                if clock is not None:
                    for ts in clock.due(datetime.now(timezone.utc)):
                        if runner.engine.last_tick is None or ts > runner.engine.last_tick:
                            report(runner.tick(ts))
    finally:
        if runner is not None:
            for close in closers:
                close()
    return 0


def build_layer4(args):
    """A restored Layer 4 engine (audit log + state store) behind a ``Layer4Runner``."""
    from core.response.auditlog import AuditLog
    from core.response.live import Layer4Runner
    from core.response.state import EngineStore
    from core.response.trust import ResponseEngine, alphas_from_policy, neighbors_from_sites

    audit = AuditLog(args.layer4)
    store = EngineStore(args.layer4_state or args.layer4.with_name(args.layer4.stem + '.state.sqlite3'))
    detector, extra = None, {}
    if args.detector:
        from core.detection.model import Detector
        detector = Detector()
        extra = {'alphas': alphas_from_policy(detector.policy),
                 'neighbors': neighbors_from_sites(detector.extractor.sites)}
    engine = ResponseEngine.restore(store, audit, **extra)
    return Layer4Runner(engine, detector, from_verdicts=True), (store.close, audit.close)


class TickClock:
    """Yields each 30-minute boundary once wall-clock time is ``grace`` past it."""

    def __init__(self, grace, interval=timedelta(minutes=30)):
        self.grace, self.interval, self.next = grace, interval, None

    def due(self, now):
        boundary = datetime.fromtimestamp((now - self.grace).timestamp() // self.interval.total_seconds()
                                          * self.interval.total_seconds(), timezone.utc)
        if self.next is None:
            self.next = boundary + self.interval
            return []
        out = []
        while self.next <= boundary:
            out.append(self.next)
            self.next += self.interval
        return out


def report(decisions):
    held = [d.sensor_id for d in decisions if d.state != 'trusted']
    print(json.dumps({'layer4_tick': decisions[0].ts.isoformat() if decisions else None,
                      'decisions': len(decisions), 'not_trusted': held}), flush=True)


if __name__ == '__main__':
    raise SystemExit(main())
