"""Replay Layer 2 windows through Layer 3 (the frozen detector) and Layer 4, writing a real audit log.

    python -m scripts.run_layer4 --windows part-*.windows.jsonl.gz --out local/layer4-audit.sqlite3

Each per-cell ``FeatureWindow`` carries the Layer 1 verdicts of its readings (``readings[*].provenance``),
so one input feeds both of Layer 4's inputs: the verdicts go to ``ResponseEngine.on_verdict`` and the
window to the detector buffer. Windows are processed in time order; Layer 4 decides at every
interval-end label. The state store (``--state``) makes the run resumable: rerunning continues after the
last completed tick. Open the result with ``python -m dashboard.app --db <out>``.
"""
from __future__ import annotations

import argparse
from itertools import groupby
from pathlib import Path

from core.detection.adapter import read_windows_jsonl
from core.response.auditlog import AuditLog
from core.response.live import Layer4Runner
from core.response.state import EngineStore
from core.response.trust import ResponseEngine, alphas_from_policy, neighbors_from_sites


def replay(windows, runner, log=print):
    """Feed time-ordered windows to ``runner``; step one tick per interval label. Returns the tick count."""
    ticks = 0
    for start, group in groupby(windows, key=lambda w: w.start):
        if runner.engine.last_tick is not None and start <= runner.engine.last_tick:
            continue                                          # already decided in an earlier run
        for window in group:
            for i, item in enumerate(window.readings):
                runner.on_verdict(f"{window.window_id}:{i}", item.provenance)
            runner.on_window(window)
        decisions = runner.tick(start)
        ticks += 1
        if ticks % 48 == 0:
            held = sum(d.state != "trusted" for d in decisions)
            log(f"{start.isoformat()}: {len(decisions)} decisions, {held} not trusted")
    return ticks


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--windows", nargs="+", type=Path, required=True, help="windows.jsonl.gz partitions, in time order")
    parser.add_argument("--out", type=Path, default=Path("local/layer4-audit.sqlite3"))
    parser.add_argument("--state", type=Path, help="engine state (default: <out>.state.sqlite3)")
    parser.add_argument("--history", type=int, help="ticks re-scored per tick (default: warm-up + 1)")
    args = parser.parse_args(argv)
    from core.detection.model import Detector
    detector = Detector()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with AuditLog(args.out) as audit, EngineStore(args.state or args.out.with_name(args.out.stem + ".state.sqlite3")) as store:
        engine = ResponseEngine.restore(store, audit, alphas=alphas_from_policy(detector.policy),
                                        neighbors=neighbors_from_sites(detector.extractor.sites))
        ticks = replay(read_windows_jsonl(args.windows), Layer4Runner(engine, detector, history=args.history))
        ok, count, _ = audit.verify()
    print(f"Wrote {args.out}: {ticks} ticks, {count} audit entries, chain {'OK' if ok else 'BROKEN'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
