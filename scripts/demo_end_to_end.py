"""End-to-end demo on real data: the four layers over 12 hours of the 155 stations, with three attacks.

    python -m scripts.demo_end_to_end [--day 2024-03-05] [--hours 12] [--out local/demo-audit-log.sqlite3]
    python -m scripts.demo_end_to_end --replace-csv my_attack.csv     # your own attack instead of the three below
    python -m scripts.demo_end_to_end --pace 3        # at most one interval every 3 s, to watch it on the dashboard
    python -m dashboard.app --db local/demo-audit-log.sqlite3

Needs the 5-minute data in data/ and the detector's frozen model (``python -m core.detection.stages all``).
Takes about 4 minutes.

- Layer 1: every reading is signed at its station (public OFFLINE TEST keys) and checked by the
  production verifier.
- Layer 2: ``StationEngine`` validates and aligns each 5-minute interval (FeatureWindows).
- Layer 3: the frozen detector selection scores each interval (``core.detection.detector.Detector``). Its
  25-hour buffer is filled from the archive before the demo starts.
- Layer 4: ``ResponseEngine`` decides for every station and writes the hash-chained audit log.

Attacks (default stations; the day is in the 2024 test year):

- spoofed sensor: +2 K on temperature at SPOOFED for 6 hours, added before signing. The signature
  is valid, so only Layer 3 can see it;
- forged messages: three readings of FORGED altered in transit within 10 minutes (signature broken);
- replay: one authentic old record of REPLAYED sent again.

``--replace-csv`` replaces these three with your own attack: a CSV with the columns ``time, site_id,
variable, value`` (time = 5-minute interval end in UTC, variable T, RH or Precip, value in degC, % or
mm per 5 min), the format ``scripts/try_detector.py`` reads and writes. Each value replaces the
recorded one at its station before signing, as a compromised sensor would send it. The demo then
starts at 00:00 of the first day in the file and runs until 2 hours after its last time (at most
3 days; about 4 minutes per 12 hours).
"""
from __future__ import annotations

import argparse
import json
import tempfile
import time
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd

SPOOFED, FORGED, REPLAYED = "grid_y083_x113", "grid_y113_x053", "grid_y038_x158"
SPOOF_TICKS = range(24, 96)                  # 2 h ... 8 h into the demo
SPOOF_KELVIN = 2.0
KELVIN = 273.15                              # the source sends temperature in K
FORGE = {(60, "T_z300m"), (60, "RH"), (61, "Precip")}
REPLAY_TICK, REPLAY_FROM = 30, 2


def jury_values(path, quantities):
    """``{(UTC-naive interval end, station, source quantity): value in source units}`` from the CSV."""
    from scripts.try_detector import VARIABLES, read_replacements
    df = read_replacements(path)
    names = list(quantities)                         # the detector's variable order: T, RH, Precip
    out = {}
    for time, station, variable, value in df.itertuples(index=False):
        q = names[VARIABLES[variable]]
        out[(pd.Timestamp(time), station, q)] = value + KELVIN if quantities[q][0] == "K" else value
    return df, out


def build(out, day=None, hours=None, replace=None, pace=0.0):
    from adapters.wegenernet import load_range
    from adapters.wegenernet_stations import StationSource, nearest
    from attacks.scenario import DatasetExperiment
    from core.detection.detector import Detector, Snapshot
    from core.processing.stations import StationEngine
    from core.provenance.codec import decode_reading, encode_reading
    from core.response.auditlog import AuditLog, anchor_path
    from core.response.trust import ResponseEngine, alphas_from_selection
    from core.detection.common import REPORTS, read_json

    jury, df = {}, None
    if replace is not None:
        from adapters.wegenernet_stations import quantities
        df, jury = jury_values(replace, quantities())
        first_day = df.time.min().floor("D")
        day = day or str(first_day.date())
        hours = hours or float(np.ceil((df.time.max() - pd.Timestamp(day)) / pd.Timedelta(hours=1)) + 2)
    day = np.datetime64(day or "2024-03-05", "D")
    hours = hours or 12
    ticks = int(hours * 12)
    if not 0 < ticks <= 3 * 288:
        raise ValueError("hours must be in (0, 72]")
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # a stale head anchor or WAL file would taint the new log
    for stale in (out, anchor_path(out), out.with_name(out.name + "-wal"), out.with_name(out.name + "-shm")):
        stale.unlink(missing_ok=True)

    source = StationSource(day, day + np.timedelta64(int(np.ceil(ticks / 288)), "D"))
    builtin = replace is None
    if builtin:
        for station in (SPOOFED, FORGED, REPLAYED):
            if station not in source.site_ids:
                raise ValueError(f"{station} is not a selected station")
    else:
        unknown = sorted(set(df.site_id) - set(source.site_ids))
        if unknown:
            raise ValueError(f"unknown station(s) in {replace}: {unknown[:5]}")
    neighbors = nearest(source.sites)
    detector = Detector.from_disk()
    archive = load_range(day - np.timedelta64(2, "D"), day)               # the 25 hours before the demo, for Layer 3's buffer
    n = detector.scorer.size
    detector.prefill(archive.starts[-n:], archive.values[-n:], archive.flags[-n:])
    engine = StationEngine(source.site_ids, neighbors, source.quantities)
    snapshot = Snapshot(source.site_ids, source.quantities)
    selected = read_json(REPORTS / "selection.json")["selected"]
    summary = {"layer3_alerts": 0, "layer3_network_alarms": 0, "provenance_failures": 0, "state_changes": []}
    if not builtin:
        summary["csv_values_applied"] = 0

    with tempfile.TemporaryDirectory() as td, AuditLog(out) as log:
        session = DatasetExperiment(Path(td), source.site_ids, "layer4-dashboard-demo", offline_memory=True)
        response = ResponseEngine(audit=log, alphas=alphas_from_selection(selected), neighbors=neighbors)
        first = None
        try:
            for k, (end, samples, evidence) in enumerate(source.snapshots()):
                if k >= ticks:
                    break
                tick_started = time.monotonic()
                if first is None and not builtin:
                    first = end
                    stations_hit = sorted(set(df.site_id))
                    log.append(end, "demo_notice", {
                        "data": f"WegenerNet 5-minute data, {len(source.site_ids)} stations, {hours:g} h from {end:%Y-%m-%d %H:%M} UTC",
                        "layer1": "real signer and verifier, public OFFLINE TEST keys",
                        "layer3": "frozen detector selection (live scorer)",
                        "attacks": {Path(replace).name: f"{len(df)} values on {', '.join(sorted(set(df.variable)))} at "
                                    f"{len(stations_hit)} station(s) ({', '.join(stations_hit[:3])}"
                                    f"{', ...' if len(stations_hit) > 3 else ''}), "
                                    f"{df.time.min():%Y-%m-%d %H:%M} to {df.time.max():%Y-%m-%d %H:%M} UTC, "
                                    "written at the source before signing"}})
                if first is None:
                    first = end
                    log.append(end, "demo_notice", {
                        "data": f"WegenerNet 5-minute data, {len(source.site_ids)} stations, {hours} h from {end:%Y-%m-%d %H:%M} UTC",
                        "layer1": "real signer and verifier, public OFFLINE TEST keys",
                        "layer3": "frozen detector selection (live scorer)",
                        "attacks": {SPOOFED: f"+{SPOOF_KELVIN:g} K on temperature from "
                                             f"{end + SPOOF_TICKS.start * timedelta(minutes=5):%H:%M} to "
                                             f"{end + SPOOF_TICKS.stop * timedelta(minutes=5):%H:%M}, signed at the source",
                                    FORGED: f"3 readings altered in transit at {end + 60 * timedelta(minutes=5):%H:%M}-"
                                            f"{end + 61 * timedelta(minutes=5):%H:%M}",
                                    REPLAYED: f"old record replayed at {end + REPLAY_TICK * timedelta(minutes=5):%H:%M}"}})
                verdicts, l2_events, l2_evidence = [], [], []
                key = pd.Timestamp(end).tz_convert(None)
                for sample, meta in zip(samples, evidence):
                    if jury and (key, sample.sensor_id, sample.quantity) in jury:
                        sample = sample.model_copy(update={"value": float(jury[key, sample.sensor_id, sample.quantity])})
                        summary["csv_values_applied"] += 1
                    if builtin and sample.sensor_id == SPOOFED and sample.quantity == "T_z300m" and k in SPOOF_TICKS \
                            and sample.value is not None:
                        sample = sample.model_copy(update={"value": sample.value + SPOOF_KELVIN})
                    payload = session.sign(sample)
                    if builtin and sample.sensor_id == REPLAYED and sample.quantity == "RH" and k == REPLAY_FROM:
                        old = payload
                    if builtin and sample.sensor_id == FORGED and (k, sample.quantity) in FORGE:
                        reading = decode_reading(payload)
                        payload = encode_reading(reading.model_copy(update={"value": (reading.value or 0.0) + 10.0}))
                    event_id, verdict = session.deliver(payload, sample.sensor_id)
                    session.verifier.acknowledge(event_id)
                    verdicts.append((event_id, verdict))
                    l2_events.append(verdict)
                    l2_evidence.append(meta)
                if builtin and k == REPLAY_TICK:
                    event_id, verdict = session.deliver(old, REPLAYED)     # reaches Layer 4 only
                    session.verifier.acknowledge(event_id)
                    verdicts.append((event_id, verdict))
                session.discard_delivered()

                snapshot.start(end)
                for window, _, _ in engine.process(end, l2_events, l2_evidence):
                    snapshot.add_window(window)
                rows = detector.push(snapshot)
                for explanation in detector.explanations():
                    if explanation["station"] is None:          # network check: the whole network, once per variable
                        log.append(end, "layer3_network_alarm", explanation)
                        summary["layer3_network_alarms"] += 1
                    else:
                        log.append(end, "layer3_alert", explanation, sensor_id=explanation["station"])
                        summary["layer3_alerts"] += 1
                for event_id, verdict in verdicts:
                    response.on_verdict(event_id, verdict)
                for d in response.step(end, rows):
                    summary["provenance_failures"] += d.category == "provenance_failure"
                    if d.state != d.previous_state:
                        summary["state_changes"].append(f"{d.ts:%H:%M} {d.sensor_id} {d.previous_state} -> {d.state}"
                                                        f" ({d.cause or 'recovered'})")
                if k % 24 == 23:
                    print(f"{end:%H:%M} UTC: {k + 1}/{ticks} intervals", flush=True)
                time.sleep(max(0.0, pace - (time.monotonic() - tick_started)))
        finally:
            session.close()
        ok, count, _ = log.verify()
    if not builtin and summary["csv_values_applied"] < len(df):
        print(f"note: {len(df) - summary['csv_values_applied']} of {len(df)} CSV values fall outside the demo "
              "window or on a missing interval and were not sent")
    print(f"Wrote {out}: {count} audit entries, chain {'OK' if ok else 'BROKEN'}")
    print(json.dumps(summary, indent=2))
    return out, summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--day", default=None, help="first day to stream (default 2024-03-05; 2024 = test year)")
    parser.add_argument("--hours", type=float, default=None, help="default 12, at most 72")
    parser.add_argument("--out", default="local/demo-audit-log.sqlite3")
    parser.add_argument("--replace-csv", type=Path, help="your own attack: time, site_id, variable, value")
    parser.add_argument("--pace", type=float, default=0.0, help="minimum seconds per 5-minute interval (live viewing)")
    a = parser.parse_args(argv)
    build(a.out, a.day, a.hours, a.replace_csv, a.pace)


if __name__ == "__main__":
    main()
