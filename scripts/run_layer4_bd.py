"""Real-data Layer 4 run: WegenerNet 5-minute grid files -> L1 -> L3 -> L4 audit log for the dashboard.

    python -m scripts.run_layer4_bd --start 2024-07-01 --end 2024-07-14 --out local/layer4-real.sqlite3
    python -m dashboard.app --db local/layer4-real.sqlite3

For each of the detector's 162 sites (``config/network_sites.csv``) the 5-minute fields of the
``WN_L2_BD_v8_UTM_TF1_UTC_*`` folders are aggregated to the half-hourly values the detector was trained on
(:mod:`data_prep.bd_halfhourly`). Every half-hour value is then

* signed by a per-sensor offline test key and verified by the production Layer 1 verifier
  (``attacks.scenario.DatasetExperiment``), and the verdict is sent to ``ResponseEngine.on_verdict``;
* scored by the frozen Layer 3 detector, over each gap-free run in 14-day replay episodes
  (``score_stream``). The first 48 ticks of an episode are warm-up and stay unscored.

Layer 4 then decides at every half-hour label and writes the hash-chained audit log (plus the engine state
and the ``.head`` anchor). No attack is injected, so this shows how the system behaves on clean real data.
Importing archived data does not prove the original devices' authenticity: the signatures only cover the
path from this importer onward.
"""
from __future__ import annotations

import argparse
import glob
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from adapters.dataset import Measurement
from attacks.scenario import DatasetExperiment
from core.detection.adapter import score_stream
from core.detection.data import StreamData
from core.response.auditlog import AuditLog, anchor_path
from core.response.state import EngineStore
from core.response.trust import ResponseEngine, alphas_from_policy, neighbors_from_sites, sensor_id_for_site
from data_prep.bd_halfhourly import contiguous_runs, parse_date, read

SOURCE_ID = "wegenernet_l2_bd_v8"
# Detector variable -> the half-hourly quantity name each reading is signed with.
QUANTITIES = {"temperature_c": "T_z300m_HHM", "relative_humidity_pct": "RH_HHM", "precip_mm_30min": "Precip_HHS"}


def detector_scores(detector, halfhours, sites):
    """Layer 3 rows for every gap-free run of half hours."""
    values = halfhours.values.astype(np.float32).copy()
    values[..., 0] -= np.float32(273.15)                     # K -> degC, as in core.detection.data.extract
    flags = halfhours.flags.astype(np.float32)
    times = halfhours.times.astype("datetime64[ns]")
    parts = []
    for run in contiguous_runs(halfhours.times):
        data = StreamData(times[run], times[run] - np.timedelta64(30, "m"), values[run], flags[run], sites)
        parts.append(score_stream(detector, data))
    return pd.concat(parts, ignore_index=True) if parts else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", nargs="+", help="BD folders (default: ./WN_L2_BD_v8_UTM_TF1_UTC_20*)")
    parser.add_argument("--start", type=parse_date, default=parse_date("2024-07-01"), help="first day (UTC)")
    parser.add_argument("--end", type=parse_date, default=parse_date("2024-07-14"), help="last day (UTC), inclusive")
    parser.add_argument("--out", type=Path, default=Path("local/layer4-real.sqlite3"))
    parser.add_argument("--fresh", action="store_true", help="delete an existing audit log, state and anchor first")
    args = parser.parse_args(argv)
    folders = args.data or sorted(glob.glob("WN_L2_BD_v8_UTM_TF1_UTC_20*"))
    state_path = args.out.with_name(args.out.stem + ".state.sqlite3")
    if args.fresh:
        for p in (args.out, state_path, anchor_path(args.out),
                  *(Path(str(x) + s) for x in (args.out, state_path) for s in ("-wal", "-shm"))):
            p.unlink(missing_ok=True)
    elif args.out.exists():
        parser.error(f"{args.out} exists; pass --fresh to rebuild it")

    from core.detection.model import Detector
    detector = Detector()
    sites = detector.extractor.sites.reset_index(drop=True)
    cells = list(zip(sites.y_index.astype(int), sites.x_index.astype(int)))
    sensors = [sensor_id_for_site(s) for s in sites.site_id]

    t0 = time.perf_counter()
    hh = read(folders, cells, args.start, args.end)
    runs = contiguous_runs(hh.times)
    print(f"Read {len(hh.files)} files: {len(hh.times)} half hours x {len(sensors)} sites "
          f"({len(runs)} gap-free run(s)) in {time.perf_counter() - t0:.0f}s", flush=True)

    t0 = time.perf_counter()
    rows = detector_scores(detector, hh, sites)
    by_time = defaultdict(list)
    if rows is not None and len(rows):
        for t, idx in rows.groupby("time").indices.items():
            by_time[np.datetime64(t, "ns")] = idx
    alerts = int(rows["alert"].sum()) if rows is not None and len(rows) else 0
    print(f"Layer 3: {0 if rows is None else len(rows)} scored points, {alerts} alerts "
          f"in {time.perf_counter() - t0:.0f}s", flush=True)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory() as keys, AuditLog(args.out) as audit, EngineStore(state_path) as store:
        layer1 = DatasetExperiment(Path(keys), sensors, "layer4-real-data", offline_memory=True)
        engine = ResponseEngine.restore(store, audit, alphas=alphas_from_policy(detector.policy),
                                        quantities=dict(QUANTITIES), neighbors=neighbors_from_sites(sites))
        try:
            for k, label in enumerate(hh.times):
                ts = datetime.fromisoformat(str(label)).replace(tzinfo=timezone.utc)
                for i, sid in enumerate(sensors):
                    for j, quantity in enumerate(hh.quantities):
                        value = hh.values[k, i, j]
                        if not np.isfinite(value):
                            continue
                        m = Measurement(sensor_id=sid, observed_at=ts, quantity=quantity, value=float(value),
                                        unit=hh.units[j], source_id=SOURCE_ID,
                                        source_record_id=f"{label}|y{cells[i][0]}|x{cells[i][1]}|{quantity}")
                        event_id, verdict, _ = layer1.verify(m)
                        engine.on_verdict(event_id, verdict)        # stored in the inbox first,
                        layer1.verifier.acknowledge(event_id)       # then acknowledged (at-least-once)
                layer1.discard_delivered()
                idx = by_time.get(np.datetime64(label, "ns"))
                decisions = engine.step(ts, rows.iloc[idx] if idx is not None else None)
                if (k + 1) % 48 == 0 or k + 1 == len(hh.times):
                    held = sum(d.state != "trusted" for d in decisions)
                    print(f"  {ts:%Y-%m-%d %H:%M}: {len(decisions)} decisions, {held} not trusted", flush=True)
        finally:
            layer1.close()
        ok, count, _ = audit.verify()
    print(f"Wrote {args.out}: {len(hh.times)} ticks, {count} audit entries, chain {'OK' if ok else 'BROKEN'} "
          f"in {time.perf_counter() - t0:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
