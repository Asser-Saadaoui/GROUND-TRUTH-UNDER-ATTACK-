"""Layers 1 and 2 over the 5-minute station data: sign, verify, process and export a date range.

    python -m scripts.export_stations --start 2024-03-04 --end 2024-03-06 --output local/stations-export

Every reading of the 155 stations is signed with public OFFLINE TEST keys (an offline experiment, not
source authentication), verified by the production verifier and processed by Layer 2
(``core/processing/stations.py``). The ``--warmup-days`` before ``--start`` fill Layer 2's 24-hour
history: they go through Layers 1 and 2 and are kept in the observation journal, but give no windows.
Days are day files: the file of day D holds the intervals ending at D 00:00 ... D 23:55.

Output (a new directory):

    manifest.json, experiment-public-keys.json, warmup-observations.jsonl.gz, SUCCESS.json
    YYYY-MM-DD/observations.jsonl.gz   every Layer 1 verdict with its source evidence and wire bytes
    YYYY-MM-DD/windows.jsonl.gz        one FeatureWindow per station and interval
    YYYY-MM-DD/compact.csv.gz          the same as flat rows (columns: compact-schema.json)
    YYYY-MM-DD/lineage.jsonl.gz        which observations entered each window
    YYYY-MM-DD/SUCCESS.json            counts and SHA-256 of the day's files

``python -m scripts.validate_station_export <output>`` re-derives every exported value from the
source files with an independent reader.
"""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import tempfile
import time

import numpy as np

from adapters.feature_export import FeatureExport
from adapters.wegenernet_stations import StationSource, nearest
from attacks.scenario import DatasetExperiment
from core.contracts import FeatureWindow
from core.processing.stations import StationEngine
from core.utils import sha256

KEY_SEED = "wegenernet_bd_stations_public_fixture"


def export(start, end, out, warmup_days=1, *, offline_memory=True, sites=None, files=None):
    """``sites``/``files``: see ``StationSource`` (tests). ``offline_memory=False`` keeps the Layer 1
    states on disk instead of in memory; both give byte-identical outputs."""
    start, end = np.datetime64(start, "D"), np.datetime64(end, "D")
    if end <= start or warmup_days < 0:
        raise ValueError("Need start < end and warmup_days >= 0")
    source = StationSource(start - np.timedelta64(warmup_days, "D"), end, sites=sites, files=files)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=False)
    neighbors = nearest(source.sites)
    manifest = dict(
        format_version="stations-5min-1", interval_seconds=300, start=str(start), end=str(end),
        warmup_days=warmup_days, key_seed=KEY_SEED, stations=source.site_ids, neighbors=neighbors,
        quantities={q: dict(unit=u, quality_field=f, variable=v) for q, (u, f, v) in source.quantities.items()},
        provenance="Public reproducible OFFLINE EXPERIMENT signatures; not source authentication.",
        window="[interval end, interval end + 5 min); as_of = interval end + 5 min",
        quality="QGrid (0-2, 0 = clean) from the source file; quality metadata, not signed",
        references="No independent reference in Layer 2; the detector's network check uses GeoSphere stations")
    started = time.monotonic()
    engine = StationEngine(source.site_ids, neighbors, source.quantities)
    partitions, sources = {}, {}
    day = writer = journal = stats = None

    def close_day():
        writer.close()
        journal.close()
        directory = out / day
        stats["sizes_bytes"] = {p.name: p.stat().st_size for p in sorted(directory.iterdir())}
        stats["sha256"] = {name: sha256(directory / name) for name in stats["sizes_bytes"]}
        (directory / "SUCCESS.json").write_text(json.dumps(stats, indent=2))
        partitions[day] = stats

    with tempfile.TemporaryDirectory(dir=out, prefix=".offline-state-") as td, \
            gzip.open(out / "warmup-observations.jsonl.gz", "wt", compresslevel=6, encoding="utf-8") as warm:
        session = DatasetExperiment(Path(td), source.site_ids, KEY_SEED, offline_memory=offline_memory)
        try:
            (out / "experiment-public-keys.json").write_text(json.dumps(session.enrollment, indent=2))
            for end_ts, samples, evidence in source.snapshots():
                label = end_ts.date().isoformat()
                target = np.datetime64(label, "D") >= start
                if target and label != day:
                    if day is not None:
                        close_day()
                    day = label
                    (out / day).mkdir()
                    writer = FeatureExport(out / day)
                    journal = gzip.open(out / day / "observations.jsonl.gz", "wt", compresslevel=6, encoding="utf-8")
                    stats = dict(intervals=0, empty_intervals=0, observations=0, statuses={}, quality={})
                    (out / day / "FeatureWindow.schema.json").write_text(json.dumps(FeatureWindow.model_json_schema()))
                sink = journal if target else warm
                events = []
                for sample, meta in zip(samples, evidence, strict=True):
                    event_id, event, payload = session.verify(sample)
                    events.append(event)
                    sources[meta["file"]] = meta["file_sha256"]
                    sink.write(json.dumps(dict(source=meta, event_id=event_id, event=event.model_dump(mode="json"),
                                               wire_cbor_hex=payload.hex()), separators=(",", ":")) + "\n")
                    session.verifier.acknowledge(event_id)
                    if target:
                        stats["observations"] += 1
                        stats["statuses"][event.status] = stats["statuses"].get(event.status, 0) + 1
                        q = stats["quality"].setdefault(sample.quantity, dict(total=0, missing=0, zero=0, nonzero=0))
                        q["total"] += 1
                        q["missing" if meta["quality"] is None else "nonzero" if meta["quality"] > 0 else "zero"] += 1
                session.discard_delivered()
                results = engine.process(end_ts, events, evidence)
                if target:
                    for window, row, lineage in results:
                        writer.write(window, row, lineage)
                    stats["intervals"] += 1
                    stats["empty_intervals"] += not samples
                    if stats["intervals"] % 72 == 0:
                        print(f"{day}: {stats['intervals']} intervals, {writer.rows} rows", flush=True)
            if day is not None:
                close_day()
        finally:
            session.close()
    manifest["sources"] = [dict(path=p, sha256=h) for p, h in sorted(sources.items())]
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2))
    rows = sum(p["intervals"] for p in partitions.values()) * len(source.site_ids)
    expected = int((end - start) / np.timedelta64(1, "D")) * 288 * len(source.site_ids)
    if rows != expected:
        raise RuntimeError(f"Cardinality mismatch: {rows} rows, expected {expected}")
    result = dict(rows=rows, expected_rows=expected, stations=len(source.site_ids), partitions=partitions,
                  statuses=dict(sum((Counter(p["statuses"]) for p in partitions.values()), Counter())),
                    elapsed_seconds=round(time.monotonic() - started, 1))
    (out / "SUCCESS.json").write_text(json.dumps(result, indent=2))
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--start", required=True, help="first day file (YYYY-MM-DD)")
    p.add_argument("--end", required=True, help="day after the last day file")
    p.add_argument("--output", required=True, help="new directory")
    p.add_argument("--warmup-days", type=int, default=1)
    a = p.parse_args(argv)
    result = export(a.start, a.end, a.output, a.warmup_days)
    print(json.dumps({k: v for k, v in result.items() if k != "partitions"}, indent=2))


if __name__ == "__main__":
    main()
