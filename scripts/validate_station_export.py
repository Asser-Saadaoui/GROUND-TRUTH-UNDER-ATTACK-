"""Independent check of an export of ``scripts/export_stations.py`` against the source files.

    python -m scripts.validate_station_export local/stations-export

The source files are read again with netCDF4 (the export uses xarray/h5netcdf), and every exported
value is re-derived with NumPy, without calling the Layer 2 feature code:

- the source files still have the SHA-256 the manifest records;
- every journal record: observation id formula, wire bytes digest, signed value = source value,
  QGrid = source QGrid, status valid (the export is clean data);
- every row and FeatureWindow: all features recomputed from the source series (24 h history,
  6 nearest stations), the window's readings, ids and lineage references into the journal.

Writes ``independent-validation.json`` into the export directory.
"""
import argparse
from collections import Counter, deque
import csv
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path

import numpy as np
from netCDF4 import Dataset

from core.contracts import FeatureWindow
from core.utils import ROOT, sha256

STEP = timedelta(minutes=5)


def number(v):
    return None if np.ma.is_masked(v) or not np.isfinite(v) else float(v)


def lines(path):
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        yield from stream


def expected_features(seq, run, censored, current, peers):
    """Recompute one station/quantity's features with NumPy (seq: last <= 288 values, None = hole)."""
    def tail(n):
        part = seq[-n:]
        return np.array(part, float) if len(part) == n and None not in part else None
    f = {"latest": current, "history_count": float(sum(v is not None for v in seq)),
         "run_length_identical": float(run) if current is not None else None,
         "run_length_left_censored": float(censored) if current is not None else None}
    a = tail(2)
    f["delta_5min"] = float(a[-1] - a[0]) if a is not None else None
    a = tail(13)
    f["delta_1h"] = float(a[-1] - a[0]) if a is not None else None
    f["zero_diff_count_1h"] = float(np.count_nonzero(np.diff(a) == 0)) if a is not None else None
    f["max_abs_delta_1h"] = float(np.abs(np.diff(a)).max()) if a is not None else None
    for n, name in ((12, "std_1h"), (72, "std_6h")):
        a = tail(n)
        f[name] = float(np.std(a)) if a is not None else None
    a = tail(288)
    f["mean_24h"] = float(np.mean(a)) if a is not None else None
    valid = [v for v in peers if v is not None]
    f["neighbor_count"] = float(len(valid))
    f["minus_neighbor_mean"] = current - float(np.mean(valid)) if current is not None and valid else None
    f["minus_neighbor_median"] = current - float(np.median(valid)) if current is not None and len(valid) >= 3 else None
    return f


def exhausted(day_iters):
    for compact, windows, lineages in day_iters.values():
        assert next(compact, None) is None and next(windows, None) is None and next(lineages, None) is None


def validate(directory):
    out = Path(directory)
    manifest = json.loads((out / "manifest.json").read_text())
    stations, neighbors = manifest["stations"], manifest["neighbors"]
    quantities = manifest["quantities"]
    start = datetime.fromisoformat(manifest["start"]).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(manifest["end"]).replace(tzinfo=timezone.utc)
    checks = 0

    def equal(actual, expected, label):
        nonlocal checks
        checks += 1
        assert (actual is None and expected is None) or (
            actual is not None and expected is not None and np.isclose(actual, expected, rtol=1e-12, atol=1e-10)), \
            (label, actual, expected)

    for item in manifest["sources"]:
        assert sha256(ROOT / item["path"]) == item["sha256"], f"source changed: {item['path']}"   # absolute paths stay absolute
    digests = {item["path"]: item["sha256"] for item in manifest["sources"]}

    # 1. journals: ids, wire digests, signed values = source values
    seen, lookup, statuses, cache = set(), {}, Counter(), {}

    def source_arrays(path):
        if path not in cache:
            cache.clear()
            with Dataset(ROOT / path) as f:
                cache[path] = {name: f[name][:] for spec in quantities.values() for name in (spec["quality_field"],)}
                cache[path].update({q: f[q][:] for q in quantities})
        return cache[path]

    journals = [out / "warmup-observations.jsonl.gz", *sorted(out.glob("????-??-??/observations.jsonl.gz"))]
    values = {}                                       # (station, quantity, timestamp) -> value
    for journal in journals:
        for line in lines(journal):
            record = json.loads(line)
            s, event = record["source"], record["event"]
            raw = event["reading"]
            text = f"wegenernet-bd-observation|{s['file_sha256']}|{s['quantity']}|{s['timestamp']}|{s['y']}|{s['x']}"
            oid = hashlib.sha256(text.encode()).hexdigest()
            assert oid == s["observation_id"] and oid not in seen, s
            assert digests[s["file"]] == s["file_sha256"]
            seen.add(oid)
            assert hashlib.sha256(bytes.fromhex(record["wire_cbor_hex"])).hexdigest() == event["raw_message_sha256"]
            assert raw["sensor_id"] == s["sensor_id"] and raw["quantity"] == s["quantity"] and raw["value"] == s["raw_value"]
            assert datetime.fromisoformat(raw["timestamp"].replace("Z", "+00:00")) == datetime.fromisoformat(s["timestamp"])
            arrays = source_arrays(s["file"])
            equal(s["raw_value"], number(arrays[s["quantity"]][s["file_row"], s["y"], s["x"]]), ("source value", oid))
            equal(s["quality"], number(arrays[quantities[s["quantity"]]["quality_field"]][s["file_row"], s["y"], s["x"]]),
                  ("source QGrid", oid))
            statuses[event["status"]] += 1
            key = (s["sensor_id"], s["quantity"], s["timestamp"])
            lookup[key] = oid
            values[key] = (s["raw_value"] if event["status"] == "valid" else None, s["quality"])
    assert set(statuses) == {"valid"}, statuses

    # 2. rows, windows and lineage, recomputed interval by interval from the source values
    history = {(st, q): deque(maxlen=288) for st in stations for q in quantities}
    runs = {key: (0, True) for key in history}
    first = start - timedelta(days=manifest["warmup_days"])
    t, rows = first, 0
    day_iters = {}
    while t < end:
        current = {(st, q): values.get((st, q, t.isoformat()), (None, None))[0] for st in stations for q in quantities}
        for key, value in current.items():
            hist = history[key]
            previous = hist[-1] if hist else None
            old_run, old_censored = runs[key]
            if value is None:
                runs[key] = (0, True)
            elif previous is not None and value == previous:
                runs[key] = (old_run + 1, old_censored)
            else:
                runs[key] = (1, previous is None)
            hist.append(value)
        if t >= start:
            day = t.date().isoformat()
            if day not in day_iters:
                exhausted(day_iters)
                d = out / day
                day_iters = {day: (csv.DictReader(gzip.open(d / "compact.csv.gz", "rt", encoding="utf-8", newline="")),
                                   lines(d / "windows.jsonl.gz"), lines(d / "lineage.jsonl.gz"))}
            compact, windows, lineages = day_iters[day]
            for st in sorted(stations):
                row, window, lineage = next(compact), FeatureWindow.model_validate_json(next(windows)), json.loads(next(lineages))
                assert row["timestamp"] == t.isoformat() and row["station_id"] == st
                assert window.window_id == row["window_id"] == lineage["window_id"]
                assert window.start == t and window.end == t + STEP and window.as_of == t + STEP
                for reading in window.readings:
                    r = reading.provenance.reading
                    assert r.sensor_id == st and r.observed_at == t and reading.provenance.status == "valid"
                    equal(r.value, values[(st, r.quantity, t.isoformat())][0], ("window reading", st, t))
                row_values = {k: (float(v) if v else None) for k, v in row.items()
                              if k.split("__")[-1] not in ("status", "eligible", "quality_flags", "observation_id")
                              and "__" in k}
                for q in quantities:
                    key = (st, q)
                    expected = expected_features(list(history[key]), *runs[key], current[key],
                                                 [current[(p, q)] for p in neighbors[st]])
                    expected["qgrid"] = values.get((st, q, t.isoformat()), (None, None))[1]
                    for name, value in expected.items():
                        equal(row_values[f"{q}__{name}"], value, (t, st, q, name))
                    oid = lookup.get((st, q, t.isoformat()))
                    assert row[f"{q}__status"] == ("valid" if oid else "missing")
                    assert (row[f"{q}__observation_id"] or None) == lineage["observations"][q] == oid
                    h = lineage["history"][q]
                    ids = [lookup.get((st, q, (t - STEP * (h["slots"] - 1 - i)).isoformat())) for i in range(h["slots"])]
                    assert ids[0] == h["first_id"] and ids[-1] == h["last_id"]
                    assert [i for i, v in enumerate(ids) if v is None] == h["missing_offsets"]
                    assert all(lookup.get((p, q, t.isoformat())) == oid for p, oid in lineage["neighbors"][q].items())
                for group in (window.temporal_features, window.spatial_features):
                    for v in group.values:
                        equal(v.value, row_values[v.name], ("window feature", v.name))
                rows += 1
        t += STEP
    exhausted(day_iters)
    expected_rows = len(stations) * int((end - start) / STEP)
    assert rows == expected_rows, (rows, expected_rows)
    result = dict(rows=rows, expected_rows=expected_rows, numeric_comparisons=checks, journal_records=len(seen),
                  statuses=dict(statuses), source_files=len(digests), start=manifest["start"], end=manifest["end"],
                  reader="netCDF4 (independent of the export's xarray/h5netcdf reader)", exit_status=0)
    (out / "independent-validation.json").write_text(json.dumps(result, indent=2))
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("output")
    print(json.dumps(validate(p.parse_args(argv).output), indent=2))


if __name__ == "__main__":
    main()
