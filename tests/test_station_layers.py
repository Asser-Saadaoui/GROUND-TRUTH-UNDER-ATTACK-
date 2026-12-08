"""Layers 1-2 on the 5-minute station data: record source, station engine, export and its validator.

Most tests use a small synthetic file in the WegenerNet BD layout (3 x 3 pixels, two days); the last
ones need the real archive and the extraction cache (data/) and are skipped without them.
"""
import gzip
import itertools
import json
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd
import pytest

netCDF4 = pytest.importorskip("netCDF4")

from adapters.wegenernet import EPOCH  # noqa: E402
from adapters.wegenernet_stations import StationSource, nearest, observation_id  # noqa: E402
from core.contracts import SignedReading, VerifiedReading  # noqa: E402
from core.processing.stations import StationEngine  # noqa: E402
from core.utils import ROOT  # noqa: E402

QUANTITIES = {"T_z300m": ("K", "QGrid_T", "temperature_c"), "RH": ("%", "QGrid_RH", "relative_humidity_pct"),
              "Precip": ("mm", "QGrid_Precip", "precip_mm_5min")}
X = np.array([557450.0, 558950.0, 560450.0], np.float32)
Y = np.array([5190650.0, 5192150.0, 5193650.0], np.float32)


def bd_file(path, day, corrupt_rows=()):
    """One synthetic BD day file: 288 end-labelled 5-minute rows on a 3 x 3 grid."""
    day = np.datetime64(day, "D")
    with netCDF4.Dataset(path, "w") as f:
        f.createDimension("time", 288)
        f.createDimension("nv", 2)
        f.createDimension("Y", 3)
        f.createDimension("X", 3)
        minutes = (day - EPOCH).astype("int64") + 5 * np.arange(288)
        t = f.createVariable("time", "i4", ("time",))
        t.units = "minutes since 2007-01-01 00:00:00+00"
        t[:] = minutes
        b = f.createVariable("time_bnds", "i4", ("time", "nv"))
        bounds = np.stack([minutes - 5, minutes], axis=1)
        for r in corrupt_rows:
            bounds[r, 0] -= 1                          # interval of 6 minutes: not a valid row
        b[:] = bounds
        for name, values in (("X", X), ("Y", Y)):
            v = f.createVariable(name, "f4", (name,))
            v.units = "m"
            v[:] = values
        k = np.arange(288)[:, None, None]
        yy, xx = np.meshgrid(np.arange(3), np.arange(3), indexing="ij")
        fields = {"T_z300m": 283.15 + 0.01 * k + 0.1 * yy + 0.05 * xx,
                  "RH": 60.0 + 0.02 * k + yy - xx,
                  "Precip": np.where((k > 100) & (k < 110), 0.2 + 0.0 * yy, 0.0 * (yy + k))}
        fields["RH"][(k == 50) & (yy == 1) & (xx == 1)] = np.nan          # one missing value
        for name, (unit, flag, _) in QUANTITIES.items():
            v = f.createVariable(name, "f4", ("time", "Y", "X"), fill_value=np.float32(np.nan))
            v.units = unit
            v[:] = np.broadcast_to(fields[name], (288, 3, 3)).astype("f4")
            q = f.createVariable(flag, "f4", ("time", "Y", "X"), fill_value=np.float32(4.0))
            quality = np.zeros((288, 3, 3), "f4")
            quality[60:66, 0, 2] = 1.5                                       # a flagged patch
            q[:] = quality
    return path


def sites():
    yy, xx = np.meshgrid(np.arange(3), np.arange(3), indexing="ij")
    yi, xi = yy.ravel(), xx.ravel()
    return pd.DataFrame({"site_id": [f"grid_y{a:03d}_x{b:03d}" for a, b in zip(yi, xi)], "y_index": yi,
                         "x_index": xi, "easting_m": X[xi].astype(float), "northing_m": Y[yi].astype(float)})


@pytest.fixture
def two_days(tmp_path):
    return {np.datetime64("2024-01-01", "D"): bd_file(tmp_path / "WN_L2_BD_v8_UTM_TF1_UTC_2024-01-01.nc", "2024-01-01"),
            np.datetime64("2024-01-02", "D"): bd_file(tmp_path / "WN_L2_BD_v8_UTM_TF1_UTC_2024-01-02.nc", "2024-01-02",
                                                      corrupt_rows=(5,))}


def test_source_reads_values_quality_and_lineage(two_days):
    source = StationSource("2024-01-01", "2024-01-04", sites=sites(), files=two_days)
    snaps = list(source.snapshots())
    assert len(snaps) == 3 * 288                                    # the missing third day gives empty snapshots
    end, samples, evidence = snaps[0]
    assert end == datetime(2024, 1, 1, tzinfo=timezone.utc) and len(samples) == 27
    first = {(m.sensor_id, m.quantity): (m, e) for m, e in zip(samples, evidence)}
    m, e = first[("grid_y001_x002", "T_z300m")]
    assert m.unit == "K" and m.value == float(np.float32(283.15 + 0.1 + 0.1))
    assert e["file_row"] == 0 and e["quality"] == 0.0 and e["raw_value"] == m.value
    assert e["observation_id"] == m.source_record_id == observation_id(e["file_sha256"], "T_z300m", end, 1, 2)
    assert 46.5 < m.location.latitude < 47.5 and 15.5 < m.location.longitude < 16.5   # Feldbach region
    k50 = {(m.sensor_id, m.quantity): m for m in snaps[50][1]}
    assert k50[("grid_y001_x001", "RH")].value is None                       # NaN is a signed missing value
    k60 = {(m.sensor_id, m.quantity): e for m, e in zip(snaps[60][1], snaps[60][2])}
    assert k60[("grid_y000_x002", "Precip")]["quality"] == 1.5
    assert snaps[288 + 5][1] == [] and snaps[288 + 6][1]                    # corrupt row -> empty interval
    assert all(not s for _, s, _ in snaps[2 * 288:])
    assert [t for t, _, _ in snaps] == [snaps[0][0] + i * timedelta(minutes=5) for i in range(len(snaps))]


SEQUENCE = itertools.count()


def verdict(sensor, quantity, value, when, status="valid"):
    raw = SignedReading(schema_version="1.0", sensor_id=sensor, key_id="k", stream_id="s",
                        timestamp=when.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), sequence=next(SEQUENCE), quantity=quantity,
                        value=None if value is None else float(value), unit=QUANTITIES[quantity][0],
                        prev_hash=b"\0" * 32, signature=b"\0" * 64)
    signature = {"valid": True, "bad_signature": False, "replay": True, "gap": True}[status]
    return VerifiedReading(schema_version="1.0", reading=raw, status=status, signature_verified=signature,
                           checked_at=when)


def interval(t, values, status=None):
    """Verdicts and evidence of one interval; values: {(sensor, quantity): value}."""
    status = status or {}
    events = [verdict(s, q, v, t, status.get((s, q), "valid")) for (s, q), v in values.items()]
    evidence = [{"observation_id": f"{s}|{q}|{t.isoformat()}", "quality": 0.0} for (s, q) in values]
    return events, evidence


def test_engine_features_history_and_rejections():
    t0 = datetime(2024, 1, 1, 0, 5, tzinfo=timezone.utc)
    a, b, c, d = "grid_y000_x000", "grid_y000_x001", "grid_y001_x000", "grid_y001_x001"
    engine = StationEngine([a, b, c, d], {a: [b, c, d], b: [a], c: [a], d: [a]}, QUANTITIES)
    for k in range(14):
        t = t0 + k * timedelta(minutes=5)
        temp = 283.0 + (0.0 if k < 5 else 0.5 * (k - 4))            # flat for 5 intervals, then rising
        values = {(s, q): (temp + i if q == "T_z300m" else 60.0 if q == "RH" else 0.0)
                  for i, s in enumerate((a, b, c, d)) for q in QUANTITIES}
        status = {(a, "RH"): "bad_signature"} if k == 13 else None
        out = {row["station_id"]: (w, row, lin) for w, row, lin in engine.process(t, *interval(t, values, status))}
    w, row, lineage = out[a]
    assert row["T_z300m__latest"] == 283.0 + 4.5 and row["T_z300m__delta_5min"] == 0.5
    assert row["T_z300m__delta_1h"] == 283.0 + 4.5 - 283.0 and row["T_z300m__history_count"] == 14.0
    assert row["T_z300m__run_length_identical"] == 1.0 and row["Precip__run_length_identical"] == 14.0
    assert row["Precip__run_length_left_censored"] == 1.0
    assert row["T_z300m__minus_neighbor_mean"] == -2.0 and row["T_z300m__minus_neighbor_median"] == -2.0
    assert row["RH__status"] == "bad_signature" and row["RH__eligible"] is False and row["RH__latest"] is None
    assert row["RH__run_length_identical"] is None and "provenance_ineligible" in row["RH__quality_flags"]
    assert row["T_z300m__std_1h"] is not None and row["T_z300m__std_6h"] is None   # 14 < 72 intervals
    assert w.window_id == row["window_id"] == lineage["window_id"] and w.start == t and w.as_of == t + timedelta(minutes=5)
    assert {r.provenance.reading.quantity for r in w.readings} == set(QUANTITIES)
    assert lineage["neighbors"]["T_z300m"] == {p: f"{p}|T_z300m|{t.isoformat()}" for p in (b, c, d)}
    # a missing interval clears the history
    later = t + timedelta(minutes=15)
    values = {(s, q): 1.0 for s in (a, b, c, d) for q in QUANTITIES}
    (w, row, _), *_ = engine.process(later, *interval(later, values))
    assert row["T_z300m__history_count"] == 1.0 and row["T_z300m__delta_5min"] is None
    with pytest.raises(ValueError, match="increase"):
        engine.process(t, *interval(t, values))
    events, evidence = interval(later + timedelta(minutes=5), {(a, "RH"): 1.0})
    with pytest.raises(ValueError, match="Two readings"):
        engine.process(later + timedelta(minutes=5), events * 2, evidence * 2)


def test_export_is_reproducible_and_validates(tmp_path, two_days):
    from scripts.export_stations import export
    from scripts.validate_station_export import validate
    fast, disk = tmp_path / "fast", tmp_path / "disk"
    result = export("2024-01-02", "2024-01-03", fast, 1, sites=sites(), files=two_days)
    export("2024-01-02", "2024-01-03", disk, 1, offline_memory=False, sites=sites(), files=two_days)
    assert result["rows"] == result["expected_rows"] == 9 * 288 and result["statuses"] == {"valid": 27 * 287}
    for path in fast.rglob("*.gz"):
        assert gzip.decompress(path.read_bytes()) == gzip.decompress((disk / path.relative_to(fast)).read_bytes())
    assert (fast / "experiment-public-keys.json").read_bytes() == (disk / "experiment-public-keys.json").read_bytes()
    check = validate(fast)
    assert check["rows"] == 9 * 288 and check["journal_records"] == 27 * (288 + 287)
    # The validator notices a changed exported value.
    path = fast / "2024-01-02" / "compact.csv.gz"
    text = gzip.decompress(path.read_bytes()).decode().splitlines()
    head, first = text[0].split(","), text[1].split(",")
    first[head.index("T_z300m__delta_5min")] = "0.5"
    path.write_bytes(gzip.compress(("\n".join([text[0], ",".join(first), *text[2:]]) + "\n").encode()))
    with pytest.raises(AssertionError):
        validate(fast)


# ---------------------------------------------------------------- real archive (data/)

REAL = (ROOT / "data" / "cache_bd" / "manifest.json").exists() and any(
    (ROOT / "data" / "raw").glob("WN_L2_BD_v8_2025_1_UTM_TF1_UTC_2024/*2024-03-05.nc"))


@pytest.mark.skipif(not REAL, reason="needs the 5-minute archive and the extraction cache in data/")
def test_layers_1_2_hand_the_detector_exactly_its_training_arrays(tmp_path):
    from adapters.wegenernet import load_range
    from attacks.scenario import DatasetExperiment
    from core.detection.detector import Snapshot
    source = StationSource("2024-03-05", "2024-03-06")
    engine = StationEngine(source.site_ids, nearest(source.sites), source.quantities)
    snapshot = Snapshot(source.site_ids, source.quantities)
    cache = load_range("2024-03-05", "2024-03-06")
    assert list(cache.sites.site_id) == source.site_ids
    session = DatasetExperiment(tmp_path, source.site_ids, "test", offline_memory=True)
    try:
        for k, (end, samples, evidence) in enumerate(itertools.islice(source.snapshots(), 6)):
            events = []
            for m in samples:
                event_id, event, _ = session.verify(m)
                session.verifier.acknowledge(event_id)
                events.append(event)
            session.discard_delivered()
            snapshot.start(end)
            for i, (window, row, _) in enumerate(engine.process(end, events, evidence)):
                snapshot.add_window(window) if i % 2 else snapshot.add_row(row)
            start, values, flags = snapshot.arrays()
            assert start == cache.starts[k]
            assert np.array_equal(values, cache.values[k], equal_nan=True)
            assert np.array_equal(flags, cache.flags[k], equal_nan=True)
    finally:
        session.close()


@pytest.mark.skipif(not REAL, reason="needs the extraction cache in data/")
def test_station_neighbours_match_the_detector():
    from adapters.wegenernet_stations import stations
    reference = ROOT / "data" / "processed" / "detection" / "reference.joblib"
    if not reference.exists():
        pytest.skip("the detector has not been trained")
    import joblib
    ref = joblib.load(reference)
    s = stations()
    assert list(s.site_id) == list(ref.site_ids)
    assert nearest(s) == {ref.site_ids[i]: [ref.site_ids[j] for j in row] for i, row in enumerate(ref.nn)}
