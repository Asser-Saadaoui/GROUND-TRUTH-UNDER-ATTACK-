"""Layer 2 -> 3 -> 4 hand-off (core/layer3.py): snapshot assembly, block recalibration, rows for Layer 4.

The last test runs the frozen pipeline5 selection and is skipped until ``pipeline5.stages all`` has run.
"""
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from core.contracts import SignedReading, VerifiedReading
from core.layer3 import COLUMNS, Snapshot, block_start, rows
from core.processing.stations import StationEngine
from core.utils import ROOT

Q = {"T_z300m": ("K", "QGrid_T", "temperature_c"), "RH": ("%", "QGrid_RH", "relative_humidity_pct"),
     "Precip": ("mm", "QGrid_Precip", "precip_mm_5min")}
T = datetime(2024, 3, 5, 10, 5, tzinfo=timezone.utc)
STATIONS = ["grid_y008_x008", "grid_y008_x023"]


def event(sensor, quantity, value, seq, status="valid"):
    raw = SignedReading(schema_version="1.0", sensor_id=sensor, key_id="k", stream_id="s",
                        timestamp=T.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), sequence=seq, quantity=quantity,
                        value=value, unit=Q[quantity][0], prev_hash=b"\0" * 32, signature=b"\0" * 64)
    return VerifiedReading(schema_version="1.0", reading=raw, status=status,
                           signature_verified=status != "bad_signature", checked_at=T)


def test_snapshot_from_rows_and_windows():
    engine = StationEngine(STATIONS, {STATIONS[0]: [STATIONS[1]], STATIONS[1]: [STATIONS[0]]}, Q)
    events = [event(STATIONS[0], "T_z300m", 284.15, 0), event(STATIONS[0], "RH", 61.0, 1),
              event(STATIONS[0], "Precip", None, 2),                                   # signed missing value
              event(STATIONS[1], "T_z300m", 285.0, 3, "bad_signature"), event(STATIONS[1], "RH", 70.0, 4)]
    evidence = [{"observation_id": str(i), "quality": q} for i, q in enumerate((0.0, 1.25, 0.0, 0.0, 0.0))]
    out = engine.process(T, events, evidence)
    for add in ("row", "window"):
        snap = Snapshot(STATIONS + ["grid_y999_x999"], Q)
        snap.start(T)
        for window, row, _ in out:
            snap.add_row(row) if add == "row" else snap.add_window(window)
        start, values, flags = snap.arrays()
        assert start == np.datetime64("2024-03-05T10:00", "ns")                       # interval start
        assert values.dtype == np.float32
        assert values[0, 0] == np.float32(284.15) - np.float32(273.15)                 # float32, as the cache
        assert values[0, 1] == 61.0 and np.isnan(values[0, 2]) and flags[0, 2] == 0.0  # missing value, QGrid kept
        assert flags[0, 1] == 1.25
        assert np.isnan(values[1, 0]) and np.isnan(flags[1, 0])                        # rejected by Layer 1
        assert np.isnan(values[1, 2]) and np.isnan(flags[1, 2])                        # no reading at all
        assert np.isnan(values[2]).all()                                               # station without data
        with pytest.raises(ValueError, match="twice"):
            snap.add_row(out[0][1])
    with pytest.raises(ValueError, match="interval"):
        snap.add_row({**out[0][1], "timestamp": (T + timedelta(minutes=5)).isoformat()})


def test_blocks_and_rows():
    assert block_start(np.datetime64("2024-01-01T00:00")) == np.datetime64("2024-01-01")
    assert block_start(np.datetime64("2024-01-14T23:55")) == np.datetime64("2024-01-01")
    assert block_start(np.datetime64("2024-01-15T00:00")) == np.datetime64("2024-01-15")
    assert block_start(np.datetime64("2024-12-31T12:00")) == np.datetime64("2024-12-30")
    out = {"p": np.array([[0.5, np.nan, 1e-6], [np.nan, np.nan, np.nan]]),
           "alert": np.array([[False, False, True], [False, False, False]])}
    r = rows(out, STATIONS, T, ("temperature_c", "relative_humidity_pct", "precip_mm_5min"))
    assert list(r.columns) == COLUMNS and len(r) == 2
    assert r.iloc[1].to_dict() == {"time": np.datetime64("2024-03-05T10:05", "ns"), "site_id": STATIONS[0],
                                   "variable": "precip_mm_5min", "p_value": 1e-6, "alert": True}


FROZEN = (ROOT / "reports" / "pipeline5" / "frozen_manifest.json").exists() and \
    (ROOT / "data" / "cache_bd" / "manifest.json").exists()


@pytest.mark.skipif(not FROZEN, reason="needs pipeline5's frozen selection and the extraction cache")
def test_detector_scores_after_warmup_and_matches_the_live_scorer():
    from adapters.wegenernet import load_range
    from core.layer3 import Detector
    detector = Detector.from_disk()
    data = load_range("2024-03-04", "2024-03-06")
    n = detector.scorer.size
    detector.prefill(data.starts[:n - 1], data.values[:n - 1], data.flags[:n - 1])
    assert detector.block == np.datetime64("2024-02-26")
    snap = Snapshot(detector.site_ids)
    end = datetime.fromisoformat(str(data.times[n - 1])[:19]).replace(tzinfo=timezone.utc)
    snap.start(end)
    snap.values, snap.flags = data.values[n - 1].copy(), data.flags[n - 1].copy()
    r = detector.push(snap)
    assert list(r.columns) == COLUMNS and len(r) > 0.9 * 3 * len(detector.site_ids)
    assert r.p_value.between(0, 1).all() and set(r.variable) == set(detector.variables)
    assert (r.time == np.datetime64(data.times[n - 1], "ns")).all()
    for x in detector.explanations():
        assert x["alert"] and x["station"] in detector.site_ids
