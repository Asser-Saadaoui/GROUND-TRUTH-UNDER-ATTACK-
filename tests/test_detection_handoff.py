"""Layer 2 -> 3 -> 4 hand-off (core/detection/detector.py): snapshot assembly, block recalibration, rows for Layer 4.

The last test runs the frozen detector selection and is skipped until ``core.detection.stages all`` has run.
"""
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from core.contracts import SignedReading, VerifiedReading
from core.detection.detector import COLUMNS, Snapshot, block_start, rows
from core.processing.stations import StationEngine
from core.utils import ROOT

Q = {"T_z300m": ("K", "QGrid_T", "temperature_c"), "RH": ("%", "QGrid_RH", "relative_humidity_pct"),
     "Precip": ("mm", "QGrid_Precip", "precip_mm_5min")}
T = datetime(2024, 3, 5, 10, 5, tzinfo=timezone.utc)
STATIONS = ["grid_y008_x008", "grid_y008_x023"]


def event(sensor, quantity, value, seq, status="valid", quality=0.0):
    raw = SignedReading(schema_version="1.0", sensor_id=sensor, key_id="k", stream_id="s",
                        timestamp=T.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), sequence=seq, quantity=quantity,
                        value=value, unit=Q[quantity][0], quality=quality, prev_hash=b"\0" * 32, signature=b"\0" * 64)
    return VerifiedReading(schema_version="1.0", reading=raw, status=status,
                           signature_verified=status != "bad_signature", checked_at=T)


def test_snapshot_from_rows_and_windows():
    engine = StationEngine(STATIONS, {STATIONS[0]: [STATIONS[1]], STATIONS[1]: [STATIONS[0]]}, Q)
    events = [event(STATIONS[0], "T_z300m", 284.15, 0), event(STATIONS[0], "RH", 61.0, 1, quality=1.25),
              event(STATIONS[0], "Precip", None, 2),                                   # signed missing value
              event(STATIONS[1], "T_z300m", 285.0, 3, "bad_signature"), event(STATIONS[1], "RH", 70.0, 4)]
    # unsigned evidence says QGrid 2 everywhere; only the signed value may reach the detector
    evidence = [{"observation_id": str(i), "quality": 2.0} for i in range(5)]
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
        assert list(snap.status[1]) == ["bad_signature", "valid", "missing"]           # Layer 1 status kept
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
                                   "variable": "precip_mm_5min", "p_value": 1e-6, "alert": True,
                                   "station_alert": True, "network_alarm": False}


def test_split_alerts_separates_the_network_check():
    """``alert`` = station detector OR network check; Layer 4 counts only the first against a station."""
    from collections import deque

    from core.detection.detector import split_alerts
    from core.detection import decision
    policy = {0: {"model": "extra_trees", "mode": "seasonal", "confirmation": "direct", "alpha": 1e-3, "network_threshold": 5.0},
              1: {"model": "hist_gb", "mode": "rolling", "confirmation": "direct", "alpha": 1e-3, "network_threshold": 5.0},
              2: {"model": "hist_gb", "mode": "seasonal", "confirmation": "hybrid", "alpha": 1e-3}}
    before, now = np.full((4, 3), 0.5), np.full((4, 3), 0.5)
    now[1, 0] = 1e-4                        # T at station 1: p <= alpha
    now[2, 2] = 1e-5                        # rain at station 2: strong enough for the hybrid rule at once
    now[3, 2] = 5e-4                        # rain at station 3: p <= alpha once, not confirmed
    p_hist = {k: deque([before, now], maxlen=3) for k in (("extra_trees", "seasonal"), ("hist_gb", "rolling"), ("hist_gb", "seasonal"))}
    network = np.array([2.0, 7.5, np.nan])  # RH: the whole network disagrees with the reference stations
    alert = np.stack([decision.alerts(policy[v], {k: np.stack(list(q))[..., v] for k, q in p_hist.items()},
                                      np.array([np.nan, network[v]]))[-1] for v in range(3)], axis=1)
    out = split_alerts({"alert": alert, "network_score": network, "p": now}, policy, p_hist)
    assert out["network_alarm"].tolist() == [False, True, False]
    assert out["station_alert"].sum() == 2 and out["station_alert"][1, 0] and out["station_alert"][2, 2]
    assert out["alert"][:, 1].all() and not out["station_alert"][:, 1].any()
    assert (out["alert"] == (out["station_alert"] | out["network_alarm"][None, :])).all()


FROZEN = (ROOT / "reports" / "detection" / "frozen_manifest.json").exists() and \
    (ROOT / "data" / "cache_bd" / "manifest.json").exists()


@pytest.mark.skipif(not FROZEN, reason="needs the detector's frozen selection and the extraction cache")
def test_detector_scores_after_warmup_and_matches_the_live_scorer():
    from adapters.wegenernet import load_range
    from core.detection.detector import Detector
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
    assert (r.alert == (r.station_alert | r.network_alarm)).all()
    for x in detector.explanations():
        if x["station"] is None:
            assert x["network_alarm"] and x["network_score"] >= x["threshold"]
        else:
            assert x["alert"] and x["station"] in detector.site_ids


def test_explanations_carry_the_layer1_status_of_the_alerted_reading():
    from types import SimpleNamespace
    from core.detection.detector import Detector
    alert = np.zeros((2, 3), bool)
    alert[1, 0] = True
    out = {"start": np.datetime64("2024-03-05T10:00"), "p": np.full((2, 3), 0.5), "alert": alert,
           "station_alert": alert, "network_alarm": np.zeros(3, bool), "network_score": np.full(3, np.nan)}
    scorer = SimpleNamespace(ref=SimpleNamespace(site_ids=STATIONS), policy={},
                             explain=lambda o, s, v: {"station": STATIONS[s], "provenance_status": "not_checked"})
    detector = Detector(scorer, {"episode_days": 14})
    snap = Snapshot(STATIONS, Q)
    snap.start(T)
    snap.status[1, 0] = "valid"
    detector.last, detector.snapshot = out, snap
    assert [x["provenance_status"] for x in detector.explanations()] == ["valid"]
