"""scripts/try_detector.py: every attack family builds a spec that the detector's injector applies.

No data needed: a small synthetic episode stands in for the 2024 data.
"""
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from core.detection.attacks import inject
from scripts.try_detector import FAMILIES, build_spec, describe, rain_start, variables_for

CFG = {"step_minutes": 5}
S = 5


def synthetic():
    T = 288 * 4
    rng = np.random.default_rng(0)
    t = np.arange(T)
    values = np.zeros((T, S, 3), np.float32)
    values[..., 0] = 10 + 5 * np.sin(2 * np.pi * t / 288)[:, None] + rng.normal(0, 0.1, (T, S))
    values[..., 1] = 70 + rng.normal(0, 1, (T, S))
    values[500:520, :, 2] = 0.3                                    # one shower
    starts = pd.date_range("2024-03-01", periods=T, freq="5min").to_numpy()
    xy = np.c_[np.arange(S) * 1500.0, np.zeros(S)]
    ref = SimpleNamespace(per_var={v: {"raw_mean": values[..., v].mean(axis=0)} for v in range(3)},
                          attack={"rh_per_degc": -0.92})
    return values, starts, xy, ref


def test_every_family_is_injected_inside_its_window_only():
    for family in FAMILIES:
        injected_inside_window(family)


def injected_inside_window(family):
    values, starts, xy, ref = synthetic()
    start = rain_start(values, 2, family, 288, 12) if family.startswith("rain") else 700
    amplitude = 0.0 if family == "rain_suppress" else 2.0
    spec = build_spec(family, site=2, sites_xy=xy, variable=0, amplitude=amplitude, start=start, minutes=60)
    inj = inject(values, starts, [spec], ref, CFG, 1)
    a, b = spec["start"], spec["end"]
    assert not inj.events[0]["zero_impact"], family
    assert inj.changed[a:b].any()
    assert not inj.changed[:a].any() and not inj.changed[b:].any()
    touched = np.flatnonzero(inj.changed.any(axis=(0, 1)))
    assert set(touched) <= set(spec["variables"])
    assert describe(spec, SimpleNamespace(starts=starts, times=starts), [f"s{i}" for i in range(S)])


def test_targets_follow_the_family():
    _, _, xy, _ = synthetic()
    assert variables_for("rain_scale", 0) == [2]
    assert variables_for("invalid_range", 0) == [1]
    assert variables_for("multivariate", 1) == [0, 1]
    with pytest.raises(SystemExit):
        variables_for("offset", 2)
    patch = build_spec("patch", site=2, sites_xy=xy, variable=0, amplitude=1, start=300, minutes=60, radius_km=1.5)
    assert patch["sites"] == [1, 2, 3] and patch["family"] == "multi_offset"
    net = build_spec("network_bias", site=2, sites_xy=xy, variable=1, amplitude=1, start=300, minutes=60)
    assert net["sites"] == list(range(S))


def test_rain_attacks_start_where_they_change_something():
    values, *_ = synthetic()
    assert rain_start(values, 2, "rain_scale", 288, 12) == 500
    assert rain_start(values, 2, "rain_inject", 288, 12) == 288


def test_jury_values_replace_the_recorded_ones(tmp_path):
    from scripts.try_detector import read_replacements, replace_values
    times = pd.date_range("2024-03-01 00:05", periods=20, freq="5min")
    values = np.zeros((20, 2, 3), np.float32)
    path = tmp_path / "attack.csv"
    pd.DataFrame({"time": ["2024-03-01T00:15:00Z", "2024-03-01T00:20:00", "2024-03-01T00:25:00Z"],
                  "site_id": ["a", "b", "a"], "variable": ["T", "RH", "Precip"],
                  "observed": [5.0, 90.0, ""]}).to_csv(path, index=False)
    df = read_replacements(path)
    assert len(df) == 2                                 # the empty value is left as recorded
    out, (t, s, v) = replace_values(values, times.to_numpy(), ["a", "b"], df)
    assert out[2, 0, 0] == 5.0 and out[3, 1, 1] == 90.0 and values.sum() == 0
    assert (out != 0).sum() == 2
    pd.DataFrame({"time": ["2024-03-01T00:17:00"], "site_id": ["a"], "variable": ["T"], "value": [1.0]}).to_csv(path, index=False)
    with pytest.raises(SystemExit):
        read_replacements(path)                         # not a 5-minute interval end


def test_the_demo_reads_the_same_file_in_source_units(tmp_path):
    from datetime import datetime, timezone

    from adapters.wegenernet_stations import quantities
    from scripts.demo_end_to_end import jury_values
    path = tmp_path / "attack.csv"
    pd.DataFrame({"time": ["2024-03-05T06:00:00Z", "2024-03-05T06:05:00"], "site_id": ["s1", "s1"],
                  "variable": ["T", "RH"], "value": [12.5, 40.0]}).to_csv(path, index=False)
    q = list(quantities())
    df, values = jury_values(path, quantities())
    end = datetime(2024, 3, 5, 6, 0, tzinfo=timezone.utc)               # as StationSource yields it
    key = pd.Timestamp(end).tz_convert(None)                              # as the demo looks it up
    assert values[key, "s1", q[0]] == pytest.approx(285.65)              # degC -> K, the source unit
    assert values[key + pd.Timedelta(minutes=5), "s1", q[1]] == 40.0


def test_an_unedited_export_reads_back_as_unchanged(tmp_path):
    from scripts.try_detector import export, read_replacements, replace_values
    values, starts, _, _ = synthetic()
    times = starts + np.timedelta64(5, "m")
    values[702, 2, 1] = np.nan                                            # a missing reading stays missing
    ep = SimpleNamespace(values=values, times=times)
    path = tmp_path / "window.csv"
    export(path, ep, [f"s{i}" for i in range(S)], 2, 700, 12)
    df = read_replacements(path)
    assert len(df) == 12 * 3 - 1
    out, _ = replace_values(values, times, [f"s{i}" for i in range(S)], df)
    same = (out == values) | (np.isnan(out) & np.isnan(values))
    assert same.all()                                                     # float32 values survive the text round trip
