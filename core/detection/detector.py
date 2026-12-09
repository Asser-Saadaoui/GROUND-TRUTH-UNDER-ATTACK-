"""Layer 3 at run time: the Layer 2 hand-off in, the detector's decision out, rows for Layer 4.

The detector computes its 47 features from the raw series of the whole network, so per 5-minute
interval it needs the three values of every station and their QGrid values. ``Snapshot`` builds
these arrays from Layer 2's output (station rows or FeatureWindows):

- a value is used only if Layer 1 verified the reading and Layer 2 accepted it; anything else is
  NaN, so the detector never scores a reading Layer 1 rejected;
- QGrid comes with every reading Layer 1 verified as valid (also when its value is missing);
- T is converted from K to degC in float32, as the training cache does, so a replay through
  Layers 1 and 2 gives the detector exactly the arrays it was evaluated on.

``Detector`` runs the frozen selection through the ``LiveScorer``. It recalibrates at the
start of every 14-day block (counted from 1 January), as the batch evaluation does, and returns one
row per scored station and variable, the Layer 4 input (``core/response/trust.py``):

- ``time``: the interval end, the timestamp of the readings; ``site_id``, ``variable``, ``p_value``;
- ``alert``: the frozen rule's decision (station detector or network check);
- ``station_alert``: the station detector alone, i.e. evidence against this station;
- ``network_alarm``: the network check fired for this variable, i.e. the whole network disagrees with
  the independent GeoSphere stations. It sets ``alert`` on every station, so ``alert`` equals
  ``station_alert or network_alarm``. Layer 4 withholds alerted values but counts only
  ``station_alert`` against a station: a network-wide shift is not one station's fault, and
  quarantining every station would add nothing.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from adapters.wegenernet_stations import quantities as station_quantities

STEP = np.timedelta64(5, "m")
KELVIN = np.float32(273.15)
COLUMNS = ["time", "site_id", "variable", "p_value", "alert", "station_alert", "network_alarm"]


def utc_key(ts):
    """Aware timestamp -> UTC-naive ``datetime64[ns]`` (the detector's time convention)."""
    return np.datetime64(pd.Timestamp(ts).tz_convert("UTC").tz_localize(None), "ns")


class Snapshot:
    """One interval of the Layer 2 hand-off as detector arrays, in a fixed station order."""

    def __init__(self, site_ids, quantities=None):
        spec = quantities or station_quantities()          # {quantity: (unit, QGrid field, variable)}
        self.site_ids = list(site_ids)
        self.index = {s: i for i, s in enumerate(self.site_ids)}
        self.quantities = list(spec)
        self.kelvin = [spec[q][0] == "K" for q in self.quantities]
        self.time = None
        self.unknown = set()

    def start(self, ts):
        self.time = ts
        self.values = np.full((len(self.site_ids), len(self.quantities)), np.nan, np.float32)
        self.flags = np.full_like(self.values, np.nan)
        self.status = np.full(self.values.shape, "missing", dtype=object)     # Layer 1 status per reading
        self.seen = set()

    def _put(self, ts, station, items):
        if self.time is None or ts != self.time:
            raise ValueError(f"{station}: interval {ts} while assembling {self.time}; call start() first")
        i = self.index.get(station)
        if i is None:
            self.unknown.add(station)
            return
        if station in self.seen:
            raise ValueError(f"{station} twice in the interval {ts}")
        self.seen.add(station)
        for j, (status, eligible, value, qgrid) in enumerate(items):
            self.status[i, j] = status
            if status == "valid" and qgrid is not None:
                self.flags[i, j] = qgrid
            if eligible and value is not None:
                self.values[i, j] = np.float32(value) - KELVIN if self.kelvin[j] else np.float32(value)

    def add_row(self, row):
        """A row of ``StationEngine.process`` (typed values)."""
        ts = pd.Timestamp(row["timestamp"]).to_pydatetime()
        self._put(ts, row["station_id"], [(row[f"{q}__status"], row[f"{q}__eligible"], row[f"{q}__latest"],
                                           row[f"{q}__qgrid"]) for q in self.quantities])

    def add_window(self, window):
        """A ``FeatureWindow`` of ``StationEngine`` (the formal Layer 2 -> 3 contract)."""
        features = {f.name: f.value for f in window.temporal_features.values}
        stations = {f.sensor_id for f in window.temporal_features.values}
        if len(stations) != 1:
            raise ValueError(f"window {window.window_id}: expected one station, found {sorted(stations)}")
        station = stations.pop()
        readings = {r.provenance.reading.quantity: r for r in window.readings
                    if r.provenance.reading.sensor_id == station}
        items = []
        for q in self.quantities:
            r = readings.get(q)
            items.append((r.provenance.status if r else "missing", bool(r and r.ready_for_analysis),
                          r.normalized_value if r else None, features.get(f"{q}__qgrid")))
        self._put(window.start, station, items)

    def arrays(self):
        """``(start, values (S, 3), flags (S, 3))`` for ``LiveScorer.push``; start = interval start."""
        return utc_key(self.time) - STEP, self.values, self.flags


def block_start(start, days=14):
    """First day of the 14-day block that contains the interval starting at ``start``."""
    day = np.datetime64(start, "D")
    jan1 = np.datetime64(f"{day.astype(object).year}-01-01", "D")
    return jan1 + ((day - jan1) // np.timedelta64(days, "D")) * np.timedelta64(days, "D")


def rows(out, site_ids, end, variables):
    """Detector output of one interval -> Layer 4 rows (scored points only)."""
    s, v = np.nonzero(np.isfinite(out["p"]))
    station = out.get("station_alert", out["alert"])
    network = np.asarray(out.get("network_alarm", np.zeros(out["alert"].shape[1], bool)), bool)
    return pd.DataFrame({"time": np.full(len(s), utc_key(end)), "site_id": np.asarray(site_ids)[s],
                         "variable": np.asarray(variables)[v], "p_value": out["p"][s, v].astype(float),
                         "alert": out["alert"][s, v].astype(bool), "station_alert": station[s, v].astype(bool),
                         "network_alarm": network[v]}, columns=COLUMNS)


def split_alerts(out, policy, p_hist):
    """Add to a ``LiveScorer.push`` output the station detector's decision alone (``station_alert``,
    (S, 3)) and the network check's (``network_alarm``, (3,)). ``policy``: {v: rule}; ``p_hist``: the
    scorer's last p-values per (model, mode), from which it decided."""
    from core.detection import decision
    station = np.zeros_like(out["alert"], dtype=bool)
    network = np.zeros(out["alert"].shape[1], bool)
    for v in range(out["alert"].shape[1]):
        rule = policy[v]
        hist = {k: np.stack(list(q))[..., v] for k, q in p_hist.items()}
        station[:, v] = decision.alerts(rule, hist)[-1]            # no network score: station detector only
        threshold, score = rule.get("network_threshold"), out["network_score"][v]
        network[v] = threshold is not None and bool(np.isfinite(score)) and score >= threshold
    return {**out, "station_alert": station, "network_alarm": network}


class Detector:
    """The frozen detector selection, one 5-minute snapshot at a time."""

    def __init__(self, scorer, cfg):
        from core.detection.common import VARIABLES
        self.scorer, self.cfg = scorer, cfg
        self.site_ids = list(scorer.ref.site_ids)
        self.variables = VARIABLES
        self.days = cfg["episode_days"]
        self.block = None
        self.last = None
        self.snapshot = None

    @classmethod
    def from_disk(cls):
        """Load the frozen selection (``reports/detection/selection.json``) and its artifacts."""
        from core.detection.common import load_config
        from core.detection.live import LiveScorer
        cfg = load_config()
        return cls(LiveScorer.from_disk(cfg), cfg)

    def prefill(self, starts, values, flags):
        """Fill the 25-hour buffer from history (no output), e.g. archive data before a demo."""
        for start, v, f in zip(starts, values, flags):
            self._push(np.datetime64(start, "ns"), v, f)
        self.snapshot = None

    def _push(self, start, values, flags):
        block = block_start(start, self.days)
        if block != self.block:
            self.scorer.recalibrate(block)
            self.block = block
        out = self.scorer.push(start, values, flags)
        if out is not None:
            out = split_alerts(out, self.scorer.policy, self.scorer.p_hist)
        self.last = out
        return out

    def push(self, snapshot):
        """Score one interval (a filled ``Snapshot``); returns the Layer 4 rows (empty while warming up)."""
        if list(snapshot.site_ids) != self.site_ids:
            raise ValueError("Snapshot station order differs from the detector's reference")
        start, values, flags = snapshot.arrays()
        out = self._push(start, values, flags)
        self.snapshot = snapshot
        if out is None:
            return pd.DataFrame(columns=COLUMNS)
        return rows(out, self.site_ids, snapshot.time, self.variables)

    def explanations(self):
        """The detector's evidence for the last interval: one entry per station alert (``LiveScorer.explain``)
        and one per variable whose network check fired (``station`` None, the score and its threshold)."""
        out = self.last
        if out is None:
            return []
        items = []
        for s, v in np.argwhere(out["station_alert"]):
            item = self.scorer.explain(out, s, v)
            if self.snapshot is not None:          # the Layer 1 verdict of the alerted reading
                item["provenance_status"] = str(self.snapshot.status[s, v])
            items.append(item)
        for v in np.flatnonzero(out["network_alarm"]):
            items.append({"station": None, "variable": self.variables[v], "network_alarm": True,
                          "interval_start_utc": str(pd.Timestamp(out["start"])),
                          "network_score": float(out["network_score"][v]),
                          "threshold": float(self.scorer.policy[v]["network_threshold"]),
                          "reference": "GeoSphere Austria TAWES stations (core/detection/network_check.py)"})
        return items
