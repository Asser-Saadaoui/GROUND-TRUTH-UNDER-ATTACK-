"""Layer 2 for the 5-minute station network.

For every 5-minute interval the engine takes ALL Layer 1 verdicts of the interval (valid or not) and
the source evidence of each reading, and returns per station:

- a ``FeatureWindow``: the station's processed readings, temporal and spatial features;
- a flat row with the same values plus, per quantity, provenance status, eligibility, quality flags,
  observation id and QGrid value. Layer 3 reads this hand-off (``core/detection/detector.py``);
- lineage: which signed observations entered which feature.

Only a verified, valid reading with a value enters the history. Anything else leaves a hole and
breaks the run of identical values. A missing interval (timestamps not 5 minutes apart) clears the
history. History is 24 h (288 intervals), the longest window the detector looks back. Spatial features
compare a station with its nearest stations (``neighbors``) in the same interval, never with older
values.

Window convention: ``[interval end, interval end + 5 min)``, ``as_of`` = interval end + 5 min. The
reading of the interval that ends at 10:05 is in the window that starts at 10:05.
"""
from collections import defaultdict, deque
from datetime import timedelta
import hashlib
import json

from core.contracts import FeatureGroup, FeatureWindow
from core.processing.features import feature, stable_mean, stable_median, stable_std
from core.processing.validator import validate_reading

STEP = timedelta(minutes=5)
HISTORY = 288                     # 24 h of 5-minute intervals
PER_HOUR = 12


def temporal(values, run_length, run_censored):
    """Features of one series; ``values`` ends with the current interval (None = no usable value)."""
    current = values[-1]
    result = {"latest": current, "history_count": float(sum(v is not None for v in values)),
              "run_length_identical": float(run_length) if current is not None else None,
              "run_length_left_censored": float(run_censored) if current is not None else None}

    def tail(n):
        part = list(values)[-n:]
        return part if len(part) == n and all(v is not None for v in part) else None

    part = tail(2)
    result["delta_5min"] = part[-1] - part[0] if part else None
    part = tail(PER_HOUR + 1)
    result["delta_1h"] = part[-1] - part[0] if part else None
    result["zero_diff_count_1h"] = float(sum(a == b for a, b in zip(part, part[1:]))) if part else None
    result["max_abs_delta_1h"] = max(abs(b - a) for a, b in zip(part, part[1:])) if part else None
    part = tail(PER_HOUR)
    result["std_1h"] = stable_std(part) if part else None
    part = tail(6 * PER_HOUR)
    result["std_6h"] = stable_std(part) if part else None
    part = tail(HISTORY)
    result["mean_24h"] = stable_mean(part) if part else None
    return result


def spatial(center, peers):
    """The station minus its neighbours' usable values in the same interval."""
    valid = [v for v in peers if v is not None]
    return {"neighbor_count": float(len(valid)),
            "minus_neighbor_mean": center - stable_mean(valid) if center is not None and valid else None,
            "minus_neighbor_median": center - stable_median(valid) if center is not None and len(valid) >= 3 else None}


def feature_unit(name, unit):
    if name in ("history_count", "run_length_identical", "neighbor_count", "zero_diff_count_1h"):
        return "count"
    if name == "run_length_left_censored":
        return "boolean"
    if name == "qgrid":
        return "1"
    return unit


class StationEngine:
    """5-minute Layer 2. ``stations``: ids; ``neighbors``: ``{id: [ids]}``;
    ``quantities``: ``{quantity: (unit, quality field)}``."""

    def __init__(self, stations, neighbors, quantities):
        self.stations = sorted(stations)
        self.neighbors = {s: list(neighbors.get(s, ())) for s in self.stations}
        self.quantities = {q: tuple(spec[:2]) for q, spec in quantities.items()}
        self.history = defaultdict(lambda: deque(maxlen=HISTORY))
        self.runs = {}
        self.run_starts = {}
        self.last_time = None

    def process(self, timestamp, events, evidence):
        """Close one interval. ``events``: every L1 ``VerifiedReading`` observed at ``timestamp``;
        ``evidence``: the matching source records. Returns ``[(window, row, lineage)]`` per station."""
        if self.last_time is not None and timestamp <= self.last_time:
            raise ValueError("Intervals must increase; replayed events belong to the interval they arrive in")
        if self.last_time is None or timestamp - self.last_time != STEP:
            self.history.clear()
            self.runs.clear()
            self.run_starts.clear()
        self.last_time = timestamp
        processed, metadata = {}, {}
        for event, source in zip(events, evidence, strict=True):
            if event.reading is None:
                continue                      # malformed: stays in the Layer 1 audit journal only
            raw = event.reading
            if raw.observed_at != timestamp:
                raise ValueError("Event timestamp does not match the interval")
            key = raw.sensor_id, raw.quantity
            if key in processed:
                raise ValueError("Two readings for one station, quantity and interval; resolve through the audit")
            processed[key] = validate_reading(event)
            metadata[key] = source
        current = {}
        for sid in self.stations:
            for q in self.quantities:
                key = sid, q
                item = processed.get(key)
                value = item.normalized_value if item is not None and item.ready_for_analysis else None
                hist = self.history[key]
                previous = hist[-1][0] if hist else None
                old_run, old_censored = self.runs.get(key, (0, True))
                if value is None:
                    run, censored = 0, True
                elif previous is not None and value == previous:
                    run, censored = old_run + 1, old_censored
                else:
                    run, censored = 1, previous is None
                if run <= 1:
                    self.run_starts[key] = metadata.get(key, {}).get("observation_id") if run else None
                self.runs[key] = run, censored
                hist.append((value, metadata.get(key, {}).get("observation_id")))
                current[key] = value
        return [self._station(timestamp, sid, processed, metadata, current) for sid in self.stations]

    def _station(self, timestamp, sid, processed, metadata, current):
        temporal_values, spatial_values = [], []
        row = {"timestamp": timestamp.isoformat(), "station_id": sid}
        lineage = {"timestamp": timestamp.isoformat(), "station_id": sid, "interval_seconds": 300,
                   "observations": {}, "history": {}, "neighbors": {}, "run_start_ids": {}}
        readings = []
        for q, (unit, _) in self.quantities.items():
            key = sid, q
            item = processed.get(key)
            meta = metadata.get(key, {})
            if item is not None:
                readings.append(item)
            hist = self.history[key]
            fields = temporal([v for v, _ in hist], *self.runs[key])
            fields["qgrid"] = item.provenance.reading.quality if item is not None else None   # signed, never evidence
            row[q + "__status"] = item.provenance.status if item is not None else "missing"
            row[q + "__eligible"] = bool(item is not None and item.ready_for_analysis)
            row[q + "__quality_flags"] = "|".join(item.quality_flags) if item is not None else "missing_observation"
            row[q + "__observation_id"] = meta.get("observation_id")
            peers = self.neighbors[sid]
            space = spatial(current[key], [current.get((p, q)) for p in peers])
            for name, value in fields.items():
                temporal_values.append(feature(f"{q}__{name}", sid, value, feature_unit(name, unit)))
                row[f"{q}__{name}"] = temporal_values[-1].value
            for name, value in space.items():
                spatial_values.append(feature(f"{q}__{name}", sid, value, feature_unit(name, unit)))
                row[f"{q}__{name}"] = spatial_values[-1].value
            lineage["observations"][q] = meta.get("observation_id")
            lineage["run_start_ids"][q] = self.run_starts.get(key)
            lineage["history"][q] = [oid for _, oid in hist]
            lineage["neighbors"][q] = {p: metadata.get((p, q), {}).get("observation_id") for p in peers}
        fingerprint = json.dumps({"station": sid, "lineage": lineage,
                                  "values": [(v.name, v.value) for v in (*temporal_values, *spatial_values)],
                                  "readings": [r.provenance.raw_message_sha256.hex() if r.provenance.raw_message_sha256
                                               else r.provenance.reading.identity for r in readings]},
                                 sort_keys=True, allow_nan=False, default=str)
        window_id = "station_" + hashlib.sha256(fingerprint.encode()).hexdigest()[:48]
        window = FeatureWindow(
            schema_version="1.0", window_id=window_id, start=timestamp, end=timestamp + STEP,
            as_of=timestamp + STEP, readings=tuple(readings),
            temporal_features=FeatureGroup(availability="available", values=tuple(temporal_values)),
            spatial_features=FeatureGroup(availability="available", values=tuple(spatial_values)),
            reference_features=FeatureGroup(availability="unavailable", reason="network_check_in_layer3"))
        row["window_id"] = lineage["window_id"] = window_id
        return window, row, lineage
