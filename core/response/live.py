"""Live Layer 4: run Layer 1 verdicts and Layer 3 scores through ``ResponseEngine`` tick by tick.

    runner = Layer4Runner(engine, detector)
    pipeline = ProvenancePipeline(verifier, layer4=runner.on_verdict, layer2=...)
    # Layer 2 FeatureWindows (or compact rows) for each closed 30-min interval:
    runner.on_window(window)
    # once per tick, after the interval's windows arrived:
    decisions = runner.tick(tick_time)

Layer 3 is scored on a rolling buffer: at every tick the last ``history`` contiguous ticks (at least the
detector's ``warmup_steps + 1``) are assembled on the detector's site grid and scored with
``score_stream``; only the rows at the current tick are passed to the engine. When the buffer does not yet
reach back far enough, or has a gap, the tick is stepped without scores, so its decisions are ``unscored``
(no detector evidence) rather than failing. The detector resets its state at the start of each scored
block, so a live score can differ slightly from an offline replay over 14-day episodes; a longer
``history`` narrows that difference at the cost of more CPU per tick.

Detector inputs come from per-cell Layer 2 ``FeatureWindow``s (:meth:`Layer4Runner.on_window`) or, with
``from_verdicts=True`` when no per-cell Layer 2 feed runs (the plain MQTT receiver), directly from the
tick's valid, analysis-eligible Layer 1 readings. That fallback has no source quality flags, so every
present value counts as unflagged (flag 0), and a cell/quantity with zero or several valid readings at the
tick is left missing.
"""
from __future__ import annotations

import logging

import numpy as np

from collections import defaultdict

from core.detection.adapter import (DEFAULT_QUANTITIES, INTERVAL, Assembly, _key, _to_detector_units,
                                    score_stream, window_record)
from core.detection.utils import VARIABLES, config

log = logging.getLogger(__name__)


class Layer4Runner:
    def __init__(self, engine, detector=None, quantities=None, history=None, from_verdicts=False):
        self.engine = engine
        self.from_verdicts = from_verdicts
        self._readings = defaultdict(list)              # (tick key, sensor_id) -> valid readings
        self.detector = detector
        self.quantities = {**DEFAULT_QUANTITIES, **(quantities or {})}
        minimum = int(config("features")["warmup_steps"]) + 1
        self.history = max(minimum, int(history or minimum))
        self.assembly = Assembly(dict(self.quantities))
        self.last_coverage = None

    # ------------------------------------------------------------------------------------- inputs

    def on_verdict(self, event_id, verdict):
        """``ProvenancePipeline`` Layer 4 sink."""
        self.engine.on_verdict(event_id, verdict)
        if self.from_verdicts and verdict.analysis_eligible and verdict.reading is not None:
            raw = verdict.reading
            self._readings[(_key(raw.observed_at), raw.sensor_id)].append(raw)

    def on_window(self, window):
        """Layer 2 ``FeatureWindow`` (``WindowPipeline`` Layer 3 consumer)."""
        time, cell, values, flags = window_record(window, self.quantities)
        self.add(time, cell, values, flags, window.window_id)

    def add(self, time, cell, values, flags, window_id=None):
        """One cell's detector inputs for one interval (``values``/``flags`` in VARIABLES order)."""
        return self.assembly.add(_key(time) if not isinstance(time, np.datetime64) else time, cell, values, flags,
                                 window_id)

    # ------------------------------------------------------------------------------------- tick

    def scores(self, ts):
        """Layer 3 rows at tick ``ts`` (``None`` if the detector cannot score it yet)."""
        if self.detector is None:
            return None
        key = _key(ts)
        times = sorted(t for t in self.assembly.ticks if t <= key)[-self.history:]
        if len(times) < self.history or times[-1] != key:
            return None
        if np.any(np.diff(np.array(times, dtype="datetime64[ns]")) != INTERVAL):
            return None
        block = Assembly(self.assembly.quantities)
        block.ticks.update({t: self.assembly.ticks[t] for t in times})
        try:
            data, self.last_coverage = block.stream(self.detector.extractor.sites)
        except ValueError as exc:                       # no detector site covered by the input cells
            log.warning("Layer 3 not scored at %s: %s", ts, exc)
            return None
        rows = score_stream(self.detector, data)
        return rows[rows["time"].to_numpy(dtype="datetime64[ns]") == key].reset_index(drop=True)

    def _inputs_from_verdicts(self, key):
        for (t, sensor), readings in [item for item in self._readings.items() if item[0][0] <= key]:
            del self._readings[(t, sensor)]
            if t != key:
                continue                                  # late reading for an already closed tick
            values = []
            for variable in VARIABLES:
                found = [r for r in readings if r.quantity == self.quantities[variable]]
                try:
                    values.append(_to_detector_units(variable, found[0].value, found[0].unit) if len(found) == 1
                                  else np.nan)
                except ValueError:
                    values.append(np.nan)
            flags = [0.0 if np.isfinite(v) else np.nan for v in values]
            if any(np.isfinite(values)) and sensor not in self.assembly.ticks.get(t, {}):
                self.assembly.add(t, sensor, values, flags)

    def tick(self, ts):
        """Score tick ``ts``, decide with the engine, prune the buffer. Returns the engine's decisions."""
        if self.from_verdicts:
            self._inputs_from_verdicts(_key(ts))
        rows = self.scores(ts)
        decisions = self.engine.step(ts, rows)
        self._prune(_key(ts))
        return decisions

    def _prune(self, key):
        keep = [t for t in self.assembly.ticks if t > key - INTERVAL * self.history]
        for t in [t for t in self.assembly.ticks if t not in keep]:
            del self.assembly.ticks[t]
