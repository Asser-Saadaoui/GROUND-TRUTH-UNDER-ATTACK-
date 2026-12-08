"""A small Layer 4 audit log for the dashboard tests (no data, no trained model needed).

Nine stations on the 1.5 km grid, two days of 5-minute ticks. Layer 1 is the real signer and verifier;
the Layer 3 rows are scripted: one station's temperature is shifted by 3 K for about 15 h and alerts on
about a third of those ticks, a second station's messages are forged in transit, a third gets a replayed
record. A few random alerts elsewhere stand for false alarms.
"""
from __future__ import annotations

import math
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from adapters.dataset import Measurement
from attacks.scenario import DatasetExperiment
from core.provenance.codec import decode_reading, encode_reading
from core.response.auditlog import AuditLog, anchor_path
from core.response.trust import QUANTITIES, ResponseEngine

T0 = datetime(2024, 3, 5, 0, 5, tzinfo=timezone.utc)
TICKS = 2 * 288
GRID = (8, 23, 38)
SENSORS = [f"grid_y{y:03d}_x{x:03d}" for y in GRID for x in GRID]
UNITS = {"T_z300m": "K", "RH": "%", "Precip": "mm"}
VARIABLES = {q: v for v, q in QUANTITIES.items()}
BIASED, FORGED, REPLAYED = "grid_y023_x023", "grid_y008_x038", "grid_y038_x008"
ATTACK = range(240, 426)
WARMUP = 72


def truth(sensor, quantity, t, rng):
    """Smooth synthetic weather: diurnal temperature and humidity, rain on the second afternoon."""
    y, x = (GRID.index(int(sensor.split("_y")[1][:3])), GRID.index(int(sensor.split("_x")[1])))
    phase = 2 * math.pi * t / 288
    if quantity == "T_z300m":
        return 275 + 4 * math.sin(phase - 2) + 0.2 * (y + x) + rng.normal(0, 0.1)
    if quantity == "RH":
        return min(100.0, 75 - 12 * math.sin(phase - 2) + rng.normal(0, 0.5))
    return max(0.0, rng.normal(0.07, 0.03)) if 420 <= t <= 480 else 0.0


def build(out):
    rng = np.random.default_rng(7)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    for stale in (out, anchor_path(out)):
        stale.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory() as td, AuditLog(out) as log:
        session = DatasetExperiment(Path(td), SENSORS, "dashboard-test", offline_memory=True)
        engine = ResponseEngine(audit=log, alphas={v: 1e-3 for v in QUANTITIES})
        log.append(T0, "demo_notice", {"data": "synthetic test weather", "layer1": "real signer and verifier",
                                       "layer3": "scripted rows"})
        payloads = {}
        try:
            for t in range(TICKS):
                ts = T0 + timedelta(minutes=5 * t)
                verdicts = []
                for sensor in SENSORS:
                    for quantity, unit in UNITS.items():
                        value = truth(sensor, quantity, t, rng)
                        if sensor == BIASED and quantity == "T_z300m" and t in ATTACK:
                            value += 3.0                     # injected before signing: the signature stays valid
                        m = Measurement(sensor_id=sensor, observed_at=ts, quantity=quantity, value=float(value),
                                        unit=unit, source_id="test", source_record_id=f"{sensor}:{quantity}:{t}")
                        event_id, event, payload = session.verify(m)
                        payloads[(sensor, quantity, t)] = payload
                        verdicts.append((event_id, event))
                if t in (360, 361):                          # forged values in transit (signature not redone)
                    for quantity in (("T_z300m", "RH") if t == 360 else ("Precip",)):
                        original = decode_reading(payloads[(FORGED, quantity, t)])
                        forged = encode_reading(original.model_copy(update={"value": original.value + 10.0}))
                        verdicts.append(session.verifier.verify(forged, topic=f"sensors/raw/{FORGED}"))
                if t == 180:                                 # an authentic old record replayed
                    verdicts.append(session.verifier.verify(payloads[(REPLAYED, "RH", 12)],
                                                            topic=f"sensors/raw/{REPLAYED}"))
                rows = []
                if t >= WARMUP:                              # first 6 h unscored
                    for sensor in SENSORS:
                        for quantity, variable in VARIABLES.items():
                            attacked = sensor == BIASED and quantity == "T_z300m" and t in ATTACK
                            alert = bool(attacked and rng.random() < 0.33) or bool(rng.random() < 0.0001)
                            p = float(rng.uniform(1e-6, 1e-4) if alert else rng.uniform(0.01, 1.0))
                            rows.append({"time": pd.Timestamp(ts).tz_localize(None), "site_id": sensor,
                                         "variable": variable, "p_value": p, "alert": alert})
                for event_id, event in verdicts:
                    session.verifier.acknowledge(event_id)    # Layer 4 is the consumer: free the outbox
                    engine.on_verdict(event_id, event)
                engine.step(ts, pd.DataFrame(rows))
                session.discard_delivered()
        finally:
            session.close()
    return out
