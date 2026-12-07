"""Layer 4 FastAPI dashboard: pages render an audit log, releases reach the log, tampering shows.

The fixture log: 9 stations, real Layer 1 signer and verifier, scripted Layer 3 rows (a spoofed
station alerts about every other tick), forged messages at a second station and a replay at a third.
"""
import math
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from adapters.dataset import Measurement  # noqa: E402
from attacks.scenario import DatasetExperiment  # noqa: E402
from core.provenance.codec import decode_reading, encode_reading  # noqa: E402
from core.response.auditlog import AuditLog  # noqa: E402
from core.response.trust import QUANTITIES, ResponseEngine  # noqa: E402
from dashboard.app import create_app  # noqa: E402

T0 = datetime(2024, 3, 5, 0, 5, tzinfo=timezone.utc)
GRID = (8, 23, 38)
SENSORS = [f"grid_y{y:03d}_x{x:03d}" for y in GRID for x in GRID]
UNITS = {"T_z300m": "K", "RH": "%", "Precip": "mm"}
BIASED, FORGED, REPLAYED = "grid_y023_x023", "grid_y008_x038", "grid_y038_x008"


def neighbors():
    out = {}
    for y in GRID:
        for x in GRID:
            out[f"grid_y{y:03d}_x{x:03d}"] = [f"grid_y{a:03d}_x{b:03d}" for a, b in
                                              ((y - 15, x), (y + 15, x), (y, x - 15), (y, x + 15)) if a in GRID and b in GRID]
    return out


def truth(sensor, quantity, t, rng):
    """Smooth synthetic weather: diurnal temperature and humidity, a rain shower."""
    phase = 2 * math.pi * t / 288
    offset = SENSORS.index(sensor) * 0.05
    if quantity == "T_z300m":
        return 278 + 4 * math.sin(phase - 2) + offset + rng.normal(0, 0.05)
    if quantity == "RH":
        return min(100.0, 75 - 12 * math.sin(phase - 2) + rng.normal(0, 0.3))
    return max(0.0, rng.normal(0.2, 0.1)) if 100 <= t <= 130 else 0.0


def build(out):
    rng = np.random.default_rng(7)
    out = Path(out)
    (out.parent / "l1").mkdir()
    with AuditLog(out) as log:
        session = DatasetExperiment(out.parent / "l1", SENSORS, "dashboard-test", offline_memory=True)
        engine = ResponseEngine(audit=log, alphas={v: 1e-3 for v in QUANTITIES}, neighbors=neighbors())
        attack = range(12, 12 + engine.policy.long_window)
        log.append(T0, "demo_notice", {"data": "test fixture, 9 stations", "layer1": "real signer and verifier",
                                       "layer3": "scripted rows", "attacks": {BIASED: "+3 K", FORGED: "forged",
                                                                              REPLAYED: "replayed"}})
        payloads = {}
        try:
            for t in range(attack.stop + 12):
                ts = T0 + timedelta(minutes=5 * t)
                verdicts = []
                for sensor in SENSORS:
                    for quantity, unit in UNITS.items():
                        value = truth(sensor, quantity, t, rng) + (3.0 if sensor == BIASED and quantity == "T_z300m"
                                                                   and t in attack else 0.0)
                        m = Measurement(sensor_id=sensor, observed_at=ts, quantity=quantity, value=float(value),
                                        unit=unit, source_id="test", source_record_id=f"{sensor}:{quantity}:{t}")
                        payload = session.sign(m)
                        payloads[(sensor, quantity, t)] = payload
                        if sensor == FORGED and t in (60, 61) and (quantity == "Precip") == (t == 61):
                            original = decode_reading(payload)
                            payload = encode_reading(original.model_copy(update={"value": original.value + 10.0}))
                        verdicts.append(session.deliver(payload, sensor))
                if t == 30:
                    verdicts.append(session.deliver(payloads[(REPLAYED, "RH", 2)], REPLAYED))
                rows = []
                if t >= 6:
                    for sensor in SENSORS:
                        for variable in QUANTITIES:
                            alert = bool(sensor == BIASED and variable == "temperature_c" and t in attack
                                         and rng.random() < 0.5)
                            rows.append({"time": pd.Timestamp(ts).tz_localize(None), "site_id": sensor,
                                         "variable": variable, "p_value": 1e-5 if alert else float(rng.uniform(0.01, 1)),
                                         "alert": alert})
                for event_id, verdict in verdicts:
                    session.verifier.acknowledge(event_id)
                    engine.on_verdict(event_id, verdict)
                engine.step(ts, pd.DataFrame(rows))
                session.discard_delivered()
        finally:
            session.close()
    return out


@pytest.fixture(scope="module")
def demo_db(tmp_path_factory):
    return build(tmp_path_factory.mktemp("dash") / "audit.sqlite3")


@pytest.fixture
def copy(demo_db, tmp_path):
    db = tmp_path / "copy.sqlite3"
    db.write_bytes(Path(demo_db).read_bytes())
    return db


def test_pages_render_states_chain_and_scenarios(demo_db):
    client = TestClient(create_app(demo_db))
    home = client.get("/")
    assert home.status_code == 200 and "text/html" in home.headers["content-type"]
    assert "Demo:" in home.text and "verified" in home.text
    assert 'class="badge quarantined">quarantined' in home.text and FORGED in home.text
    detail = client.get(f"/sensors/{BIASED}?quantity=T_z300m")
    assert detail.status_code == 200 and detail.text.count("<svg") == 2 and "Layer 3 alert" in detail.text
    assert "bad_signature" in client.get("/provenance").text and "replay" in client.get("/provenance").text
    assert "temperature_c" in client.get("/suspicious").text
    assert "Request release" in client.get("/release").text
    audit = client.get("/audit").text
    assert "previous hash" in audit and "trust_decision" in audit and "provenance_event" in audit
    assert client.get("/sensors/unknown").status_code == 404
    assert client.get("/static/style.css").status_code == 200


def test_json_api(demo_db):
    client = TestClient(create_app(demo_db))
    sensors = client.get("/api/sensors").json()
    assert len(sensors) == 9 and sensors[0]["state"] == "quarantined"          # worst first
    assert client.get("/api/chain").json()["ok"] is True
    released = client.get("/api/released").json()
    assert released and {r["source"] for r in released} <= {"raw", "imputed"}
    later = client.get("/api/released", params={"after": released[-1]["seq"]}).json()
    assert later == []
    assert client.get(f"/api/sensors/{BIASED}/decisions", params={"limit": 5}).json()[0]["sensor_id"] == BIASED


def test_release_request_reaches_the_audit_log(copy):
    client = TestClient(create_app(copy))
    bad = client.post("/release", data={"sensor_id": BIASED, "analyst": "a", "reason": "r"})
    assert "not waiting for a release" in bad.text                            # not in provenance quarantine
    missing = client.post("/release", data={"sensor_id": FORGED, "analyst": "", "reason": "r"})
    assert "both required" in missing.text
    ok = client.post("/release", data={"sensor_id": FORGED, "analyst": "analyst-1",
                                       "reason": "forged messages traced; credentials rotated"}, follow_redirects=False)
    assert ok.status_code == 303
    assert "Release request recorded" in client.get(ok.headers["location"]).text
    with AuditLog(copy) as log:
        (request,) = log.entries("analyst_release")
        assert request["sensor_id"] == FORGED and request["payload"]["analyst"] == "analyst-1"
        assert log.verify()[0]


def test_release_token_is_enforced(copy):
    client = TestClient(create_app(copy, release_token="s3cret"))
    form = {"sensor_id": FORGED, "analyst": "analyst-1", "reason": "checked"}
    assert "Wrong release token" in client.post("/release", data={**form, "token": "nope"}).text
    assert client.post("/release", data={**form, "token": "s3cret"}, follow_redirects=False).status_code == 303


def test_output_is_escaped(copy):
    with AuditLog(copy) as log:
        log.append("2024-01-03T00:00:00+00:00", "analyst_release", {"analyst": "<script>x</script>", "reason": "r"},
                   sensor_id=FORGED)
    text = TestClient(create_app(copy)).get("/release").text
    assert "<script>x</script>" not in text and "&lt;script&gt;" in text


def test_broken_chain_is_reported(copy):
    con = sqlite3.connect(copy)
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("UPDATE audit_log SET payload = replace(payload, 'quarantined', 'trusted') WHERE kind = 'trust_decision'")
    con.commit()
    con.close()
    client = TestClient(create_app(copy))
    assert "Audit chain broken" in client.get("/").text
    assert client.get("/api/chain").json()["ok"] is False


def test_dashboard_is_read_only_while_browsing(copy):
    before = copy.read_bytes()
    client = TestClient(create_app(copy))
    for path in ("/", f"/sensors/{BIASED}", "/provenance", "/suspicious", "/release", "/audit", "/api/chain"):
        assert client.get(path).status_code == 200
    assert copy.read_bytes() == before


def test_missing_database(tmp_path):
    client = TestClient(create_app(tmp_path / "none.sqlite3"))
    assert "Audit log not found" in client.get("/").text
    assert not (tmp_path / "none.sqlite3").exists()
