"""Attack lab: dashboard commands reach the runner, attacks are applied, and the right layer catches them."""
import sqlite3

import pytest

from attacks.live_lab import CommandQueue, append_command, make_command, queue_path, read_commands

STATIONS = {"grid_y083_x113", "grid_y113_x053"}


def test_commands_are_validated():
    cmd = make_command({"station": "grid_y083_x113", "attack": "bias", "variable": "T", "magnitude": "2",
                        "minutes": "60"}, STATIONS)
    assert cmd["action"] == "launch" and cmd["magnitude"] == 2.0 and cmd["minutes"] == 60
    assert make_command({"station": "random", "attack": "replay", "variable": "RH"}, STATIONS)["station"] in STATIONS
    for bad in ({"station": "nope", "attack": "bias", "variable": "T"},
                {"station": "grid_y083_x113", "attack": "erase_disk", "variable": "T"},
                {"station": "grid_y083_x113", "attack": "bias", "variable": "T", "magnitude": "500"},
                {"station": "grid_y083_x113", "attack": "bias", "variable": "T", "minutes": "7"}):
        with pytest.raises(ValueError):
            make_command(bad, STATIONS)
    assert make_command({"action": "stop_all"}, STATIONS) == {"action": "stop_all"}


def test_queue_needs_a_running_lab_and_reads_only_new_lines(tmp_path):
    path = queue_path(tmp_path / "audit.sqlite3")
    with pytest.raises(FileNotFoundError):
        append_command(path, {"action": "stop_all"})
    queue = CommandQueue(path)
    append_command(path, {"action": "stop_all"})
    assert queue.poll() == [{"action": "stop_all"}] and queue.poll() == []
    with path.open("ab") as f:
        f.write(b'{"action": "st')                       # half-written line waits for the next poll
    assert queue.poll() == []
    assert read_commands(path) == [{"action": "stop_all"}]
    queue.close()
    assert not path.exists()


def test_runner_catches_source_and_transit_attacks(tmp_path):
    pytest.importorskip("cbor2")
    from scripts.attack_lab import run
    out = tmp_path / "lab.sqlite3"
    run(out, pace=0, max_ticks=12, commands=[
        {"action": "launch", "id": "b1", "station": "grid_y083_x113", "attack": "bias", "variable": "T",
         "magnitude": 3.0, "minutes": 30},
        {"action": "launch", "id": "f1", "station": "grid_y113_x053", "attack": "forge", "variable": "RH",
         "magnitude": 10.0, "minutes": 30}])
    db = sqlite3.connect(out)
    kinds = dict(db.execute("SELECT kind, COUNT(*) FROM audit_log GROUP BY kind"))
    assert kinds["attack_started"] == 2 and kinds["attack_ended"] == 2
    l3 = {s for (s,) in db.execute("SELECT sensor_id FROM audit_log WHERE kind = 'layer3_alert'")}
    l1 = set(db.execute("SELECT sensor_id, json_extract(payload, '$.status') FROM audit_log "
                        "WHERE kind = 'provenance_event'"))
    assert "grid_y083_x113" in l3
    assert l1 == {("grid_y113_x053", "bad_signature")}             # the outbox resend keeps the chain whole
    assert len(l3 - {"grid_y083_x113"}) <= 2                       # few false alarms on clean stations
    assert not queue_path(out).exists()


def test_console_queues_attacks_and_dashboard_stays_separate(tmp_path):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    from attack_lab.app import create_app as console
    from core.response.auditlog import AuditLog
    from dashboard.app import create_app as dashboard
    db = tmp_path / "audit.sqlite3"
    with AuditLog(db) as log:
        log.append("2026-12-10T12:00:00+00:00", "demo_notice", {"data": "test run"})
    analyst = TestClient(dashboard(db, release_token="t"))
    assert analyst.get("/attacks").status_code == 404 and "Attack lab" not in analyst.get("/audit").text
    client = TestClient(console(db))
    assert "No lab is running" in client.get("/").text
    CommandQueue(queue_path(db))
    r = client.post("/attacks", data={"station": "grid_y083_x113", "attack": "bias", "variable": "T",
                                      "magnitude": "2", "minutes": "60"}, follow_redirects=False)
    assert r.status_code == 303 and "queued" in r.headers["location"]
    assert read_commands(queue_path(db))[0]["station"] == "grid_y083_x113"
    assert "starts at the next interval" in client.get("/live").text
    bad = client.post("/attacks", data={"station": "nope", "attack": "bias", "variable": "T"}, follow_redirects=False)
    assert "error=Unknown+station" in bad.headers["location"]
    assert client.post("/attacks", data={"action": "stop_all"}, headers={"origin": "http://evil.example"}).status_code == 403
