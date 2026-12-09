"""Layer 4 FastAPI dashboard: pages render the demo audit log, releases reach the log, tampering shows."""
import sqlite3
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from core.response.auditlog import AuditLog  # noqa: E402
from core.response.trust import TrustPolicy  # noqa: E402
from dashboard.app import create_app  # noqa: E402
from tests.dashboard_log import build  # noqa: E402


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
    assert "Demo:" not in home.text and "chain-pill" not in home.text
    assert 'class="badge quarantined">quarantined' in home.text and "grid_y008_x038" in home.text
    detail = client.get("/sensors/grid_y023_x023?quantity=T_z300m")
    assert detail.status_code == 200 and "Layer 3 alert" in detail.text
    assert detail.text.count("<svg") - detail.text.count('class="ico"') == 4                    # one chart per quantity + the trust-state chart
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
    released = client.get("/api/released", params={"limit": 50000}).json()
    assert released and {r["source"] for r in released} <= {"raw", "imputed"}
    later = client.get("/api/released", params={"after": released[-1]["seq"]}).json()
    assert later == []
    assert client.get("/api/sensors/grid_y023_x023/decisions", params={"limit": 5}).json()[0]["sensor_id"] == "grid_y023_x023"


def test_release_request_reaches_the_audit_log(copy):
    client = TestClient(create_app(copy, release_token="t"))
    bad = client.post("/release", data={"sensor_id": "grid_y023_x023", "analyst": "a", "reason": "r", "token": "t"})
    assert "not waiting for a release" in bad.text                            # not in provenance quarantine
    missing = client.post("/release", data={"sensor_id": "grid_y008_x038", "analyst": "", "reason": "r", "token": "t"})
    assert "both required" in missing.text
    ok = client.post("/release", data={"sensor_id": "grid_y008_x038", "analyst": "analyst-1", "token": "t",
                                       "reason": "forged messages traced; credentials rotated"}, follow_redirects=False)
    assert ok.status_code == 303
    assert "Release request recorded" in client.get(ok.headers["location"]).text
    with AuditLog(copy) as log:
        (request,) = log.entries("analyst_release")
        assert request["sensor_id"] == "grid_y008_x038" and request["payload"]["analyst"] == "analyst-1"
        assert log.verify()[0]


def test_release_needs_the_token_and_the_same_origin(copy, demo_db, tmp_path, capsys):
    client = TestClient(create_app(copy, release_token="s3cret"))
    form = {"sensor_id": "grid_y008_x038", "analyst": "analyst-1", "reason": "checked"}
    assert "Wrong release token" in client.post("/release", data={**form, "token": "nope"}).text
    assert client.post("/release", data={**form, "token": "s3cret"}, follow_redirects=False).status_code == 303
    # without a configured token a random one is printed, never none at all
    copy = tmp_path / "second.sqlite3"
    copy.write_bytes(Path(demo_db).read_bytes())
    client = TestClient(create_app(copy))
    token = capsys.readouterr().err.strip().splitlines()[0].rsplit(" ", 1)[-1]
    form = {"sensor_id": "grid_y008_x038", "analyst": "analyst-1", "reason": "checked"}
    assert "Wrong release token" in client.post("/release", data=form).text
    assert 'name="token"' in client.get("/release").text
    assert client.post("/release", data={**form, "token": token}, follow_redirects=False).status_code == 303
    # cross-site requests are refused even with the token
    copy = tmp_path / "third.sqlite3"
    copy.write_bytes(Path(demo_db).read_bytes())
    client = TestClient(create_app(copy, release_token="t"))
    form = {"sensor_id": "grid_y008_x038", "analyst": "x", "reason": "x", "token": "t"}
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}):
        assert client.post("/release", data=form, headers=headers).status_code == 403
    with AuditLog(copy) as log:
        assert list(log.entries("analyst_release")) == []
    same = client.post("/release", data=form, headers={"Origin": "http://testserver", "Sec-Fetch-Site": "same-origin"},
                       follow_redirects=False)
    assert same.status_code == 303


def test_output_is_escaped(copy):
    with AuditLog(copy) as log:
        log.append("2024-01-03T00:00:00+00:00", "analyst_release", {"analyst": "<script>x</script>", "reason": "r"},
                   sensor_id="grid_y008_x038")
    text = TestClient(create_app(copy)).get("/release").text
    assert "<script>x</script>" not in text and "&lt;script&gt;" in text
    # sensor ids too, in the grid map
    with AuditLog(copy) as log:
        log.append("2024-01-03T00:00:00+00:00", "trust_decision",
                   {"sensor_id": 'grid_y009_x009"><script>', "ts": "2024-01-03T00:00:00Z", "state": "odd",
                    "trust_score": 0.5, "evidence": [], "actions": [], "category": "nominal", "explanation": "x"},
                   sensor_id='grid_y009_x009"><script>')
    text = TestClient(create_app(copy)).get("/").text
    assert '"><script>' not in text


def test_rewrites_and_truncation_are_reported(copy, demo_db, tmp_path):
    con = sqlite3.connect(copy)
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("UPDATE audit_log SET payload = replace(payload, 'quarantined', 'trusted') WHERE kind = 'trust_decision'")
    con.commit()
    con.close()
    client = TestClient(create_app(copy))
    assert "Audit chain broken" in client.get("/").text
    assert client.get("/api/chain").json()["ok"] is False
    # deleting the newest entries only shows through the head anchor
    from core.response.auditlog import anchor_path
    db = tmp_path / "audit.sqlite3"
    db.write_bytes(Path(demo_db).read_bytes())
    anchor_path(db).write_bytes(anchor_path(demo_db).read_bytes())
    entries = sqlite3.connect(db).execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    assert TestClient(create_app(db)).get("/api/chain").json() == {
        "ok": True, "chain_ok": True, "entries": entries, "first_bad_seq": None, "anchor": "ok"}
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER audit_log_no_delete")
    con.execute("DELETE FROM audit_log WHERE seq > 864")
    con.commit()
    con.close()
    client = TestClient(create_app(db))
    assert "Audit log truncated" in client.get("/").text
    chain = client.get("/api/chain").json()
    assert (chain["ok"], chain["chain_ok"], chain["anchor"]) == (False, True, "truncated")


def test_dashboard_is_read_only_while_browsing(copy):
    before = copy.read_bytes()
    client = TestClient(create_app(copy))
    for path in ("/", "/sensors/grid_y023_x023", "/provenance", "/suspicious", "/release", "/audit", "/api/chain"):
        assert client.get(path).status_code == 200
    assert copy.read_bytes() == before


def test_missing_database_is_never_created_and_the_page_waits_for_it(tmp_path):
    client = TestClient(create_app(tmp_path / "none.sqlite3"))
    assert "Audit log not found" in client.get("/").text
    assert not (tmp_path / "none.sqlite3").exists()
    page = TestClient(create_app(tmp_path / "not-yet.sqlite3")).get("/")
    assert '<meta http-equiv="refresh" content="5">' in page.text


# ---------------------------------------------------------------------------------------------- UX upgrade

def test_overview_hero_tiles_chart_and_tabs(demo_db):
    from dashboard.app import AuditReader
    client = TestClient(create_app(demo_db))
    home = client.get("/").text
    for part in ('class="rail"', 'class="topbar"', 'class="global"', "globe-dots.svg", 'class="pillars"',
                 "Sensor trust", "Detection", "Integrity", 'class="stackbar"', 'class="bars"', 'class="tabs"',
                 'data-panel="attention"', 'data-panel="activity"', 'data-panel="watchlist"', 'class="count"'):
        assert part in home, part
    assert home.count('class="tile ') == 3
    funnel = AuditReader(demo_db).funnel()
    assert funnel["readings"] >= funnel["valid"] >= funnel["scored"] >= funnel["alerted"] > 0
    assert set(AuditReader(demo_db).alerts_by_variable()) <= {"temperature_c", "relative_humidity_pct", "precip_mm_5min"}
    for span in ("24h", "48h", "7d", "all"):
        page = client.get("/", params={"range": span})
        assert page.status_code == 200 and 'class="seg on"' in page.text
    for tab in ("attention", "activity", "watchlist"):
        page = client.get("/", params={"tab": tab}).text
        assert f'data-panel="{tab}" role="tabpanel">' in page                  # the chosen panel is not hidden
    assert client.get("/", params={"range": "<y>", "tab": "<z>", "metric": "<x>"}).status_code == 200
    series = AuditReader(demo_db).network_series()
    assert series and all(r["sensors"] == r["trusted"] + r["suspicious"] + r["quarantined"] for r in series)
    assert any(r["l1_failures"] for r in series) and any(r["changes"] for r in series)
    assert AuditReader(demo_db).watchlist()[0]["held"] > 0


def test_console_has_no_placeholder_chrome(demo_db):
    """No fake signed-in user and no footer boilerplate on any page."""
    client = TestClient(create_app(demo_db))
    for path in ("/", "/sensors", "/map", "/audit"):
        text = client.get(path).text
        assert "Layer 4 console" not in text and 'class="avatar"' not in text and "<footer" not in text, path


def test_overview_feed_and_sensors_page_grid_filters(demo_db):
    client = TestClient(create_app(demo_db))
    home = client.get("/").text
    assert "Recent activity" in home and "Layer 1 rejected" in home
    page = client.get("/sensors").text
    assert 'class="gridmap"' in page and page.count('class="cell"') == 9
    p = TrustPolicy()
    assert f"suspicious at {p.suspicious_alerts} " in page and f"quarantine at {p.quarantine_alerts} " in page   # from TrustPolicy
    only = client.get("/sensors", params={"state": "quarantined"}).text
    table = only.split('id="sensors"', 1)[1]
    assert "grid_y008_x038" in table and "grid_y008_x008<" not in table
    assert "grid_y023_x023" in client.get("/sensors", params={"q": "y023_x023"}).text.split('id="sensors"', 1)[1]
    assert client.get("/sensors", params={"sort": "trust"}).status_code == 200
    old = client.get("/", params={"state": "quarantined"}, follow_redirects=False)   # old overview filter links
    assert old.status_code == 303 and old.headers["location"].startswith("/sensors?state=quarantined")
    assert 'action="/sensors"' in home                                         # top-bar search


def test_pages_work_without_javascript_and_expose_a_change_token(demo_db):
    client = TestClient(create_app(demo_db))
    home = client.get("/").text
    assert '<noscript><meta http-equiv="refresh"' in home and 'data-live' in home
    assert "<script>" not in home                                            # only the external, optional file
    assert client.get("/static/live.js").status_code == 200
    version = client.get("/api/state-version").json()["version"]
    assert version.endswith(":verified") and f'data-version="{version}"' in home


def test_sensor_page_ranges_and_why_panel(demo_db):
    client = TestClient(create_app(demo_db))
    page = client.get("/sensors/grid_y008_x038").text
    assert "Review release" in page and "Layer 1 failures" in page and "withheld" in page
    short = client.get("/sensors/grid_y023_x023", params={"range": "12h"})
    assert short.status_code == 200 and 'class="chip active"' in short.text


def test_sensor_page_tolerates_missing_quantities_and_p_values(copy):
    with AuditLog(copy) as log:
        log.append("2024-01-03T00:00:00+00:00", "trust_decision",
                   {"sensor_id": "grid_y023_x023", "ts": "2024-01-03T00:00:00Z", "state": "suspicious",
                    "previous_state": "suspicious", "trust_score": 0.4, "category": "authentic_but_suspicious",
                    "actions": [], "explanation": "x",
                    "evidence": [{"variable": "temperature_c", "quantity": "T_z300m", "raw_value": 280.0,
                                  "unit": "K", "p_value": None, "alert": True, "provenance_status": "valid",
                                  "released_value": None, "release": "withheld"}]},
                   sensor_id="grid_y023_x023")
    page = TestClient(create_app(copy)).get("/sensors/grid_y023_x023")
    assert page.status_code == 200 and "p=–" in page.text


def test_release_form_is_disabled_while_a_request_is_pending(copy):
    client = TestClient(create_app(copy, release_token="t"))
    form = {"sensor_id": "grid_y008_x038", "analyst": "analyst-1", "reason": "checked", "token": "t"}
    assert client.post("/release", data=form, follow_redirects=False).status_code == 303
    page = client.get("/release").text
    assert "waiting for Layer 4" in page and "Request release" not in page
    assert "already pending" in client.post("/release", data=form).text
    with AuditLog(copy) as log:
        (request,) = log.entries("analyst_release")
        assert request["ts"].endswith("+00:00")                              # UTC wall clock


def test_incremental_chain_check_follows_a_live_writer(copy, tmp_path, monkeypatch):
    from dashboard.app import AuditReader
    reader = AuditReader(copy)
    first = reader.chain()
    with AuditLog(copy) as log:
        log.append("2024-01-03T00:00:00+00:00", "note", {"x": 1})
    assert reader.chain().count == first.count + 1
    con = sqlite3.connect(copy)
    con.execute("DROP TRIGGER audit_log_no_update")
    con.execute("UPDATE audit_log SET payload = '{}' WHERE seq = (SELECT MAX(seq) FROM audit_log)")
    con.commit()
    con.close()
    assert reader.chain().ok is False                                        # cached head re-checked
    # a writer appending between the anchor read and the row read is not a truncation
    import dashboard.app as app_module
    from dashboard.app import AuditReader
    db = tmp_path / "log.sqlite3"
    with AuditLog(db) as log:
        log.append("2024-03-05T00:00:00+00:00", "demo_notice", {"n": 0})
    real = app_module.read_anchor

    def writer_appends_then_read(path):
        with AuditLog(db) as log:
            log.append("2024-03-05T00:05:00+00:00", "demo_notice", {"n": 1})
        return real(path)
    monkeypatch.setattr(app_module, "read_anchor", writer_appends_then_read)
    assert AuditReader(db).chain().anchor == "ok"


def test_grid_map_is_compact_for_sparse_indices():
    from dashboard.app import grid_map
    latest = [{"sensor_id": f"grid_y{y:03d}_x{x:03d}", "state": "trusted", "trust_score": 1.0} for y in (8, 23) for x in (8, 23, 38)]
    svg = grid_map(latest)
    assert svg.count('class="cell"') == 6 and 'viewBox="0 0 194 138"' in svg     # 3 x 2 cells of 56 px


def test_map_page_and_geojson(demo_db):
    client = TestClient(create_app(demo_db))
    page = client.get("/map").text
    assert 'href="/map" class="rail-item active"' in page
    assert "/static/vendor/leaflet/leaflet.js" in page and "/static/map.js" in page
    assert 'data-tiles="https://tile.openstreetmap.org/{z}/{x}/{y}.png"' in page and "OpenStreetMap" in page
    assert "<noscript>" in page and 'class="gridmap"' in page                 # works without JavaScript
    for asset in ("/static/map.js", "/static/vendor/leaflet/leaflet.js", "/static/vendor/leaflet/leaflet.css"):
        assert client.get(asset).status_code == 200
    geo = client.get("/api/map").json()
    meta = geo["properties"]
    assert (meta["network"], meta["decided"], meta["outside_network"], meta["block_m"]) == (155, 9, 0, 1500)
    assert len(geo["features"]) == 155                                       # the whole network, decided or not
    props = {f["properties"]["sensor_id"]: f["properties"] for f in geo["features"]}
    assert props["grid_y008_x038"]["state"] == "quarantined" and props["grid_y008_x038"]["block_cells"] == 15
    assert props["grid_y083_x113"]["state"] == "nodata" and not props["grid_y083_x113"]["decided"]
    assert 'data-filter="nodata"' in page and "155 in the monitored grid" in page
    assert "show on map" in client.get("/sensors/grid_y008_x038").text
    assert 'aria-label="open the interactive map"' in client.get("/sensors").text
    # without a basemap the browser makes no outside request
    page = TestClient(create_app(demo_db, tiles="off")).get("/map").text
    assert 'data-tiles=""' in page and "openstreetmap.org" not in page.replace("leaflet", "")


def test_weather_stations_layer(demo_db, tmp_path):
    import json
    stations = tmp_path / "stations.geojson"
    stations.write_text(json.dumps({"type": "FeatureCollection", "features": [
        {"type": "Feature", "id": 42, "geometry": {"type": "Point", "coordinates": [15.9, 46.95, 312.0]},
         "properties": {"datetime": "2007-01-01T00:00:00Z/2100-01-01T00:00:00Z"}},
        {"type": "Feature", "id": 18, "geometry": {"type": "Point", "coordinates": [15.8, 46.9, 290.0]},
         "properties": {"datetime": "2007-01-01T00:00:00Z/2012-01-01T00:00:00Z"}},
        {"type": "Feature", "id": "bad", "geometry": None, "properties": {}}]}))
    geo = TestClient(create_app(demo_db, stations=stations)).get("/api/stations").json()
    assert geo["properties"]["available"] is True and len(geo["features"]) == 2
    active = {f["properties"]["station"]: f["properties"]["active"] for f in geo["features"]}
    assert active == {"42": True, "18": False}
    missing = TestClient(create_app(demo_db, stations=tmp_path / "none.geojson")).get("/api/stations").json()
    assert missing["properties"] == {"available": False, "path": "none.geojson"}   # no absolute path leaked


def test_static_assets_are_versioned_so_browsers_refetch_them(demo_db):
    import re
    client = TestClient(create_app(demo_db))
    home = client.get("/")
    assert home.headers["cache-control"] == "no-cache"
    urls = re.findall(r'(?:href|src)="(/static/[^"]+)"', home.text)
    assert any(u.startswith("/static/style.css?v=") for u in urls) and any(u.startswith("/static/live.js?v=") for u in urls)
    assert all("?v=" in u for u in urls) and all(client.get(u).status_code == 200 for u in urls)
    assert all("?v=" in u for u in re.findall(r'(?:href|src)="(/static/[^"]+)"', client.get("/map").text))


def test_missing_log_page_reloads_itself(tmp_path):
    page = TestClient(create_app(tmp_path / "not-yet.sqlite3")).get("/")
    assert '<meta http-equiv="refresh" content="5">' in page.text
