"""Sensor locations for the map: WegenerNet grid cells in UTM 33N and their longitude/latitude."""
import math

import pytest

from core.response.geo import block_step, cell_center, grid_index, load_network, sensor_features, utm_to_lonlat


def test_inverse_utm_matches_pyproj_across_the_region():
    pyproj = pytest.importorskip("pyproj")
    t = pyproj.Transformer.from_crs(32633, 4326, always_xy=True)
    for e in range(540000, 600001, 7500):
        for n in range(5170000, 5220001, 7500):
            (lon_a, lat_a), (lon_b, lat_b) = t.transform(e, n), utm_to_lonlat(e, n)
            dx = (lon_a - lon_b) * 111320 * math.cos(math.radians(lat_a))
            dy = (lat_a - lat_b) * 110574
            assert math.hypot(dx, dy) < 0.01                                  # centimetres


def test_grid_formula_reproduces_every_station():
    try:
        from adapters.wegenernet_stations import stations
        sites = stations()
    except Exception as exc:                                                 # station cache not extracted
        pytest.skip(f"station cache unavailable: {exc}")
    for site, e, n in sites[["site_id", "easting_m", "northing_m"]].itertuples(index=False):
        assert cell_center(*grid_index(site)) == (e, n)
    assert block_step([grid_index(s) for s in sites.site_id]) == 15
    assert load_network() == list(sites.site_id)                            # config copy current


def test_network_sensors_without_decisions_are_drawn_as_nodata():
    network = ["grid_y008_x008", "grid_y008_x023", "grid_y023_x008"]
    geo = sensor_features([{"sensor_id": "grid_y008_x023", "state": "suspicious"},
                           {"sensor_id": "grid_y001_x001", "state": "trusted"}], network)
    props = {f["properties"]["sensor_id"]: f["properties"] for f in geo["features"]}
    assert props["grid_y008_x008"]["state"] == "nodata" and not props["grid_y008_x008"]["decided"]
    assert props["grid_y008_x023"]["state"] == "suspicious" and props["grid_y008_x023"]["network"]
    assert props["grid_y001_x001"]["block_cells"] == 1 and not props["grid_y001_x001"]["network"]
    assert geo["properties"]["block_cells"] == 15 and geo["properties"]["outside_network"] == 1
    assert len(load_network()) == 155 and load_network("/nonexistent.csv") == []


def test_block_step_and_ids():
    assert block_step([(8, 8), (8, 23), (38, 53)]) == 15
    assert block_step([(1, 1), (1, 2), (3, 3)]) == 1
    assert block_step([(5, 5)]) == 1 and block_step([]) == 1
    assert grid_index("wn_grid_y08_x23") == (8, 23) == grid_index("grid_y008_x023")
    assert grid_index("station_7") is None and grid_index(None) is None


def test_sensor_features_geojson():
    decisions = [{"sensor_id": f"grid_y{y:03d}_x{x:03d}", "state": "trusted", "trust_score": 1.0, "ts": "t"}
                 for y in (8, 23) for x in (8, 23)] + [{"sensor_id": "station_7", "state": "trusted"}]
    geo = sensor_features(decisions)
    assert geo["type"] == "FeatureCollection" and len(geo["features"]) == 4
    assert geo["properties"]["block_m"] == 1500 and geo["properties"]["unlocated"] == ["station_7"]
    f = geo["features"][0]
    ring = f["geometry"]["coordinates"][0]
    assert ring[0] == ring[-1] and len(ring) == 5
    lon, lat = f["properties"]["site"]
    lons, lats = [p[0] for p in ring], [p[1] for p in ring]
    assert min(lons) < lon < max(lons) and min(lats) < lat < max(lats)        # the site sits inside its block
    assert 15.7 < lon < 16.1 and 46.8 < lat < 47.1                            # Feldbach region
    width_m = (max(lons) - min(lons)) * 111320 * math.cos(math.radians(lat))
    assert abs(width_m - 1500) < 25
