"""Where the sensors are: WegenerNet grid cells in UTM 33N, converted to longitude/latitude for maps.

The WegenerNet L2 grid (``WN_L2_HHD_v8_..._UTM``) is a regular 100 m grid in UTM zone 33N (EPSG:32633).
A cell ``grid_y{YYY}_x{XXX}`` (the station id of every layer) is centred at

    easting  = 556650 + 100 * X        northing = 5189850 + 100 * Y

which reproduces the coordinates of all 155 stations (``adapters.wegenernet_stations.stations()``)
exactly. The stations are every 15th cell, so each stands for a 1.5 km x 1.5 km *block*; the block size of
any set of sensors is inferred from the spacing of their indices (``block_step``).

The monitored network is the 155 stations, stored in ``config/stations.csv``
(:func:`load_network`; written from ``adapters.wegenernet_stations.stations()``, so the dashboard needs
no data). The map draws all of them, including
sensors Layer 4 has not decided on yet. The physical WegenerNet weather stations are a separate, optional
reference layer read from the ``stations.geojson`` of the WegenerNet download (:func:`load_stations`).

Pure Python (no pyproj) so the dashboard stays light; :func:`utm_to_lonlat` is the standard inverse
transverse Mercator series (Snyder 1987), accurate to well under a metre inside the zone.
"""
from __future__ import annotations

import csv
import json
import math
import re
from datetime import datetime, timezone
from functools import reduce
from pathlib import Path

EPSG = 32633
ZONE = 33
CELL_M = 100.0
ORIGIN_E = 556650.0          # easting of cell x = 0 (centre)
ORIGIN_N = 5189850.0         # northing of cell y = 0 (centre)
_CELL = re.compile(r"^(?:wn_)?grid_y0*(\d+)_x0*(\d+)$")

_A = 6378137.0                        # WGS 84
_F = 1 / 298.257223563
_E2 = _F * (2 - _F)
_EP2 = _E2 / (1 - _E2)
_K0 = 0.9996


def grid_index(sensor_id):
    """``(y, x)`` of a grid sensor/site id, or ``None`` for other id schemes."""
    m = _CELL.match(sensor_id or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def cell_center(y, x):
    """UTM 33N ``(easting, northing)`` of cell ``(y, x)``."""
    return ORIGIN_E + CELL_M * x, ORIGIN_N + CELL_M * y


def utm_to_lonlat(easting, northing, zone=ZONE, north=True):
    """Inverse UTM (WGS 84): ``(longitude, latitude)`` in degrees."""
    x = easting - 500000.0
    y = northing if north else northing - 10000000.0
    m = y / _K0
    mu = m / (_A * (1 - _E2 / 4 - 3 * _E2 ** 2 / 64 - 5 * _E2 ** 3 / 256))
    e1 = (1 - math.sqrt(1 - _E2)) / (1 + math.sqrt(1 - _E2))
    phi1 = (mu + (3 * e1 / 2 - 27 * e1 ** 3 / 32) * math.sin(2 * mu)
            + (21 * e1 ** 2 / 16 - 55 * e1 ** 4 / 32) * math.sin(4 * mu)
            + (151 * e1 ** 3 / 96) * math.sin(6 * mu) + (1097 * e1 ** 4 / 512) * math.sin(8 * mu))
    sin1, cos1, tan1 = math.sin(phi1), math.cos(phi1), math.tan(phi1)
    c1, t1 = _EP2 * cos1 ** 2, tan1 ** 2
    n1 = _A / math.sqrt(1 - _E2 * sin1 ** 2)
    r1 = _A * (1 - _E2) / (1 - _E2 * sin1 ** 2) ** 1.5
    d = x / (n1 * _K0)
    lat = phi1 - (n1 * tan1 / r1) * (d ** 2 / 2 - (5 + 3 * t1 + 10 * c1 - 4 * c1 ** 2 - 9 * _EP2) * d ** 4 / 24
                                     + (61 + 90 * t1 + 298 * c1 + 45 * t1 ** 2 - 252 * _EP2 - 3 * c1 ** 2) * d ** 6 / 720)
    lon = (d - (1 + 2 * t1 + c1) * d ** 3 / 6
           + (5 - 2 * c1 + 28 * t1 - 3 * c1 ** 2 + 8 * _EP2 + 24 * t1 ** 2) * d ** 5 / 120) / cos1
    return math.degrees(lon) + (zone * 6 - 183), math.degrees(lat)


def block_step(indices):
    """Index spacing of a set of grid cells: the gcd of the gaps between their distinct x and y indices.

    15 for the stations (1.5 km blocks), 1 for a dense grid; 1 when it cannot be inferred.
    """
    gaps = []
    for axis in (0, 1):
        values = sorted({i[axis] for i in indices})
        gaps += [b - a for a, b in zip(values, values[1:])]
    return reduce(math.gcd, gaps, 0) or 1


def block_polygon(y, x, step):
    """Ring of ``[lon, lat]`` for the ``step`` x ``step`` cell block centred on cell ``(y, x)``."""
    e, n = cell_center(y, x)
    half = CELL_M * step / 2
    corners = [(e - half, n - half), (e + half, n - half), (e + half, n + half), (e - half, n + half), (e - half, n - half)]
    return [[round(v, 7) for v in utm_to_lonlat(*c)] for c in corners]


ROOT = Path(__file__).resolve().parents[2]
NETWORK_CSV = ROOT / "config" / "stations.csv"
STATIONS_GEOJSON = ROOT / "data" / "raw" / "wegenernet" / "stations.geojson"


def load_network(path=NETWORK_CSV):
    """Sensor ids of the monitored grid network (``sensor_id`` column), or ``[]`` if the file is missing."""
    try:
        with open(path, newline="") as f:
            return [row["sensor_id"] for row in csv.DictReader(f) if grid_index(row.get("sensor_id"))]
    except OSError:
        return []


def load_stations(path=STATIONS_GEOJSON, at=None):
    """Physical WegenerNet stations as GeoJSON points, or ``None`` if the file is not there.

    Reads the ``stations.geojson`` of the WegenerNet download (features with an ``id``, a
    ``[lon, lat, alt]`` point and ``properties.datetime = "start/end"``). Every station is returned, with
    ``active`` telling whether ``at`` (default: now) falls in its validity interval.
    """
    try:
        raw = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None
    at = at or datetime.now(timezone.utc)
    features = []
    for f in raw.get("features", ()):
        try:
            coords = f["geometry"]["coordinates"]
            lon, lat = float(coords[0]), float(coords[1])
        except (KeyError, TypeError, ValueError, IndexError):
            continue
        props = f.get("properties") or {}
        interval = str(props.get("datetime") or "")
        active = True
        if "/" in interval:
            start, end = (_parse_time(t) for t in interval.split("/", 1))
            active = (start is None or start <= at) and (end is None or at < end)
        features.append({"type": "Feature", "geometry": {"type": "Point", "coordinates": [lon, lat]},
                         "properties": {"station": str(f.get("id", props.get("id", ""))),
                                        "alt_m": float(coords[2]) if len(coords) > 2 else None,
                                        "valid": interval or None, "active": active}})
    return {"type": "FeatureCollection", "features": features}


def _parse_time(text):
    text = text.strip()
    if not text or text in ("..", "null"):
        return None
    try:
        t = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def sensor_features(decisions, network=()):
    """GeoJSON ``FeatureCollection`` of sensor blocks: every sensor of ``network`` plus every decided sensor.

    ``decisions``: latest ``TrustDecision`` dicts; ``network``: sensor ids of the monitored grid (e.g.
    :func:`load_network`). A network sensor without a decision gets ``state = "nodata"``. Blocks are sized
    per group: the network's index spacing for network sensors, the spacing of the remaining decided
    sensors for those (the 3x3 demo grid uses single cells). Properties carry the state for styling plus
    the site point (``site``: ``[lon, lat]``), cell, block size and UTM centre. Decided sensors whose ids are
    not grid cells are returned in ``unlocated``.
    """
    decided = {d["sensor_id"]: d for d in decisions}
    unlocated = sorted(sid for sid in decided if grid_index(sid) is None)
    in_network = [sid for sid in dict.fromkeys(network) if grid_index(sid)]
    others = [sid for sid in decided if grid_index(sid) and sid not in set(in_network)]
    groups = [(in_network, block_step([grid_index(s) for s in in_network])),
              (others, block_step([grid_index(s) for s in others]))]
    features = []
    for ids, step in groups:
        for sid in ids:
            d = decided.get(sid) or {"sensor_id": sid, "state": "nodata"}
            (y, x), net = grid_index(sid), sid in set(in_network)
            e, n = cell_center(y, x)
            features.append({
                "type": "Feature",
                "geometry": {"type": "Polygon", "coordinates": [block_polygon(y, x, step)]},
                "properties": {
                    "sensor_id": d["sensor_id"], "state": d.get("state"), "cause": d.get("cause"),
                    "trust_score": d.get("trust_score"), "category": d.get("category"), "ts": d.get("ts"),
                    "alert_count_short": d.get("alert_count_short", 0), "alert_count_long": d.get("alert_count_long", 0),
                    "provenance_failures_recent": d.get("provenance_failures_recent", 0),
                    "actions": list(d.get("actions", ())), "explanation": d.get("explanation"),
                    "cell": [y, x], "utm": [e, n], "site": [round(v, 7) for v in utm_to_lonlat(e, n)],
                    "block_cells": step, "block_m": CELL_M * step, "network": net, "decided": sid in decided,
                },
            })
    net_step = groups[0][1] if in_network else groups[1][1]
    return {"type": "FeatureCollection", "features": features,
            "properties": {"epsg": EPSG, "cell_m": CELL_M, "block_cells": net_step, "block_m": CELL_M * net_step,
                           "network": len(in_network), "decided": len(decided) - len(unlocated),
                           "outside_network": len(others), "unlocated": unlocated}}
