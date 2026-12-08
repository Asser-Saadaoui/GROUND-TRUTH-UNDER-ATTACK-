"""Layer 4 analyst dashboard: FastAPI, server-rendered HTML/CSS and inline SVG charts.

    python -m dashboard.app --db local/demo-audit-log.sqlite3        # http://127.0.0.1:8000
    uvicorn dashboard.app:app                                     # path from CIS_AUDIT_DB

It reads the hash-chained Layer 4 audit log. Its only write is an analyst release request, appended as
an ``analyst_release`` entry that the Layer 4 engine applies at its next tick
(``ResponseEngine.sync_releases``). Set ``CIS_RELEASE_TOKEN`` to require a token for releases, and
``CIS_AUDIT_ANCHOR_KEY`` to check (and sign) the audit head anchor. There is no user authentication: it
binds to 127.0.0.1 by default; put it behind an authenticating proxy before exposing it on a network.

Every page works without JavaScript (a ``<noscript>`` refresh reloads it). ``static/live.js`` is a
progressive enhancement: it polls ``/api/state-version`` and swaps the page content in place only when
the log changed, with a Live/Paused toggle.

JSON for other consumers: ``/api/sensors``, ``/api/sensors/{id}/decisions``, ``/api/released``,
``/api/chain``, ``/api/state-version``.
"""
from __future__ import annotations

import argparse
import hmac
import json
import math
import os
import re
import sqlite3
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from core.response.auditlog import ROW_COLUMNS, AuditLog, anchor_path, check_anchor, read_anchor, verify_rows
from core.response.geo import NETWORK_CSV, STATIONS_GEOJSON, load_network, load_stations, sensor_features

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STATES = ("trusted", "suspicious", "quarantined")
STATE_RANK = {"quarantined": 0, "suspicious": 1, "trusted": 2}
# Layer 1 statuses that count as a provenance failure (core.response.trust.FAILURES; not imported so the
# dashboard does not load the detector stack).
PROVENANCE_FAILURES = frozenset({"bad_signature", "revoked_key", "replay", "out_of_window", "chain_anomaly"})
DECISION_COLUMNS = "seq, ts, sensor_id, payload"
TICK_MINUTES = 5                                                 # Layer 4 decides every 5 minutes
TICKS_PER_HOUR = 60 // TICK_MINUTES
DAY = 24 * TICKS_PER_HOUR
RANGES = {"12h": 12 * TICKS_PER_HOUR, "24h": DAY, "48h": 2 * DAY, "all": None}
SORTS = {"severity": "worst first", "trust": "lowest trust", "alerts": "most alerts", "sensor": "sensor id"}
RELEASE_KINDS = ["analyst_release", "analyst_release_applied", "analyst_release_ignored"]
_CELL = re.compile(r"^(?:wn_)?grid_y0*(\d+)_x0*(\d+)$")
OSM_TILES = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
OSM_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'


@dataclass(frozen=True)
class Thresholds:
    """The Layer 4 thresholds shown next to the counts (``TrustPolicy`` values)."""
    short_window: int = 36
    suspicious_alerts: int = 2
    long_window: int = 288
    quarantine_alerts: int = 18
    provenance_window: int = 24
    provenance_quarantine_failures: int = 3

    @classmethod
    def from_policy(cls, policy=None):
        if policy is None:
            try:                                  # trust.py pulls in the detector stack; optional here
                from core.response.trust import TrustPolicy
                policy = TrustPolicy()
            except ImportError:
                return cls()
        return cls(**{k: getattr(policy, k) for k in cls.__dataclass_fields__})

    def hours(self, ticks):
        return f"{ticks / TICKS_PER_HOUR:g} h"


def asset(path):
    """``/static/<path>?v=<mtime>``: a new URL whenever the file changes, so browsers never mix a cached
    stylesheet or script with newer page markup."""
    try:
        version = (HERE / "static" / path).stat().st_mtime_ns // 1_000_000
    except OSError:
        version = 0
    return f"/static/{path}?v={version}"


def e(value):
    """HTML-escape anything (sensor ids and explanations may originate from untrusted messages)."""
    return escape("" if value is None else str(value), quote=True)


def grid_cell(sensor_id):
    m = _CELL.match(sensor_id or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def rank(state):
    return STATE_RANK.get(state, -1)               # an unknown state sorts as the most severe


# ---------------------------------------------------------------------------------------------- data


@dataclass(frozen=True)
class ChainStatus:
    ok: bool                 # hash chain internally consistent
    count: int
    bad: int | None
    anchor: str              # ok | unanchored | truncated | anchor_mismatch | broken

    @property
    def healthy(self):
        return self.ok and self.anchor in ("ok", "unanchored")

    @property
    def label(self):
        if not self.ok:
            return f"broken #{self.bad}"
        return {"truncated": "truncated", "anchor_mismatch": "anchor mismatch"}.get(self.anchor, "verified")


class AuditReader:
    """Read-only queries on the audit log. Opens a fresh read-only connection per call.

    Chain verification is incremental: each call checks only entries appended since the last verified
    head (plus that head itself), and the whole chain is re-verified every ``full_every`` seconds, so
    frequent polling stays cheap while an edit to older entries is still found within that period.
    """

    def __init__(self, path, anchor=None, anchor_key=None, full_every=60.0):
        self.path = Path(path)
        self.anchor = Path(anchor) if anchor else anchor_path(self.path)
        self.anchor_key = anchor_key
        self.full_every = full_every
        self._cache = None
        self._lock = threading.Lock()
        self._memos = {}

    def exists(self):
        return self.path.exists()

    def _connect(self):
        return sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=10)

    def _query(self, sql, args=()):
        with self._connect() as db:
            return db.execute(sql, args).fetchall()

    def version(self):
        return self._query("SELECT COALESCE(MAX(seq), 0) FROM audit_log")[0][0]

    def latest(self):
        rows = self._query(f"""SELECT {DECISION_COLUMNS} FROM audit_log WHERE seq IN (
                                 SELECT MAX(seq) FROM audit_log WHERE kind = 'trust_decision' GROUP BY sensor_id)""")
        decisions = [json.loads(r[3]) for r in rows]
        return sorted(decisions, key=lambda d: (rank(d.get("state")), d.get("trust_score", 0), d["sensor_id"]))

    def latest_seq(self):
        """``{sensor_id: seq of its latest trust decision}``."""
        return dict(self._query("SELECT sensor_id, MAX(seq) FROM audit_log WHERE kind = 'trust_decision' GROUP BY sensor_id"))

    def decisions(self, sensor_id=None, where="", args=(), limit=None):
        sql = f"SELECT {DECISION_COLUMNS} FROM audit_log WHERE kind = 'trust_decision'"
        params = []
        if sensor_id is not None:
            sql += " AND sensor_id = ?"
            params.append(sensor_id)
        if where:
            sql += " AND " + where
            params += list(args)
        sql += " ORDER BY seq DESC" + (f" LIMIT {int(limit)}" if limit else "")
        return [json.loads(r[3]) for r in self._query(sql, params)]

    def trust_history(self, n=48):
        """``{sensor_id: [trust_score, ...]}``: the last ``n`` scores of every sensor, oldest first."""
        out = {}
        for sensor, score in self._query(
                "SELECT sensor_id, score FROM (SELECT seq, sensor_id, json_extract(payload, '$.trust_score') AS score, "
                "ROW_NUMBER() OVER (PARTITION BY sensor_id ORDER BY seq DESC) AS rn "
                "FROM audit_log WHERE kind = 'trust_decision') WHERE rn <= ? ORDER BY seq", (n,)):
            out.setdefault(sensor, []).append(score)
        return out

    def _memo(self, key, compute):
        """``compute()`` cached until the log grows (aggregates over the whole log take ~1 s on 100k entries)."""
        version = self.version()
        hit = self._memos.get(key)
        if hit and hit[0] == version:
            return hit[1]
        value = compute()
        self._memos[key] = (version, value)
        return value

    def network_series(self):
        """One row per tick: ``ts, sensors, trusted, suspicious, quarantined, mean_trust, alerted, changes,
        l1_failures`` (alerted: decisions with a Layer 3 alert; l1_failures: Layer 1 failures logged as
        ``provenance_event`` entries at that tick)."""
        sql = """SELECT ts, COUNT(*),
                    SUM(json_extract(payload, '$.state') = 'trusted'),
                    SUM(json_extract(payload, '$.state') = 'suspicious'),
                    SUM(json_extract(payload, '$.state') = 'quarantined'),
                    AVG(json_extract(payload, '$.trust_score')),
                    SUM(instr(payload, '"alert":true') > 0),
                    SUM(json_extract(payload, '$.state') IS NOT json_extract(payload, '$.previous_state'))
                  FROM audit_log WHERE kind = 'trust_decision' GROUP BY ts ORDER BY ts"""
        failures = ",".join(f"'{x}'" for x in sorted(PROVENANCE_FAILURES))
        failed_sql = f"""SELECT ts, COUNT(*) FROM audit_log WHERE kind = 'provenance_event'
                         AND json_extract(payload, '$.status') IN ({failures}) GROUP BY ts"""
        names = ("ts", "sensors", "trusted", "suspicious", "quarantined", "mean_trust", "alerted", "changes")

        def compute():
            failed = dict(self._query(failed_sql))
            return [{**dict(zip(names, r)), "l1_failures": failed.get(r[0], 0)} for r in self._query(sql)]
        return self._memo("series", compute)

    def funnel(self):
        """How the evidence thins out from readings to action, over the whole log: ``readings`` (variables
        decided), ``valid`` (Layer 1 valid), ``scored`` (with a Layer 3 p-value), ``alerted``, ``replaced``
        (released imputed or withheld instead of raw)."""
        def occurrences(token):
            return f"(length(payload) - length(replace(payload, '{token}', ''))) / {len(token)}"
        sql = f"""SELECT SUM(json_array_length(payload, '$.evidence')),
                         SUM({occurrences('"provenance_status":"valid"')}),
                         SUM(json_array_length(payload, '$.evidence')) - SUM({occurrences('"p_value":null')}),
                         SUM({occurrences('"alert":true')}),
                         SUM({occurrences('"release":"imputed"')}) + SUM({occurrences('"release":"withheld"')})
                  FROM audit_log WHERE kind = 'trust_decision'"""
        names = ("readings", "valid", "scored", "alerted", "replaced")
        return self._memo("funnel", lambda: {k: int(v or 0) for k, v in zip(names, self._query(sql)[0])})

    def alerts_by_variable(self):
        """``{variable: [alerts, sensors]}``: Layer 3 alerts per variable over the whole log."""
        sql = """SELECT json_extract(value, '$.variable'), COUNT(*), COUNT(DISTINCT sensor_id)
                 FROM audit_log, json_each(payload, '$.evidence')
                 WHERE kind = 'trust_decision' AND instr(payload, '"alert":true') > 0
                   AND json_extract(value, '$.alert') GROUP BY 1 ORDER BY 2 DESC"""
        return self._memo("by_variable", lambda: {v: [n, s] for v, n, s in self._query(sql)})

    def watchlist(self, limit=6):
        """Sensors that were not trusted at some tick, most held first: ``sensor_id, held, quarantined,
        alerted, last``."""
        sql = """SELECT sensor_id, SUM(json_extract(payload, '$.state') != 'trusted') AS held,
                        SUM(json_extract(payload, '$.state') = 'quarantined'),
                        SUM(instr(payload, '"alert":true') > 0),
                        MAX(CASE WHEN json_extract(payload, '$.state') != 'trusted' THEN ts END)
                 FROM audit_log WHERE kind = 'trust_decision' GROUP BY sensor_id HAVING held > 0
                 ORDER BY held DESC, sensor_id LIMIT ?"""
        names = ("sensor_id", "held", "quarantined", "alerted", "last")
        return self._memo(("watch", limit), lambda: [dict(zip(names, r)) for r in self._query(sql, (limit,))])

    def events(self, kinds, limit=500, sensor_id=None):
        marks = ",".join("?" * len(kinds))
        sql, args = f"SELECT seq, ts, kind, sensor_id, payload FROM audit_log WHERE kind IN ({marks})", list(kinds)
        if sensor_id is not None:
            sql += " AND sensor_id = ?"
            args.append(sensor_id)
        rows = self._query(sql + f" ORDER BY seq DESC LIMIT {int(limit)}", args)
        return [{**json.loads(p), "seq": s, "ts": t, "kind": k, "sensor_id": sid} for s, t, k, sid, p in rows]

    def pending_releases(self):
        """Sensors with a release request Layer 4 has not processed yet (no decision since, no outcome entry)."""
        return {r[0] for r in self._query(
            """SELECT r.sensor_id FROM audit_log r WHERE r.kind = 'analyst_release'
               AND r.seq > COALESCE((SELECT MAX(d.seq) FROM audit_log d
                                     WHERE d.kind = 'trust_decision' AND d.sensor_id = r.sensor_id), 0)
               AND NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.kind IN ('analyst_release_applied', 'analyst_release_ignored')
                               AND json_extract(a.payload, '$.request_seq') = r.seq)""")}

    def entries(self, limit=500, kind=None):
        sql, args = "SELECT seq, ts, kind, sensor_id, prev_hash, hash FROM audit_log", []
        if kind:
            sql += " WHERE kind = ?"
            args.append(kind)
        return self._query(sql + f" ORDER BY seq DESC LIMIT {int(limit)}", args)

    def kinds(self):
        return self._query("SELECT kind, COUNT(*) FROM audit_log GROUP BY kind ORDER BY kind")

    def has_kind(self, kind):
        return bool(self._query("SELECT 1 FROM audit_log WHERE kind = ? LIMIT 1", (kind,)))

    def released(self, after=0, limit=5000):
        out = []
        for seq, ts, sensor, payload in self._query(
                f"SELECT {DECISION_COLUMNS} FROM audit_log WHERE kind = 'trust_decision' AND seq > ? "
                f"ORDER BY seq LIMIT {int(limit)}", (after,)):
            d = json.loads(payload)
            out += [{"seq": seq, "sensor_id": sensor, "ts": d["ts"], "quantity": v["quantity"],
                     "value": v["released_value"], "unit": v["unit"], "source": v["release"], "state": d["state"]}
                    for v in d["evidence"] if v["release"] != "withheld"]
        return out

    def verify(self):
        """Full recomputation of the hash chain: ``(ok, count, first_bad_seq)``."""
        with self._connect() as db:
            ok, count, bad, _, _ = verify_rows(db.execute(f"SELECT {ROW_COLUMNS} FROM audit_log ORDER BY seq"))
        return ok, count, bad

    def chain(self):
        """``ChainStatus`` of the log and its head anchor (incremental, see class docstring)."""
        with self._lock, self._connect() as db:
            now, cache = time.monotonic(), self._cache
            full = cache is None or not cache["ok"] or now - cache["full_at"] > self.full_every
            if not full and cache["seq"]:            # the verified head must still hash to itself
                row = db.execute(f"SELECT {ROW_COLUMNS} FROM audit_log WHERE seq = ?", (cache["seq"],)).fetchone()
                full = row is None or row[7] != cache["head"] or not verify_rows([row], row[6], row[0])[0]
            if full:
                ok, count, bad, seq, head = verify_rows(db.execute(f"SELECT {ROW_COLUMNS} FROM audit_log ORDER BY seq"))
                full_at = now
            else:
                ok, n, bad, seq, head = verify_rows(
                    db.execute(f"SELECT {ROW_COLUMNS} FROM audit_log WHERE seq > ? ORDER BY seq", (cache["seq"],)),
                    cache["head"], cache["seq"] + 1)
                count, full_at = cache["count"] + n, cache["full_at"]
            self._cache = {"ok": ok, "count": count, "seq": seq, "head": head, "full_at": full_at}

            def hash_at(s):
                row = db.execute("SELECT hash FROM audit_log WHERE seq = ?", (s,)).fetchone()
                return row[0] if row else None
            anchor = check_anchor(read_anchor(self.anchor), hash_at, count, self.anchor_key) if ok else "broken"
        return ChainStatus(ok, count, bad, anchor)


# ---------------------------------------------------------------------------------------------- html


def badge(state):
    return f'<span class="badge {e(state)}">{e(state)}</span>'


def trust_bar(value):
    value = float(value or 0.0)
    return (f'<span class="nowrap"><span class="bar" title="trust score"><span style="width:{max(0.0, min(1.0, value)) * 100:.0f}%"></span></span>'
            f'<span class="num">{value:.2f}</span></span>')


def meter(count, threshold, window_label):
    frac = min(1.0, count / threshold) if threshold else 0.0
    level = "quarantined" if count >= threshold else "suspicious" if frac >= 0.5 else "trusted"
    return (f'<span class="nowrap"><span class="meter {level}" title="{e(count)} of {e(threshold)} in {e(window_label)}">'
            f'<span style="width:{frac * 100:.0f}%"></span></span><span class="num">{e(count)}/{e(threshold)}</span></span>')


def table(headers, rows, numeric=(), cls=""):
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    if not rows:
        return (f'<div class="table-wrap {cls}"><table><thead><tr>{head}</tr></thead><tbody><tr>'
                f'<td colspan="{len(headers)}" class="muted">None.</td></tr></tbody></table></div>')
    body = "".join("<tr>" + "".join(
        f'<td data-label="{e(headers[i])}" class="{"num" if i in numeric else ""}">{cell}</td>'
        for i, cell in enumerate(row)) + "</tr>" for row in rows)
    return f'<div class="table-wrap {cls}"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def short_ts(ts):
    return e(str(ts)[:16].replace("T", " "))


def sensor_link(sensor_id):
    return f'<a class="mono" href="/sensors/{quote(sensor_id or "", safe="")}">{e(sensor_id)}</a>'


def options(values, selected, labels=None):
    return "".join(f'<option value="{e(v)}" {"selected" if v == selected else ""}>{e((labels or {}).get(v, v) or "all")}</option>'
                   for v in values)


def chips(base, param, current, values):
    query = dict(base)
    out = []
    for v in values:
        query[param] = v
        out.append(f'<a class="chip {"active" if v == current else ""}" href="?{e(urlencode(query))}">{e(v)}</a>')
    return '<span class="chips">' + "".join(out) + "</span>"


def legend():
    return ('<div class="legend">'
            '<span><i class="swatch" style="background:var(--raw)"></i>raw, as signed (always kept)</span>'
            '<span><i class="swatch dashed" style="border-color:var(--released)"></i>released downstream</span>'
            '<span><i class="dot" style="background:var(--suspicious)"></i>Layer 3 alert</span>'
            '<span><b style="color:var(--quarantined)">✕</b> Layer 1 failure</span>'
            '<span><i class="block" style="background:var(--released)"></i>imputed</span>'
            '<span><i class="block" style="background:var(--quarantined)"></i>withheld</span></div>')


def state_legend():
    return ('<div class="legend">' + "".join(f'<span><i class="block" style="background:var(--{s})"></i>{s}</span>'
                                             for s in STATES) + "<span>line: trust score (0–1)</span></div>")


# ---------------------------------------------------------------------------------------------- svg


def _times(values):
    return [datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp() for v in values]


class Frame:
    """Plot area and x scale shared by the charts of one page."""

    def __init__(self, x0, x1, width=1000, height=210, left=60, right=14, top=26, bottom=28):
        self.x0, self.x1 = x0, x1 if x1 > x0 else x0 + 1
        self.width, self.height, self.left, self.right, self.top, self.bottom = width, height, left, right, top, bottom

    def sx(self, x):
        return self.left + (x - self.x0) / (self.x1 - self.x0) * (self.width - self.left - self.right)

    @property
    def base(self):
        return self.height - self.bottom

    def x_axis(self):
        """Axis line, midnight UTC gridlines with dates (or the first/last time when the span is short)."""
        parts = [f'<line class="axis" x1="{self.left}" y1="{self.base}" x2="{self.width - self.right}" y2="{self.base}"/>']
        day = 86400
        first = (int(self.x0) // day + 1) * day
        days = list(range(first, int(self.x1) + 1, day))
        if 0 < len(days) <= 14:
            for d in days:
                x = self.sx(d)
                anchor = "end" if x > self.width - self.right - 24 else "start" if x < self.left + 24 else "middle"
                parts.append(f'<line class="grid" x1="{x:.1f}" y1="{self.top}" x2="{x:.1f}" y2="{self.base}"/>'
                             f'<text x="{x:.1f}" y="{self.height - 8}" text-anchor="{anchor}">'
                             f'{datetime.fromtimestamp(d, timezone.utc):%d %b}</text>')
        else:
            for x, anchor in ((self.x0, "start"), (self.x1, "end")):
                parts.append(f'<text x="{self.sx(x):.1f}" y="{self.height - 8}" text-anchor="{anchor}">'
                             f'{datetime.fromtimestamp(x, timezone.utc):%Y-%m-%d %H:%M}</text>')
        return parts

    def svg(self, parts, label):
        return f'<svg viewBox="0 0 {self.width} {self.height}" role="img" aria-label="{e(label)}">{"".join(parts)}</svg>'


def line_chart(ts, series, markers, unit, frame=None, bands=None, title=""):
    """``series``: [(label, css colour, values, dashed)]; ``markers``: [(index, value, css colour, shape, title)];
    ``bands``: [(index, kind)] drawn as a strip along the x axis (``imputed`` / ``withheld``)."""
    xs = _times(ts)
    values = [v for _, _, vals, _ in series for v in vals if v is not None] + [m[1] for m in markers if m[1] is not None]
    if not xs or not values:
        return f'<p class="muted">No {e(title or "values")}.</p>'
    f = frame or Frame(min(xs), max(xs))
    y0, y1 = min(values), max(values)
    pad = (y1 - y0) * 0.08 or 1.0
    y0, y1 = y0 - pad, y1 + pad
    plot_bottom = f.base - (8 if bands else 0)
    sy = lambda y: f.top + (y1 - y) / (y1 - y0) * (plot_bottom - f.top)
    parts = f.x_axis()
    for i in range(5):
        y = y0 + i / 4 * (y1 - y0)
        parts.append(f'<line class="grid" x1="{f.left}" y1="{sy(y):.1f}" x2="{f.width - f.right}" y2="{sy(y):.1f}"/>'
                     f'<text x="{f.left - 6}" y="{sy(y) + 4:.1f}" text-anchor="end">{y:.1f}</text>')
    parts.append(f'<text class="title" x="{f.left}" y="{f.top - 10}">{e(title)} {f"[{e(unit)}]" if unit else ""}</text>')
    for i, kind in bands or ():
        a = f.sx(xs[i])
        b = f.sx(xs[i + 1]) if i + 1 < len(xs) else f.width - f.right
        colour = "var(--released)" if kind == "imputed" else "var(--quarantined)"
        parts.append(f'<rect x="{a:.1f}" y="{f.base - 6}" width="{max(b - a, 1.5):.1f}" height="6" fill="{colour}">'
                     f'<title>{short_ts(ts[i])}: {e(kind)}</title></rect>')
    for _, colour, vals, dashed in series:
        segment = []
        for x, v in list(zip(xs, vals)) + [(None, None)]:
            if v is None:
                if len(segment) == 1:
                    parts.append(f'<circle cx="{f.sx(segment[0][0]):.1f}" cy="{sy(segment[0][1]):.1f}" r="1.8" fill="{colour}"/>')
                elif segment:
                    pts = " ".join(f"{f.sx(a):.1f},{sy(b):.1f}" for a, b in segment)
                    dash = ' stroke-dasharray="6 4"' if dashed else ""
                    parts.append(f'<polyline points="{pts}" fill="none" stroke="{colour}" stroke-width="2"{dash}/>')
                segment = []
            else:
                segment.append((x, v))
    for i, v, colour, shape, mark_title in markers:
        if v is None:
            continue
        cx, cy = f.sx(xs[i]), sy(v)
        mark = (f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4.5" fill="{colour}">' if shape == "circle" else
                f'<path d="M{cx-5:.1f},{cy-5:.1f} L{cx+5:.1f},{cy+5:.1f} M{cx-5:.1f},{cy+5:.1f} L{cx+5:.1f},{cy-5:.1f}" '
                f'stroke="{colour}" stroke-width="2.5">')
        parts.append(f'{mark}<title>{e(mark_title)}</title>{"</circle>" if shape == "circle" else "</path>"}')
    return f.svg(parts, f"{title} over time")


def state_chart(decisions, frame=None):
    xs = _times([d["ts"] for d in decisions])
    if not xs:
        return ""
    f = frame or Frame(min(xs), max(xs), height=140)
    sy = lambda y: f.top + (1 - y) * (f.base - f.top)
    parts = []
    for i, d in enumerate(decisions):
        a = f.sx(xs[i])
        b = f.sx(xs[i + 1]) if i + 1 < len(xs) else f.width - f.right
        state = d.get("state") if d.get("state") in STATE_RANK else "quarantined"
        parts.append(f'<rect x="{a:.1f}" y="{f.top}" width="{max(b - a, 1):.1f}" height="{f.base - f.top}" '
                     f'fill="var(--{state})" opacity="0.25"><title>{short_ts(d["ts"])}: {e(d.get("state"))}, '
                     f'trust {float(d.get("trust_score", 0)):.2f}</title></rect>')
    pts = " ".join(f"{f.sx(x):.1f},{sy(float(d.get('trust_score', 0))):.1f}" for x, d in zip(xs, decisions))
    parts.append(f'<polyline points="{pts}" fill="none" stroke="var(--text)" stroke-width="1.8"/>')
    parts += f.x_axis()
    parts += [f'<text x="{f.left - 6}" y="{sy(1) + 4:.1f}" text-anchor="end">1.0</text>',
              f'<text x="{f.left - 6}" y="{sy(0) + 4:.1f}" text-anchor="end">0.0</text>',
              f'<text class="title" x="{f.left}" y="{f.top - 10}">state and trust</text>']
    return f.svg(parts, "trust state over time")


def sparkline(values, width=96, height=22):
    values = [float(v) for v in values if v is not None]
    if len(values) < 2:
        return ""
    step = width / (len(values) - 1)
    pts = " ".join(f"{i * step:.1f},{2 + (1 - v) * (height - 4):.1f}" for i, v in enumerate(values))
    return (f'<svg class="spark" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" '
            f'aria-label="trust over the last {len(values)} decisions"><polyline points="{pts}" fill="none" '
            f'stroke="var(--accent)" stroke-width="1.5"/></svg>')


def grid_map(latest):
    """One cell per grid sensor (x right, y down), coloured by state; trusted cells fade with lower trust.

    Columns and rows are the distinct x and y indices in order, so sparse index grids (the stations'
    are 15 indices apart) are drawn compactly; a missing sensor leaves an empty cell.
    """
    cells = {grid_cell(d["sensor_id"]): d for d in latest if grid_cell(d["sensor_id"])}
    if not cells:
        return ""
    row_of = {y: i for i, y in enumerate(sorted({y for y, _ in cells}))}
    col_of = {x: i for i, x in enumerate(sorted({x for _, x in cells}))}
    cols, rows = len(col_of), len(row_of)
    size = max(14, min(56, 640 // max(cols, rows)))
    pad = 22
    width, height = pad + cols * size + 4, pad + rows * size + 4
    parts = [f'<text x="{pad}" y="12">x →</text>', f'<text x="2" y="{pad + 12}">y ↓</text>']
    for (y, x), d in sorted(cells.items()):
        state = d.get("state") if d.get("state") in STATE_RANK else "quarantined"
        trust = float(d.get("trust_score", 0))
        opacity = 0.35 + 0.65 * trust if state == "trusted" else 0.9
        cx, cy = pad + col_of[x] * size, pad + row_of[y] * size
        icon = {"provenance": "P", "anomaly": "A"}.get(d.get("cause"), "") if state != "trusted" else ""
        text = (f'<text class="cell-icon" x="{cx + size / 2:.1f}" y="{cy + size / 2 + 4:.1f}" text-anchor="middle">{icon}</text>'
                if icon and size >= 22 else "")
        tip = f'{d["sensor_id"]}: {d.get("state")}{" (" + d["cause"] + ")" if d.get("cause") else ""}, trust {trust:.2f}'
        parts.append(f'<a href="/sensors/{quote(d["sensor_id"], safe="")}"><rect class="cell" x="{cx + 1}" y="{cy + 1}" '
                     f'width="{size - 2}" height="{size - 2}" rx="4" fill="var(--{state})" fill-opacity="{opacity:.2f}">'
                     f'<title>{e(tip)}</title></rect>{text}</a>')
    return (f'<svg class="gridmap" viewBox="0 0 {width} {height}" width="{width}" role="img" '
            f'aria-label="sensor grid by trust state">{"".join(parts)}</svg>')


# ------------------------------------------------------------------------------- console visuals
# The overview is a framed console: a dark-green frame holding a glass sidebar, a glass top bar and a light
# frosted sheet of equal-height cards. Everything below is plain SVG/HTML so the pages work without JS.

_ICONS = {
    "overview": '<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/>'
                '<rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
    "sensors": '<circle cx="12" cy="12" r="2"/><path d="M8.5 15.5a5 5 0 0 1 0-7M15.5 8.5a5 5 0 0 1 0 7'
               'M5.6 18.4a9 9 0 0 1 0-12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>',
    "map": '<path d="M12 21s-7-6.2-7-11.5a7 7 0 0 1 14 0C19 14.8 12 21 12 21z"/><circle cx="12" cy="9.5" r="2.5"/>',
    "provenance": '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/>',
    "suspicious": '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17.4v.2"/>',
    "release": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.8"/>',
    "audit": '<path d="M9 7h11M9 12h11M9 17h11"/><circle cx="4.5" cy="7" r="1"/><circle cx="4.5" cy="12" r="1"/>'
             '<circle cx="4.5" cy="17" r="1"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
    "shield": '<path d="M12 3l8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
    "activity": '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    "link": '<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>',
    "calendar": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    "arrow": '<path d="M5 12h14M13 6l6 6-6 6"/>',
}
NAV_GROUPS = [("Monitor", [("/", "Overview", "overview"), ("/sensors", "Sensors", "sensors"), ("/map", "Map", "map")]),
              ("Investigate", [("/provenance", "Provenance failures", "provenance"),
                               ("/suspicious", "Authentic but suspicious", "suspicious"),
                               ("/release", "Analyst release", "release")]),
              ("Evidence", [("/audit", "Audit log", "audit")])]
TREND_RANGES = {"24h": DAY, "48h": 2 * DAY, "7d": 7 * DAY, "all": None}
TREND_METRICS = {"held": "Held", "alerts": "Alerts", "trust": "Trust"}
VARIABLE_LABELS = {"temperature_c": "Temperature", "relative_humidity_pct": "Humidity", "precip_mm_5min": "Precipitation"}
RING_COLOURS = ("#2b7a66", "#e0873a", "#3b6fd1", "#d4a024", "#8a63c9")


def icon(name, size=16):
    return (f'<svg class="ico" viewBox="0 0 24 24" width="{size}" height="{size}" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{_ICONS[name]}</svg>')


def _when(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def interval_day(ts):
    """Calendar day (UTC) of the 5-minute interval that ends at label ``ts``: midnight belongs to the day before."""
    return (_when(ts) - timedelta(minutes=TICK_MINUTES)).date()


def ago(ts, now):
    """``ts`` relative to ``now`` (ISO strings or datetimes), e.g. ``4 h ago``."""
    s = (_when(now) - _when(ts)).total_seconds()
    if s < 60:
        return "just now"
    if s < 3600:
        return f"{int(s // 60)} min ago"
    if s < 86400:
        return f"{int(s // 3600)} h ago"
    return f"{int(s // 86400)} d ago"


def compact(n):
    """``326592`` -> ``327K``; ``1077`` -> ``1.1K``."""
    n = float(n or 0)
    for div, suffix in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if abs(n) >= div:
            v = n / div
            return f"{v:.1f}{suffix}" if v < 10 else f"{v:.0f}{suffix}"
    return f"{n:.0f}"


def _nice_max(value):
    if value <= 0:
        return 1.0
    for p in range(-3, 9):
        for m in (1, 2, 2.5, 5):
            if m * 10 ** p >= value:
                return m * 10 ** p
    return value


def area_chart(ts, values, average=None, width=760, height=220, fixed_max=None):
    """Filled trend line over ``ts`` (ISO strings) with an optional dashed comparison line; the last point is
    marked and day boundaries label the x axis."""
    left, right, top, bottom = 40, 12, 10, 26
    xs = _times(ts)
    if len(xs) < 2:
        return '<p class="muted">Not enough ticks yet.</p>'
    finite = [v for v in [*values, *(average or [])] if v is not None]
    vmax = fixed_max if fixed_max is not None else _nice_max(max(finite) if finite else 1)
    x0, x1 = xs[0], xs[-1]
    sx = lambda x: left + (x - x0) / (x1 - x0) * (width - left - right)                          # noqa: E731
    sy = lambda v: top + (1 - v / vmax) * (height - top - bottom)                                # noqa: E731
    pts = [(sx(x), sy(v)) for x, v in zip(xs, values) if v is not None]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    base = sy(0)
    area = f"M{pts[0][0]:.1f},{base:.1f} L" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts) + f" L{pts[-1][0]:.1f},{base:.1f}Z"
    parts = ['<defs><linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">'
             '<stop offset="0" stop-color="#2b7a66" stop-opacity=".32"/>'
             '<stop offset="1" stop-color="#2b7a66" stop-opacity="0"/></linearGradient></defs>']
    for i in range(5):
        v = vmax * i / 4
        y = sy(v)
        label = f"{v:.2f}".rstrip("0").rstrip(".") if vmax <= 1 else f"{v:g}"
        parts.append(f'<line class="g" x1="{left}" x2="{width - right}" y1="{y:.1f}" y2="{y:.1f}"/>'
                     f'<text x="{left - 8}" y="{y + 4:.1f}" text-anchor="end">{e(label)}</text>')
    days = sorted({int(x // 86400) for x in xs if x % 86400 == 0 and x0 < x < x1})
    every = max(1, -(-len(days) // 8))
    for d in days[::every]:
        parts.append(f'<text x="{sx(d * 86400):.1f}" y="{height - 6}" text-anchor="middle">'
                     f'{datetime.fromtimestamp(d * 86400, timezone.utc):%b %d}</text>')
    parts.append(f'<path class="area" d="{area}" fill="url(#trend-fill)"/><polyline class="trend" points="{line}"/>')
    if average:
        avg = " ".join(f"{sx(x):.1f},{sy(v):.1f}" for x, v in zip(xs, average) if v is not None)
        parts.append(f'<polyline class="trend-avg" points="{avg}"/>')
    lx, ly = pts[-1]
    parts.append(f'<circle class="last-ring" cx="{lx:.1f}" cy="{ly:.1f}" r="8"/>'
                 f'<circle class="last" cx="{lx:.1f}" cy="{ly:.1f}" r="4"/>')
    return (f'<svg class="trend-chart" viewBox="0 0 {width} {height}" role="img" aria-label="network trend">'
            f'{"".join(parts)}</svg>')


def gauge(fraction, label):
    """Half-dial gauge for ``fraction`` (0..1) with ticks and a needle."""
    f = max(0.0, min(1.0, float(fraction)))
    cx, cy, r = 130, 124, 92
    point = lambda frac, rad: (cx - rad * math.cos(math.pi * frac), cy - rad * math.sin(math.pi * frac))  # noqa: E731
    sx_, sy_ = point(0, r)
    ex, ey = point(1, r)
    vx, vy = point(f, r)
    parts = ['<defs><linearGradient id="gauge-fill" x1="0" y1="0" x2="1" y2="0">'
             '<stop offset="0" stop-color="#3f8fa0"/><stop offset="1" stop-color="#2b7a66"/></linearGradient></defs>',
             f'<path class="g-track" d="M{sx_:.1f},{sy_:.1f} A{r},{r} 0 0 1 {ex:.1f},{ey:.1f}"/>']
    if f > 0:
        parts.append(f'<path class="g-value" d="M{sx_:.1f},{sy_:.1f} A{r},{r} 0 0 1 {vx:.1f},{vy:.1f}"/>')
    for i in range(11):
        a, b = point(i / 10, r + 15), point(i / 10, r + (25 if i % 5 == 0 else 21))
        parts.append(f'<line class="g-tick" x1="{a[0]:.1f}" y1="{a[1]:.1f}" x2="{b[0]:.1f}" y2="{b[1]:.1f}"/>')
    nx, ny = point(f, r - 28)
    parts.append(f'<line class="g-needle" x1="{cx}" y1="{cy}" x2="{nx:.1f}" y2="{ny:.1f}"/>'
                 f'<circle class="g-hub" cx="{cx}" cy="{cy}" r="8"/><circle class="g-end" cx="{ex:.1f}" cy="{ey:.1f}" r="4.5"/>')
    return f'<svg class="gauge" viewBox="0 0 260 134" role="img" aria-label="{e(label)}">{"".join(parts)}</svg>'


def rings(items, total_label):
    """Concentric arcs, one per ``(label, value)``; arc length relative to the largest value."""
    top = max((v for _, v in items), default=0) or 1
    total = sum(v for _, v in items)
    parts = []
    for i, (_, v) in enumerate(items[:5]):
        r = 64 - i * 12
        circ = 2 * math.pi * r
        length = 0.8 * circ * v / top
        colour = RING_COLOURS[i % len(RING_COLOURS)]
        parts.append(f'<circle class="ring-track" cx="80" cy="80" r="{r}"/>'
                     f'<circle class="ring" cx="80" cy="80" r="{r}" stroke="{colour}" '
                     f'stroke-dasharray="{length:.1f} {circ:.1f}" style="--len:{length:.1f}" transform="rotate(-90 80 80)"/>')
    return (f'<div class="rings"><svg viewBox="0 0 160 160" role="img" aria-label="{e(total_label)}">{"".join(parts)}'
            f'<text x="80" y="80" class="ring-total">{compact(total)}</text>'
            f'<text x="80" y="96" class="ring-sub">{e(total_label)}</text></svg></div>')


def funnel(steps):
    """Stacked tapering bands for ``[(label, count, note), ...]`` with the share kept at every step."""
    colours = ("#8fa3ad", "#5b7fc7", "#2b7a66", "#e0873a", "#d0453d")
    n = len(steps)
    band, gap, width = 38, 5, 150
    parts, rows = [], []
    for i, (label, count, note) in enumerate(steps):
        w0 = width * (1 - 0.55 * i / n)
        w1 = width * (1 - 0.55 * (i + 1) / n)
        y0, y1 = i * (band + gap), i * (band + gap) + band
        c = width / 2
        parts.append(f'<path d="M{c - w0 / 2:.1f},{y0} L{c + w0 / 2:.1f},{y0} L{c + w1 / 2:.1f},{y1} L{c - w1 / 2:.1f},{y1}Z" '
                     f'fill="{colours[i % len(colours)]}" style="--i:{i}"/>'
                     f'<text x="{c}" y="{y0 + band / 2 + 4}" text-anchor="middle">{compact(count)}</text>')
        prev = steps[i - 1][1] if i else None
        share = (f'<span class="share">{count / prev * 100:.3g}%</span>' if prev else "")
        rows.append(f'<li><b>{e(label)}</b>{share}<small>{e(note)}</small></li>')
    height = n * (band + gap) - gap
    return (f'<div class="funnel"><svg viewBox="0 0 {width} {height}" role="img" aria-label="evidence funnel">{"".join(parts)}'
            f'</svg><ul>{"".join(rows)}</ul></div>')


def kpi_spark(values, tone):
    values = [float(v) for v in values if v is not None]
    if len(values) < 2:
        return ""
    width, height = 240, 40
    lo, hi = min(values), max(values)
    span = (hi - lo) or 1.0
    pts = [(i * width / (len(values) - 1), 5 + (1 - (v - lo) / span) * (height - 10)) for i, v in enumerate(values)]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    return (f'<svg class="kpi-spark" viewBox="0 0 {width} {height}" preserveAspectRatio="none" aria-hidden="true">'
            f'<path d="M0,{height} L{line.replace(" ", " L")} L{width},{height}Z"/><polyline points="{line}"/></svg>')


def delta_chip(now, before, invert=False):
    """Change chip such as ``↗ 12%``; ``invert``: a rise is bad (alerts, failures)."""
    if before in (None, 0):
        if not now:
            return '<span class="delta flat">± 0</span>'
        return f'<span class="delta {"down" if invert else "up"}">↗ new</span>'
    change = (now - before) / abs(before) * 100
    if abs(change) < 0.5:
        return '<span class="delta flat">± 0%</span>'
    good = (change > 0) != invert
    return f'<span class="delta {"up" if good else "down"}">{"↗" if change > 0 else "↘"} {abs(change):.0f}%</span>'


def card(title, sub, content, action="", cls="", attrs=""):
    """One console card: title + subtitle head, optional action (link/pill) on the right."""
    return (f'<section class="card-x {cls}"{attrs}><div class="card-head"><div><h2>{title}</h2>'
            f'<p>{sub}</p></div>{action}</div>{content}</section>')


def round_link(href, label):
    return f'<a class="round" href="{href}" aria-label="{e(label)}">{icon("arrow", 14)}</a>'


# ---------------------------------------------------------------------------------------------- app


def create_app(db_path, release_token=None, anchor_key=None, policy=None, tiles=None, network=None, stations=None):
    """``tiles``: basemap tile URL template for /map (default ``CIS_MAP_TILES``, else OpenStreetMap;
    ``"off"`` or empty disables the basemap, so the browser makes no request outside this server).
    ``network``: CSV of the monitored grid sensors drawn on the map even before Layer 4 decides on them
    (default ``CIS_MAP_NETWORK``, else ``config/stations.csv``). ``stations``: the WegenerNet
    ``stations.geojson`` shown as the weather-station layer (default ``CIS_STATIONS_GEOJSON``, else
    ``data/raw/wegenernet/stations.geojson``; optional)."""
    network_ids = load_network(network or os.environ.get("CIS_MAP_NETWORK") or NETWORK_CSV)
    stations_path = Path(stations or os.environ.get("CIS_STATIONS_GEOJSON") or STATIONS_GEOJSON)
    tiles = tiles if tiles is not None else os.environ.get("CIS_MAP_TILES", OSM_TILES)
    tiles = "" if tiles.strip().lower() in ("", "off", "none") else tiles.strip()
    anchor_key = anchor_key if anchor_key is not None else (os.environ.get("CIS_AUDIT_ANCHOR_KEY") or None)
    reader = AuditReader(db_path, anchor_key=anchor_key)
    limits = Thresholds.from_policy(policy)
    app = FastAPI(title="Layer 4 dashboard", docs_url="/api/docs", redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def nav_counts():
        """Sidebar badges: open work per page (cached until the log grows)."""
        def compute():
            latest = reader.latest()
            states = Counter(d.get("state") for d in latest)
            held = [d for d in latest if d.get("state") != "trusted"]
            return {"/sensors": len(held),
                    "/suspicious": sum(1 for d in held if d.get("cause") == "anomaly"),
                    "/provenance": sum(1 for d in held if d.get("cause") == "provenance"),
                    "/release": sum(1 for d in held if d.get("state") == "quarantined" and d.get("cause") == "provenance"),
                    "trusted": states.get("trusted", 0), "total": len(latest)}
        return reader._memo("nav", compute)

    def sidebar(active):
        counts = nav_counts()
        groups = []
        for name, items in NAV_GROUPS:
            links = "".join(
                f'<a href="{href}" class="{"active" if href == active else ""}"'
                f'{" aria-current=page" if href == active else ""}>{icon(ic)}<span>{e(label)}</span>'
                + (f'<b class="count">{counts[href]}</b>' if counts.get(href) else "") + "</a>"
                for href, label, ic in items)
            groups.append(f'<div class="nav-group"><h4>{e(name)}</h4>{links}</div>')
        total, trusted = counts["total"], counts["trusted"]
        pct = trusted / total * 100 if total else 0
        return (f'<aside class="side" id="side"><a class="brand" href="/"><span class="logo">{icon("shield", 18)}</span>'
                '<span><strong>Ground Truth</strong><small>Layer 4 · trust &amp; response</small></span></a>'
                f'<nav aria-label="main">{"".join(groups)}</nav>'
                f'<div class="side-foot"><div class="side-foot-row"><span>Network</span><span>{trusted} of {total}</span></div>'
                f'<div class="side-bar"><span style="width:{pct:.0f}%"></span></div>'
                f'<small>sensors trusted at the last tick</small></div></aside>')

    def render(title, active, body, refresh=30, chain=None, head=""):
        chain = chain or reader.chain()
        pill_cls = "ok" if chain.healthy else "bad"
        note = " · no anchor" if chain.ok and chain.anchor == "unanchored" else ""
        pill = (f'<a id="chain-pill" class="pill {pill_cls}" href="/audit" title="{e(chain.count)} entries; anchor: '
                f'{e(chain.anchor)}">{icon("link", 13)}Audit chain: {e(chain.label)}{note}</a>')
        live = (f'<span class="live"><button id="live-toggle" type="button" hidden>Live</button>'
                f'<span id="live-age"></span></span>' if refresh else "")
        meta = f'<noscript><meta http-equiv="refresh" content="{refresh}"></noscript>' if refresh else ""
        data = f' data-live data-version="{e(f"{reader.version()}:{chain.label}")}"' if refresh else ""
        search = (f'<form class="search" method="get" action="/sensors" role="search">{icon("search", 15)}'
                  '<input name="q" placeholder="Search sensors…" aria-label="search sensors"><kbd>/</kbd></form>')
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">{meta}<title>{e(title)} · Layer 4</title><link rel="stylesheet" href="{asset("style.css")}">
<script src="{asset("live.js")}" defer></script>{head}</head>
<body{data}><div class="frame">{sidebar(active)}<div class="content">
<header class="topbar">{search}<div class="status">{pill}{live}</div>
<div class="who"><span class="avatar" aria-hidden="true">AN</span><span>Analyst<small>Layer 4 console</small></span></div></header>
<main class="sheet">{chain_banner(chain)}{network_banner()}{demo_banner()}{body}</main>
<footer>Layer 4 · reads the hash-chained audit log{f" · refreshes every {refresh}s" if refresh else ""}</footer>
</div></div></body></html>""", headers={"Cache-Control": "no-cache"})

    def missing():
        return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>No audit log · Layer 4</title>
<link rel="stylesheet" href="{asset("style.css")}"></head><body><header><div class="brand"><h1>Sensor trust and response</h1></div></header>
<main><div class="banner error">Audit log not found: <span class="mono">{e(reader.path)}</span></div>
<p>Build the demo log with <span class="mono">python -m scripts.demo_end_to_end</span>.</p></main></body></html>""")

    def chain_banner(chain):
        if not chain.ok:
            return (f'<div class="banner error"><strong>Audit chain broken at entry #{e(chain.bad)}.</strong> '
                    "The log was modified after it was written; do not trust the entries from that point on.</div>")
        if chain.anchor == "truncated":
            return ('<div class="banner error"><strong>Audit log truncated.</strong> The head anchor records more entries than '
                    "the log holds: recent entries were deleted.</div>")
        if chain.anchor == "anchor_mismatch":
            return ('<div class="banner error"><strong>Audit head anchor does not match.</strong> Either the log was rewritten '
                    "and regrown, or the anchor file (or its key) is wrong.</div>")
        return ""

    def demo_banner():
        notes = reader.events(["demo_notice"], limit=1)
        if not notes:
            return ""
        n = notes[0]
        attacks = "".join(f'<li><span class="mono">{e(s)}</span>: {e(a)}</li>' for s, a in n.get("attacks", {}).items())
        return (f'<div class="banner info">Demo: {e(n.get("data", ""))}. Layer 1: {e(n.get("layer1", ""))}. '
                f'Layer 3: {e(n.get("layer3", ""))}.<ul>{attacks}</ul></div>')

    def network_banner():
        """Network-check alarms (Layer 3 compares the whole network with GeoSphere stations): open ones first."""
        open_, seen = [], set()
        for x in reader.events(["network_alarm"], limit=200):
            v = x.get("variable")
            if v in seen:
                continue
            seen.add(v)
            if x.get("state") == "start":
                open_.append(x)
        if not open_:
            return ""
        items = "".join(f'<li><strong>{e(VARIABLE_LABELS.get(x["variable"], x["variable"]))}</strong> since '
                        f'{short_ts(x["ts"])} UTC</li>' for x in open_)
        return ('<div class="banner error"><strong>Network check alarm.</strong> The whole network disagrees with the '
                "independent GeoSphere stations, so these variables are withheld at every sensor. No single sensor is "
                f"blamed.<ul>{items}</ul></div>")

    def layer3_evidence(sensor_id):
        alerts = [x for x in reader.events(["layer3_alert"], limit=20000) if x["sensor_id"] == sensor_id][:100]
        if not alerts:
            return ""
        rows = [[short_ts(x["ts"]), e(x.get("variable", "")),
                 e(f'{x["p_value"]:.1e}' if x.get("p_value") is not None else ""), e(x.get("strongest_family") or ""),
                 e(", ".join(f"{k} {v:+.1f}" for k, v in (x.get("top_evidence") or {}).items()))] for x in alerts]
        return ("<h2>Layer 3 evidence (latest 100 alerts)</h2><p class=\"hint\">The detector's strongest features for each "
                "alert (robust z-scores) and the evidence family they belong to: temporal, spatial or physics.</p>"
                + table(["time", "variable", "p-value", "evidence family", "strongest evidence"], rows))

    def page_head(title, lede):
        return f'<div class="page-head"><div><h1>{e(title)}</h1><p>{lede}</p></div></div>'

    # ------------------------------------------------------------------------------------- overview

    def hero(latest, series):
        last = max(d["ts"] for d in latest)
        held = [d for d in latest if d.get("state") != "trusted"]
        hour = datetime.now().hour
        part = "morning" if 5 <= hour < 12 else "afternoon" if 12 <= hour < 18 else "evening"
        changes = sum(r["changes"] or 0 for r in series if interval_day(r["ts"]) == interval_day(last))
        need = (f"{len(held)} sensor{'s' if len(held) != 1 else ''} need{'s' if len(held) == 1 else ''} your attention"
                if held else f"all {len(latest)} sensors trusted")
        return (f'<div class="hero"><div><span class="live-pill"><i></i>Live · tick {short_ts(last)} UTC · '
                f'{changes} state change{"s" if changes != 1 else ""} that day</span>'
                f'<h1>Good {part}, analyst</h1><p>{interval_day(last):%A, %d %B %Y} · {e(need)}</p></div>'
                f'<div class="hero-actions"><a class="btn ghost" href="/map">{icon("map", 15)}Open map</a>'
                f'<a class="btn dark" href="/release">{icon("release", 15)}Release queue</a></div></div>')

    def trend_card(series, range_, metric):
        n = TREND_RANGES[range_]
        rows = series[-n:] if n else series
        pick = {"held": lambda r: (r["suspicious"] or 0) + (r["quarantined"] or 0),
                "alerts": lambda r: r["alerted"] or 0,
                "trust": lambda r: r["mean_trust"]}[metric]
        values = [pick(r) for r in rows]
        avg, acc = [], []
        for v in values:                                       # trailing 24 h mean
            acc.append(v or 0)
            acc = acc[-DAY:]
            avg.append(sum(acc) / len(acc))
        chart = area_chart([r["ts"] for r in rows], values, avg, fixed_max=1.0 if metric == "trust" else None)
        link = lambda **kw: "?" + e(urlencode({"range": range_, "metric": metric, **kw})) + "#trend"         # noqa: E731
        metrics = "".join(f'<a class="seg {"on" if m == metric else ""}" href="{link(metric=m)}">{e(lbl)}</a>'
                          for m, lbl in TREND_METRICS.items())
        ranges = "".join(f'<a class="seg {"on" if r == range_ else ""}" href="{link(range=r)}">{e(r)}</a>' for r in TREND_RANGES)
        peak = max(rows, key=lambda r: (r["suspicious"] or 0) + (r["quarantined"] or 0))
        peak_n = (peak["suspicious"] or 0) + (peak["quarantined"] or 0)
        stats = [("Ticks", f"{len(rows):,}", f"{len(rows) / DAY:.1f} days"),
                 ("Decisions", compact(sum(r["sensors"] for r in rows)), "trust decisions"),
                 ("Alerted", f"{sum(r['alerted'] or 0 for r in rows):,}", "decisions with an alert"),
                 ("Peak held", f"{peak_n}", f"{short_ts(peak['ts'])} UTC" if peak_n else "none")]
        mini = "".join(f'<div class="mini"><span>{e(a)}</span><b>{b}</b><small>{c}</small></div>' for a, b, c in stats)
        sub = {"held": "Suspicious + quarantined sensors per tick", "alerts": "Decisions with a Layer 3 alert per tick",
               "trust": "Mean trust score across all sensors"}[metric]
        tools = f'<div class="segs"><span class="seg-group dark">{metrics}</span><span class="seg-group">{ranges}</span></div>'
        return card("Network trend", f"{e(sub)} · dashed: 24 h average", chart + f'<div class="minis">{mini}</div>',
                    tools, cls="trend", attrs=' id="trend"')

    def gauge_card(latest):
        counts = Counter(d.get("state") for d in latest)
        total = len(latest)
        frac = counts.get("trusted", 0) / total if total else 0
        tone, text = (("critical", "Quarantine active") if counts.get("quarantined")
                      else ("watch", "Under watch") if counts.get("suspicious") else ("ok", "Healthy"))
        awaiting = sum(1 for d in latest if d.get("state") == "quarantined" and d.get("cause") == "provenance")
        tiles = [(counts.get("suspicious", 0), "Suspicious", "/sensors?state=suspicious"),
                 (counts.get("quarantined", 0), "Quarantined", "/sensors?state=quarantined"),
                 (awaiting, "Await analyst", "/release")]
        mini = "".join(f'<a class="mini center" href="{h}"><b>{v}</b><small>{e(lbl)}</small></a>' for v, lbl, h in tiles)
        body = (f'{gauge(frac, "share of sensors trusted")}<div class="gauge-value"><b>{frac * 100:.0f}%</b>'
                f'<small>{counts.get("trusted", 0)} of {total} sensors trusted</small></div><div class="minis three">{mini}</div>')
        return card("Network integrity", "Trusted sensors at the last tick", body,
                    f'<span class="state-pill {tone}"><i></i>{text}</span>', cls="gauge-card")

    def kpi_row(latest, series, chain):
        day = DAY
        last, prev, tail = series[-day:], series[-2 * day:-day], series[-4 * day:]
        trusted_now = sum(1 for d in latest if d.get("state") == "trusted")
        trusted_before = series[-day - 1]["trusted"] if len(series) > day else None
        alerts = sum(r["alerted"] or 0 for r in last)
        alerts_prev = sum(r["alerted"] or 0 for r in prev) if prev else None
        fails = sum(r["l1_failures"] or 0 for r in last)
        fails_prev = sum(r["l1_failures"] or 0 for r in prev) if prev else None
        changes = sum(r["changes"] or 0 for r in last)
        tiles = [
            ("shield", "green", f"{trusted_now}", "Sensors trusted", f"of {len(latest)} · vs 24 h before",
             delta_chip(trusted_now, trusted_before), [r["trusted"] for r in tail], "/sensors?state=trusted"),
            ("activity", "orange", f"{alerts:,}", "Layer 3 alerts", f"last 24 h · {changes} state changes",
             delta_chip(alerts, alerts_prev, invert=True), [r["alerted"] for r in tail], "/suspicious"),
            ("provenance", "blue", f"{fails:,}", "Layer 1 failures", "last 24 h · signature, replay, time",
             delta_chip(fails, fails_prev, invert=True), [r["l1_failures"] for r in tail], "/provenance"),
            ("link", "gold", compact(chain.count), "Audit entries", f"chain {chain.label.lower()}",
             f'<span class="delta {"up" if chain.healthy else "down"}">{"✓ intact" if chain.healthy else "✕ check"}</span>',
             [r["sensors"] for r in tail], "/audit"),
        ]
        return '<div class="row four">' + "".join(
            f'<a class="kpi {tone}" href="{href}"><div class="kpi-top"><span class="kpi-ico">{icon(ic, 15)}</span>{chip}</div>'
            f'<b>{value}</b><span class="kpi-label">{e(label)}</span><small>{e(sub)}</small>{kpi_spark(spark, tone)}</a>'
            for ic, tone, value, label, sub, chip, spark, href in tiles) + "</div>"

    def action_row(latest, series, chain):
        held = sum(1 for d in latest if d.get("state") != "trusted")
        awaiting = sum(1 for d in latest if d.get("state") == "quarantined" and d.get("cause") == "provenance")
        alerts = sum(r["alerted"] or 0 for r in series[-DAY:])
        fails = sum(r["l1_failures"] or 0 for r in series[-DAY:])
        actions = [("suspicious", "orange", "Review suspicious sensors", f"{held} held · {alerts} alerts in 24 h", "/suspicious"),
                   ("release", "green", "Release queue", f"{awaiting} awaiting an analyst", "/release"),
                   ("map", "blue", "Open the sensor map", f"{len(latest)} blocks of 1.5 km", "/map"),
                   ("provenance", "red", "Provenance failures", f"{fails} in the last 24 h", "/provenance"),
                   ("link", "gold", "Verify the audit chain", f"{chain.count:,} entries · {chain.label}", "/audit"),
                   ("sensors", "teal", "Browse all sensors", "filter by state, cause or trust", "/sensors")]
        return '<div class="row three actions">' + "".join(
            f'<a class="action {tone}" href="{href}"><span class="action-ico">{icon(ic, 15)}</span>'
            f'<span><b>{e(title)}</b><small>{e(sub)}</small></span>{icon("arrow", 14)}</a>'
            for ic, tone, title, sub, href in actions) + "</div>"

    def variables_card():
        data = reader.alerts_by_variable()
        items = [(VARIABLE_LABELS.get(v, v), n, s) for v, (n, s) in data.items()]
        if not items:
            return card("Alerts by variable", "Layer 3 alerts over the whole log", '<p class="empty">No alerts yet.</p>')
        legend = "".join(f'<li><i style="background:{RING_COLOURS[i % len(RING_COLOURS)]}"></i><span>{e(lbl)}'
                         f'<small>{s} sensor{"s" if s != 1 else ""}</small></span><b>{n:,}</b></li>'
                         for i, (lbl, n, s) in enumerate(items))
        return card("Alerts by variable", "Layer 3 alerts over the whole log",
                    rings([(lbl, n) for lbl, n, _ in items], "alerts") + f'<ul class="legend-list">{legend}</ul>',
                    round_link("/suspicious", "authentic but suspicious readings"))

    def funnel_card():
        f = reader.funnel()
        if not f["readings"]:
            return card("Evidence funnel", "From readings to action", '<p class="empty">No decisions yet.</p>')
        steps = [("Readings", f["readings"], "variables decided"), ("Layer 1 valid", f["valid"], "signature, sequence, time"),
                 ("Scored by Layer 3", f["scored"], "past the warm-up"), ("Alerted", f["alerted"], "p-value under alpha")]
        # Replaced values are not a subset of the alerts: a held sensor has all its variables imputed or withheld.
        foot = (f'<div class="minis two"><div class="mini"><span>Imputed or withheld</span><b>{f["replaced"]:,}</b>'
                '<small>values not released raw</small></div>'
                f'<div class="mini"><span>Raw values kept</span><b>{(1 - f["replaced"] / max(f["readings"], 1)) * 100:.2f}%</b>'
                '<small>released as signed</small></div></div>')
        return card("Evidence funnel", "How much evidence reaches each layer", funnel(steps) + foot)

    def watch_card():
        rows = reader.watchlist(6)
        current = {d["sensor_id"]: d for d in reader.latest()}
        if not rows:
            return card("Watchlist", "Sensors held at some tick", '<p class="empty">No sensor was ever held.</p>')
        top = max(r["held"] for r in rows) or 1
        items = "".join(
            f'<li><div class="watch-head">{sensor_link(r["sensor_id"])}{badge(current.get(r["sensor_id"], {}).get("state", "trusted"))}</div>'
            f'<div class="progress {"quarantined" if r["quarantined"] else "suspicious"}"><span style="width:{r["held"] / top * 100:.0f}%"></span></div>'
            f'<small>held {round(r["held"] / TICKS_PER_HOUR, 1):g} h · quarantined {round(r["quarantined"] / TICKS_PER_HOUR, 1):g} h · last {short_ts(r["last"])}</small></li>'
            for r in rows)
        return card("Watchlist", "Sensors held longest over the whole log", f'<ul class="watch">{items}</ul>',
                    round_link("/sensors", "all sensors"))

    def activity_card(latest_ts, limit=7):
        items = []
        for d in reader.decisions(where="json_extract(payload, '$.state') != json_extract(payload, '$.previous_state')",
                                  limit=limit):
            items.append((d["ts"], d.get("state"), d["sensor_id"],
                          f'{badge(d.get("previous_state"))}<span class="to">→</span>{badge(d.get("state"))}'))
        for x in reader.events(["provenance_event", *RELEASE_KINDS], limit=limit):
            verb = "rejected" if x.get("status") in PROVENANCE_FAILURES | {"unknown_sensor", "malformed"} else "noted"
            text = (f'Layer 1 {verb} {e(x.get("quantity"))}: {e(x.get("status"))}' if x["kind"] == "provenance_event"
                    else f'{e(x["kind"].replace("_", " "))} by {e(x.get("analyst", "")) or "—"}')
            items.append((x["ts"], "quarantined" if x["kind"] == "provenance_event" else "trusted", x.get("sensor_id"), text))
        items.sort(key=lambda i: str(i[0]), reverse=True)
        ics = {"trusted": "shield", "suspicious": "suspicious", "quarantined": "provenance"}
        lis = "".join(f'<li><span class="act-ico {e(st)}">{icon(ics.get(st, "activity"), 14)}</span>'
                      f'<div>{sensor_link(sid) if sid else ""}<div class="act-text">{text}</div></div>'
                      f'<time title="{short_ts(ts)} UTC">{e(ago(ts, latest_ts))}</time></li>'
                      for ts, st, sid, text in items[:limit])
        return card("Live activity", "State changes and analyst actions",
                    f'<ul class="activity">{lis}</ul>' if lis else '<p class="empty">Nothing happened yet.</p>',
                    '<span class="state-pill ok"><i></i>Live</span>')

    def week_card(series, selected_day=""):
        days = {}
        for r in series:
            x = days.setdefault(interval_day(r["ts"]).isoformat(), {"changes": 0, "alerts": 0, "held": 0, "q": 0})
            x["changes"] += r["changes"] or 0
            x["alerts"] += r["alerted"] or 0
            x["held"] = max(x["held"], (r["suspicious"] or 0) + (r["quarantined"] or 0))
            x["q"] = max(x["q"], r["quarantined"] or 0)
        recent = sorted(days)[-7:]
        if not recent:
            return ""
        pick = selected_day if selected_day in recent else recent[-1]
        pills = ""
        for d in recent:
            x = days[d]
            level = "quarantined" if x["q"] else "suspicious" if x["held"] else "trusted"
            dots = "".join(f'<i class="{level}"></i>' for _ in range(min(3, max(1, (x["changes"] + 1) // 2))))
            dt = date.fromisoformat(d)
            pills += (f'<a class="day {"on" if d == pick else ""}" href="?{e(urlencode({"day": d}))}#week">'
                      f'<small>{dt:%a}</small><b>{dt.day}</b><span class="dots">{dots}</span></a>')
        x = days[pick]
        facts = [("State changes", x["changes"]), ("Alerted decisions", x["alerts"]),
                 ("Most held at once", x["held"]), ("Most quarantined at once", x["q"])]
        rows = "".join(f"<li><span>{e(a)}</span><b>{b}</b></li>" for a, b in facts)
        return card("Last 7 days", f"{date.fromisoformat(pick):%A %d %B} · dots: worst state that day",
                    f'<div class="days">{pills}</div><ul class="facts">{rows}</ul>', attrs=' id="week"')

    def audit_card(chain):
        kinds = reader._memo("kinds", reader.kinds)
        head = reader._query("SELECT seq, ts, kind, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        anchor_text = {"ok": "matches", "unanchored": "no anchor file", "truncated": "entries deleted",
                       "anchor_mismatch": "does not match", "broken": "chain broken"}.get(chain.anchor, chain.anchor)
        facts = [("Hash chain", f'<span class="state-pill {"ok" if chain.ok else "critical"}"><i></i>{e(chain.label)}</span>'),
                 ("Head anchor", f'<span class="state-pill {"ok" if chain.healthy else "critical"}"><i></i>{e(anchor_text)}</span>')]
        if head:
            seq, ts, kind, digest = head[0]
            facts += [("Head entry", f'<span class="mono">#{seq:,} · {e(str(digest)[:12])}…</span>'),
                      ("Written", f"{e(kind.replace('_', ' '))} · {short_ts(ts)}")]
        top = max((n for _, n in kinds), default=1)
        bars = "".join(f'<li><span>{e(k.replace("_", " "))}</span><div class="progress kind"><span style="width:'
                       f'{max(2, n / top * 100):.0f}%"></span></div><b>{compact(n)}</b></li>' for k, n in kinds)
        rows = "".join(f"<li><span>{a}</span>{b}</li>" for a, b in facts)
        return card("Audit trail", "Hash-chained, append-only evidence",
                    f'<ul class="facts">{rows}</ul><ul class="kinds">{bars}</ul>', round_link("/audit", "open the audit log"))

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, range: str = "7d", metric: str = "held", day: str = ""):  # noqa: A002 - query name
        if not reader.exists():
            return missing()
        if {"state", "cause", "q", "sort"} & set(request.query_params):     # old overview filter links
            return RedirectResponse(f"/sensors?{request.url.query}#sensors", status_code=303)
        chain = reader.chain()
        latest = reader.latest()
        if not latest:
            return render("Overview", "/", '<p class="empty">No trust decisions yet.</p>', chain=chain)
        range = range if range in TREND_RANGES else "7d"  # noqa: A001
        metric = metric if metric in TREND_METRICS else "held"
        series = reader.network_series()
        body = (hero(latest, series)
                + f'<div class="row main">{trend_card(series, range, metric)}{gauge_card(latest)}</div>'
                + kpi_row(latest, series, chain)
                + action_row(latest, series, chain)
                + f'<div class="row three">{variables_card()}{funnel_card()}{watch_card()}</div>'
                + f'<div class="row three">{activity_card(max(d["ts"] for d in latest))}{week_card(series, day)}{audit_card(chain)}</div>')
        return render("Overview", "/", body, chain=chain)

    # ------------------------------------------------------------------------------------- sensors

    @app.get("/sensors", response_class=HTMLResponse)
    def sensors(state: str = "", cause: str = "", q: str = "", sort: str = "severity"):
        if not reader.exists():
            return missing()
        chain = reader.chain()
        latest = reader.latest()
        shown = [d for d in latest if (not state or d.get("state") == state) and (not cause or (d.get("cause") or "none") == cause)
                 and (not q or q.lower() in d["sensor_id"].lower())]
        keys = {"severity": lambda d: (rank(d.get("state")), d.get("trust_score", 0), d["sensor_id"]),
                "trust": lambda d: (d.get("trust_score", 0), d["sensor_id"]),
                "alerts": lambda d: (-d.get("alert_count_long", 0), -d.get("alert_count_short", 0), d["sensor_id"]),
                "sensor": lambda d: d["sensor_id"]}
        shown.sort(key=keys.get(sort, keys["severity"]))
        spark = reader.trust_history()
        rows = [[sensor_link(d["sensor_id"]), badge(d.get("state")), e(d.get("cause") or "—"), trust_bar(d.get("trust_score")),
                 sparkline(spark.get(d["sensor_id"], [])),
                 meter(d.get("alert_count_short", 0), limits.suspicious_alerts, limits.hours(limits.short_window)),
                 meter(d.get("alert_count_long", 0), limits.quarantine_alerts, limits.hours(limits.long_window)),
                 meter(d.get("provenance_failures_recent", 0), limits.provenance_quarantine_failures,
                       limits.hours(limits.provenance_window)),
                 short_ts(d["ts"])] for d in shown]
        filtered = state or cause or q or sort != "severity"
        form = (f'<form class="filters" method="get" action="/sensors#sensors">'
                f'<label>State<select name="state">{options(["", *STATES], state)}</select></label>'
                f'<label>Cause<select name="cause">{options(["", "provenance", "anomaly", "none"], cause)}</select></label>'
                f'<label>Sensor<input name="q" value="{e(q)}" placeholder="search id"></label>'
                f'<label>Sort<select name="sort">{options(list(SORTS), sort, SORTS)}</select></label>'
                '<button type="submit">Apply</button>'
                + ('<a class="clear" href="/sensors">clear</a>' if filtered else "") + "</form>")
        counts = Counter(d.get("state") for d in latest)
        chips_ = "".join(f'<a class="tag {s} {"on" if state == s else ""}" href="/sensors?state={s}#sensors">{badge(s)}<b>{counts.get(s, 0)}</b></a>'
                         for s in STATES)
        thresholds = (f'<p class="hint">A sensor turns suspicious at {limits.suspicious_alerts} alerted ticks in '
                      f'{limits.hours(limits.short_window)}; quarantine at {limits.quarantine_alerts} in '
                      f'{limits.hours(limits.long_window)}, or at {limits.provenance_quarantine_failures} Layer 1 failures in '
                      f'{limits.hours(limits.provenance_window)}.</p>')
        map_svg = grid_map(latest)
        grid = card("Sensor grid", "One cell per 1.5 km block · fainter = lower trust",
                    map_svg + '<div class="legend">' + "".join(f'<span><i class="block" style="background:var(--{s})"></i>{s}</span>'
                                                               for s in STATES)
                    + "<span>P provenance · A anomaly</span></div>",
                    round_link("/map", "open the interactive map"), cls="grid-card") if map_svg else ""
        table_card = card(f'Sensors <span class="muted">{len(shown)} of {len(latest)}</span>', "Latest decision per sensor, worst first",
                          form + thresholds + table(["sensor", "state", "cause", "trust", "trust, last 48",
                                                     f"alerts {limits.hours(limits.short_window)}",
                                                     f"alerts {limits.hours(limits.long_window)}",
                                                     f"L1 failures {limits.hours(limits.provenance_window)}",
                                                     "last decision"], rows, cls="sticky nowrap-cells"),
                          f'<div class="tags">{chips_}</div>',
                          attrs=' id="sensors"')
        body = (f'<div class="page-head"><div><h1>Sensors</h1><p>{len(latest)} sensors in the monitored grid</p></div></div>'
                f'<div class="row sensors-layout">{table_card}{grid}</div>')
        return render("Sensors", "/sensors", body, chain=chain)

    # ------------------------------------------------------------------------------------- sensor

    @app.get("/sensors/{sensor_id}", response_class=HTMLResponse)
    def sensor(sensor_id: str, range: str = "all", quantity: str | None = None):  # noqa: A002 - query name
        if not reader.exists():
            return missing()
        chain = reader.chain()
        history = list(reversed(reader.decisions(sensor_id)))
        if not history:
            raise HTTPException(404, "Unknown sensor")
        n = RANGES.get(range, None)
        window = history[-n:] if n else history
        last = history[-1]
        quantities = []
        for d in history:
            for v in d.get("evidence", ()):
                if v["quantity"] not in quantities:
                    quantities.append(v["quantity"])
        if quantity in quantities:                       # old links: ?quantity= puts it first
            quantities.insert(0, quantities.pop(quantities.index(quantity)))
        ts = [d["ts"] for d in window]
        xs = _times(ts)
        frame = Frame(min(xs), max(xs))
        charts = []
        for q in quantities:
            ev = [next((v for v in d.get("evidence", ()) if v["quantity"] == q), None) for d in window]
            get = lambda v, k: v.get(k) if v else None   # noqa: E731
            unit = next((v["unit"] for v in ev if v and v.get("unit")), "")
            markers = [(i, v["raw_value"], "var(--suspicious)", "circle",
                        f'{short_ts(ts[i])}: Layer 3 alert, p={v["p_value"]:.1e}' if v.get("p_value") is not None
                        else f'{short_ts(ts[i])}: Layer 3 alert, p=–') for i, v in enumerate(ev) if v and v.get("alert")]
            markers += [(i, v["raw_value"], "var(--quarantined)", "cross", f'{short_ts(ts[i])}: Layer 1 {v["provenance_status"]}')
                        for i, v in enumerate(ev) if v and v.get("provenance_status") not in ("valid", "missing")]
            bands = [(i, v["release"]) for i, v in enumerate(ev) if v and v.get("release") in ("imputed", "withheld")]
            charts.append(f'<div class="chart">' + line_chart(
                ts, [("raw", "var(--raw)", [get(v, "raw_value") for v in ev], False),
                     ("released", "var(--released)", [get(v, "released_value") for v in ev], True)],
                markers, unit, frame, bands, title=q) + "</div>")
        state_frame = Frame(frame.x0, frame.x1, height=140)
        evidence_rows = [[e(v.get("variable")), e(v.get("quantity")), e(v.get("provenance_status")),
                          e("" if v.get("raw_value") is None else f'{v["raw_value"]:.2f}'), e(v.get("unit") or ""),
                          e("–" if v.get("p_value") is None else f'{v["p_value"]:.1e}'),
                          '<b class="alert">alert</b>' if v.get("alert") else "",
                          e("" if v.get("released_value") is None else f'{v["released_value"]:.2f}'),
                          f'<span class="rel {e(v.get("release"))}">{e(v.get("release"))}</span>',
                          e(v.get("imputation_neighbors") or "")] for v in last.get("evidence", ())]
        why = (f'<section class="panel why"><div class="why-head">{badge(last.get("state"))}'
               f'<span class="muted">{e(last.get("cause") or "")}</span>{trust_bar(last.get("trust_score"))}'
               f'<span class="muted">as of {short_ts(last["ts"])} UTC</span></div>'
               f'<p class="explain">{e(last.get("explanation"))}</p><div class="meters">'
               f'<div><span class="label">Alerted ticks, {limits.hours(limits.short_window)}</span>'
               f'{meter(last.get("alert_count_short", 0), limits.suspicious_alerts, "suspicious")}</div>'
               f'<div><span class="label">Alerted ticks, {limits.hours(limits.long_window)}</span>'
               f'{meter(last.get("alert_count_long", 0), limits.quarantine_alerts, "quarantine")}</div>'
               f'<div><span class="label">Layer 1 failures, {limits.hours(limits.provenance_window)}</span>'
               f'{meter(last.get("provenance_failures_recent", 0), limits.provenance_quarantine_failures, "quarantine")}</div>'
               "</div>" + table(["variable", "quantity", "Layer 1", "raw", "unit", "p-value", "Layer 3", "released",
                                 "release", "neighbours"], evidence_rows, numeric=(3, 5, 7, 9))
               + (f'<p><a class="button" href="/release#{e(sensor_id)}">Review release</a></p>'
                  if last.get("state") == "quarantined" and last.get("cause") == "provenance" else "") + "</section>")
        rows = [[short_ts(d["ts"]), badge(d.get("state")), e(d.get("category")), e(", ".join(d.get("actions", ()))),
                 f'<span class="explain">{e(d.get("explanation"))}</span>'] for d in reversed(history[-200:])]
        on_map = (f' · <a href="/map#{quote(sensor_id, safe="")}">show on map</a>' if grid_cell(sensor_id) else "")
        body = (f'<p class="crumbs"><a href="/sensors">← all sensors</a>{on_map}</p>'
                f'<div class="title-row"><h2 class="mono">{e(sensor_id)}</h2>'
                f'{chips({"range": range}, "range", range if range in RANGES else "all", list(RANGES))}</div>'
                + why + "<h2>Signals</h2>" + legend() + "".join(charts)
                + "<h2>Trust state</h2>" + state_legend() + f'<div class="chart">{state_chart(window, state_frame)}</div>'
                + layer3_evidence(sensor_id)
                + "<h2>Decisions (latest 200)</h2>" + table(["time", "state", "category", "actions", "explanation"], rows))
        return render(sensor_id, "", body, chain=chain)

    # ------------------------------------------------------------------------------------- map

    @app.get("/map", response_class=HTMLResponse)
    def sensor_map():
        if not reader.exists():
            return missing()
        chain = reader.chain()
        latest = reader.latest()
        head = (f'<link rel="stylesheet" href="{asset("vendor/leaflet/leaflet.css")}">'
                f'<script src="{asset("vendor/leaflet/leaflet.js")}" defer></script>'
                f'<script src="{asset("map.js")}" defer></script>')
        filters = "".join(f'<label class="map-filter"><input type="checkbox" data-filter="{s}" checked>'
                          f'<i class="swatch {s}"></i>{label}<b data-count="{s}">0</b></label>'
                          for s, label in [*((s, s) for s in STATES), ("nodata", "no data")])
        fallback = grid_map(latest)
        basemap = ("Background map: © OpenStreetMap contributors, loaded by your browser from "
                   f'<span class="mono">{e(tiles.split("/{z}")[0])}</span>. Switch it off in the layer menu (top right).'
                   if tiles else "No background map (CIS_MAP_TILES=off): nothing is loaded from outside this server.")
        located = sensor_features(latest, network_ids)["properties"]
        total = located["network"] + located["outside_network"]
        body = (f'<div class="title-row"><h2>Sensor map</h2><span class="muted">{total} sensors '
                f'({located["network"]} in the monitored grid, {located["decided"]} with a Layer 4 decision) · '
                "hover for a quick look, click to pin</span></div>"
                '<div class="map-layout"><div class="map-wrap">'
                f'<div id="map" data-geo="/api/map" data-tiles="{e(tiles)}" data-attribution="{e(OSM_ATTRIBUTION if tiles else "")}"'
                ' role="application" aria-label="sensor map"></div>'
                '<div id="map-detail" class="map-detail" aria-live="polite"></div>'
                f'<noscript><div class="banner info">The interactive map needs JavaScript; this is the plain grid.</div>{fallback}</noscript>'
                "</div>"
                f'<aside class="panel map-side"><div class="map-filters">{filters}</div>'
                '<p id="map-scale" class="muted small"></p>'
                '<p class="muted small map-hint">Hover a block, a site or a list row for a quick look; click it to pin its full card on the map.</p>'
                '<p id="map-stations" class="muted small"></p>'
                '<div class="map-list-head"><h3>Sensors <span class="muted small">worst first</span></h3>'
                '<input id="map-search" type="search" placeholder="filter id" aria-label="filter sensors"></div>'
                '<ul id="map-list" class="map-list"></ul>'
                '<p id="map-unlocated" class="muted small"></p><p id="map-status" class="muted small"></p></aside></div>'
                f'<p class="note small">{basemap}</p>')
        return render("Map", "/map", body, refresh=0, chain=chain, head=head)

    @app.get("/api/map")
    def api_map():
        """GeoJSON: every monitored grid sensor's block (lon/lat) with its latest state, trust and counts
        (``state = "nodata"`` before Layer 4 has decided on it), plus decided sensors outside the grid."""
        return sensor_features(reader.latest() if reader.exists() else [], network_ids)

    @app.get("/api/stations")
    def api_stations():
        """Physical WegenerNet weather stations (reference layer), if ``stations.geojson`` is available."""
        geo = load_stations(stations_path)
        try:
            shown = str(stations_path.resolve().relative_to(ROOT))
        except ValueError:
            shown = stations_path.name                    # do not reveal paths outside the project
        if geo is None:
            return {"type": "FeatureCollection", "features": [], "properties": {"available": False, "path": shown}}
        return {**geo, "properties": {"available": True, "path": shown}}

    # ------------------------------------------------------------------------------------- lists

    def summary_chips(counter, link=None):
        if not counter:
            return ""
        return '<div class="summary">' + "".join(
            f'<span class="tag">{(link(k) if link else e(k))} <b>{n}</b></span>' for k, n in counter.most_common(12)) + "</div>"

    @app.get("/provenance", response_class=HTMLResponse)
    def provenance(sensor: str = "", status: str = ""):
        if not reader.exists():
            return missing()
        events = reader.events(["provenance_event"])
        statuses = sorted({x.get("status") or "" for x in events})
        shown = [x for x in events if (not sensor or sensor.lower() in (x.get("sensor_id") or "").lower())
                 and (not status or x.get("status") == status)]
        rows = [[e(x["ts"][:19]), sensor_link(x["sensor_id"]) if x["sensor_id"] else '<span class="muted">none</span>',
                 f'<strong>{e(x.get("status"))}</strong>', e(x.get("quantity")), e(x.get("timestamp")), e(x.get("sequence")),
                 e(x.get("value")), e(x.get("event_id"))] for x in shown]
        form = (f'<form class="filters" method="get"><label>Sensor<input name="sensor" value="{e(sensor)}" placeholder="search id">'
                f'</label><label>Status<select name="status">{options(["", *statuses], status)}</select></label>'
                '<button type="submit">Apply</button></form>')
        body = (page_head("Provenance failures", "Layer 1 rejected these messages (bad signature, replay, revoked key, out of "
                          "window, chain anomaly, unknown sensor, malformed) and noted gaps in a station's sequence. A rejected value is never "
                          "released; a gap is noted, not counted. One failure "
                          f"flags the sensor; {limits.provenance_quarantine_failures} within "
                          f"{limits.hours(limits.provenance_window)}, or one together with a Layer 3 alert, quarantine it.")
                + '<section class="card-x">'
                + summary_chips(Counter(x.get("status") for x in shown))
                + summary_chips(Counter(x.get("sensor_id") for x in shown if x.get("sensor_id")), sensor_link) + form
                + table(["checked at", "sensor", "status", "quantity", "message timestamp", "sequence", "value", "L1 event"], rows)
                + "</section>")
        return render("Provenance failures", "/provenance", body)

    @app.get("/suspicious", response_class=HTMLResponse)
    def suspicious(sensor: str = "", variable: str = ""):
        if not reader.exists():
            return missing()
        where, args = "json_extract(payload, '$.category') = 'authentic_but_suspicious'", []
        if sensor:
            where += " AND instr(lower(sensor_id), ?) > 0"
            args.append(sensor.lower())
        decisions = reader.decisions(where=where, args=args, limit=500)
        alerted = lambda d: [v["variable"] for v in d.get("evidence", ()) if v.get("alert")]  # noqa: E731
        if variable:
            decisions = [d for d in decisions if variable in alerted(d)]
        rows = [[short_ts(d["ts"]), sensor_link(d["sensor_id"]), e(", ".join(alerted(d))), badge(d.get("state")),
                 e(d.get("alert_count_short", 0)), e(d.get("alert_count_long", 0)), e(", ".join(d.get("actions", ())))]
                for d in decisions]
        form = (f'<form class="filters" method="get"><label>Sensor<input name="sensor" value="{e(sensor)}" placeholder="search id">'
                f'</label><label>Variable<select name="variable">'
                f'{options(["", "temperature_c", "relative_humidity_pct", "precip_mm_5min"], variable)}</select></label>'
                '<button type="submit">Apply</button></form>')
        body = (page_head("Authentic but suspicious", "Valid signature but Layer 3 alerted: possible physical spoofing or a "
                          "compromised node with valid keys.")
                + '<section class="card-x">'
                + summary_chips(Counter(d["sensor_id"] for d in decisions), sensor_link) + form
                + table(["time", "sensor", "alerted variables", "state", f"alerts / {limits.hours(limits.short_window)}",
                         f"alerts / {limits.hours(limits.long_window)}", "actions"], rows, numeric=(4, 5))
                + "</section>")
        return render("Authentic but suspicious", "/suspicious", body)

    # ------------------------------------------------------------------------------------- release

    def release_page(message=""):
        held = [d for d in reader.latest() if d.get("state") == "quarantined" and d.get("cause") == "provenance"]
        pending = reader.pending_releases()
        token_field = ('<label>Release token<input type="password" name="token" required autocomplete="off"></label>'
                       if release_token else "")
        cards = []
        for d in held:
            sid = d["sensor_id"]
            failures = reader.events(["provenance_event"], limit=50, sensor_id=sid)
            kinds = ", ".join(f"{k} ×{n}" for k, n in Counter(f.get("status") for f in failures).most_common())
            summary = (f'<p>{e(len(failures))} Layer 1 failure(s): {e(kinds)}; last at {short_ts(failures[0]["ts"])}.</p>'
                       if failures else '<p class="muted">No Layer 1 failure entries found.</p>')
            if sid in pending:
                form = ('<div class="banner info">Release requested; waiting for Layer 4\'s next tick to apply it.</div>')
            else:
                form = (f'<form method="post" action="/release" class="stack"><input type="hidden" name="sensor_id" value="{e(sid)}">'
                        '<label>Analyst name<input name="analyst" required maxlength="100" autocomplete="name"></label>'
                        '<label>Reason (what was checked)<textarea name="reason" required maxlength="1000"></textarea></label>'
                        f'{token_field}<button type="submit">Request release</button></form>')
            cards.append(f'<section class="panel release-card" id="{e(sid)}"><div class="why-head">{sensor_link(sid)}'
                         f'{badge(d.get("state"))}<span class="muted">since {short_ts(d["ts"])} UTC</span></div>'
                         f'<p class="explain">{e(d.get("explanation"))}</p>{summary}{form}</section>')
        if not cards:
            cards = ['<div class="banner ok">No sensor is waiting for an analyst release.</div>']
        history = [[e(x["ts"][:19]), e(x["kind"].replace("_", " ")), sensor_link(x["sensor_id"]) if x["sensor_id"] else "",
                    e(x.get("analyst", "")), e(x.get("reason", "")), e(x.get("previous_cause", "")),
                    e(x.get("request_seq", ""))] for x in reader.events(RELEASE_KINDS)]
        body = (page_head("Analyst release", "Sensors quarantined after repeated Layer 1 failures stay quarantined until an "
                          "analyst releases them. The request is written to the audit log and applied by Layer 4 at its next tick.")
                + message + f'<div class="release-grid">{"".join(cards)}</div>'
                + card("Release history", "Requests and how Layer 4 handled them",
                       table(["time", "entry", "sensor", "analyst", "reason", "previous cause", "request #"], history),
                       cls="spaced"))
        return render("Analyst release", "/release", body, refresh=0)

    @app.get("/release", response_class=HTMLResponse)
    def release_form(submitted: int = 0):
        if not reader.exists():
            return missing()
        done = ('<div class="banner ok">Release request recorded in the audit log. Layer 4 applies it at its next tick.</div>'
                if submitted else "")
        return release_page(done)

    @app.post("/release")
    async def release_submit(request: Request):
        if not reader.exists():
            return missing()
        form = {k: v[0].strip() for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        sensor_id, analyst, reason = form.get("sensor_id", ""), form.get("analyst", ""), form.get("reason", "")
        if release_token and not hmac.compare_digest(form.get("token", ""), release_token):
            return release_page('<div class="banner error">Wrong release token.</div>')
        held = {d["sensor_id"] for d in reader.latest() if d.get("state") == "quarantined" and d.get("cause") == "provenance"}
        if sensor_id not in held:
            return release_page('<div class="banner error">That sensor is not waiting for a release.</div>')
        if sensor_id in reader.pending_releases():
            return release_page('<div class="banner error">A release request for this sensor is already pending.</div>')
        if not analyst or not reason or len(analyst) > 100 or len(reason) > 1000:
            return release_page('<div class="banner error">Analyst name and reason are both required.</div>')
        with AuditLog(reader.path, anchor=reader.anchor, anchor_key=anchor_key) as log:
            log.append(datetime.now(timezone.utc).isoformat(), "analyst_release",
                       {"analyst": analyst, "reason": reason}, sensor_id=sensor_id)
        return RedirectResponse("/release?submitted=1", status_code=303)

    # ------------------------------------------------------------------------------------- audit

    @app.get("/audit", response_class=HTMLResponse)
    def audit(kind: str = ""):
        if not reader.exists():
            return missing()
        chain = reader.chain()
        kinds = reader.kinds()
        rows = [[e(s), e(t[:19]), e(k), sensor_link(sid) if sid else "", f'<span class="mono">{e(p[:16])}…</span>',
                 f'<span class="mono">{e(h[:16])}…</span>'] for s, t, k, sid, p, h in reader.entries(kind=kind or None)]
        anchor_text = {"ok": "matches the log head", "unanchored": "no anchor file (truncation cannot be detected)",
                       "truncated": "records more entries than the log holds", "broken": "not checked (chain broken)",
                       "anchor_mismatch": "does not match the log"}.get(chain.anchor, chain.anchor)
        facts = (f'<div class="cards"><div class="card {"trusted" if chain.ok else "quarantined"}"><div class="label">Hash chain</div>'
                 f'<div class="value">{e(chain.label if chain.ok else "broken")}</div><div class="muted">{e(chain.count)} entries verified</div></div>'
                 f'<div class="card {"trusted" if chain.anchor == "ok" else "suspicious" if chain.anchor == "unanchored" else "quarantined"}">'
                 f'<div class="label">Head anchor</div><div class="value">{e(chain.anchor.replace("_", " "))}</div>'
                 f'<div class="muted">{e(anchor_text)}</div></div></div>')
        form = (f'<form class="filters" method="get"><label>Kind<select name="kind">'
                f'{options(["", *[k for k, _ in kinds]], kind)}</select></label><button type="submit">Apply</button></form>')
        body = (page_head("Audit log", "Append-only: SQLite triggers reject updates and deletes, each hash covers the "
                          "previous hash and the entry, and the head anchor catches deletion of the newest entries.")
                + facts + card("Entries", "The latest 500, newest first",
                               summary_chips(Counter({k: n for k, n in kinds})) + form
                               + table(["seq", "time", "kind", "sensor", "previous hash", "hash"], rows, numeric=(0,))))
        return render("Audit log", "/audit", body, chain=chain)

    # ------------------------------------------------------------------------------------- json

    @app.get("/api/sensors")
    def api_sensors():
        return reader.latest() if reader.exists() else []

    @app.get("/api/sensors/{sensor_id}/decisions")
    def api_decisions(sensor_id: str, limit: int = 200):
        return reader.decisions(sensor_id, limit=max(1, min(limit, 5000))) if reader.exists() else []

    @app.get("/api/released")
    def api_released(after: int = 0, limit: int = 5000):
        """Downstream feed: only raw values of trusted sensors or imputed estimates; poll with ``after``.
        ``limit`` counts decisions (each yields up to one value per quantity)."""
        return reader.released(after, max(1, min(limit, 50000))) if reader.exists() else []

    @app.get("/api/chain")
    def api_chain():
        if not reader.exists():
            return JSONResponse({"error": "audit log not found"}, status_code=404)
        chain = reader.chain()
        return {"ok": chain.healthy, "chain_ok": chain.ok, "entries": chain.count, "first_bad_seq": chain.bad,
                "anchor": chain.anchor}

    @app.get("/api/state-version")
    def api_state_version():
        """Cheap change token for live pages: the last audit seq and the chain status."""
        if not reader.exists():
            return JSONResponse({"error": "audit log not found"}, status_code=404)
        return {"version": f"{reader.version()}:{reader.chain().label}"}

    return app


app = create_app(os.environ.get("CIS_AUDIT_DB", ROOT / "local/demo-audit-log.sqlite3"),
                 os.environ.get("CIS_RELEASE_TOKEN") or None)


def main(argv=None):
    import uvicorn
    parser = argparse.ArgumentParser(description="Layer 4 analyst dashboard")
    parser.add_argument("--db", default=os.environ.get("CIS_AUDIT_DB", str(ROOT / "local/demo-audit-log.sqlite3")))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    uvicorn.run(create_app(args.db, os.environ.get("CIS_RELEASE_TOKEN") or None), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
