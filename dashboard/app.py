"""Layer 4 analyst dashboard: FastAPI, server-rendered HTML/CSS and inline SVG charts.

    python -m dashboard.app --db local/demo-audit-log.sqlite3        # http://127.0.0.1:8000
    uvicorn dashboard.app:app                                     # path from CIS_AUDIT_DB

It reads the hash-chained Layer 4 audit log. Its only write is an analyst release request, appended as
an ``analyst_release`` entry that the Layer 4 engine applies at its next tick
(``ResponseEngine.sync_releases``). A release always needs a token: ``CIS_RELEASE_TOKEN``, or, when it is
not set, a random one generated at start and printed on the console. Release requests coming from another
web origin are refused, so a page open in the analyst's browser cannot submit the form (CSRF). Set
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
import secrets
import sqlite3
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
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
                         AND json_extract(payload, '$.status') IN ({failures})
                         AND instr(json_extract(payload, '$.findings'), 'duplicate_of_accepted_record') = 0
                         GROUP BY ts"""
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
RAIL_ICONS = {"Investigate": "search"}
SHORT_LABELS = {"/provenance": "Provenance", "/suspicious": "Suspicious", "/release": "Release", "/audit": "Audit"}
TREND_RANGES = {"24h": DAY, "48h": 2 * DAY, "7d": 7 * DAY, "all": None}
VARIABLE_LABELS = {"temperature_c": "Temperature", "relative_humidity_pct": "Humidity", "precip_mm_5min": "Precipitation"}


def icon(name, size=16):
    return (f'<svg class="ico" viewBox="0 0 24 24" width="{size}" height="{size}" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{_ICONS[name]}</svg>')


def _when(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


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


def card(title, sub, content, action="", cls="", attrs=""):
    """One console card: title + subtitle head, optional action (link/pill) on the right."""
    return (f'<section class="card-x {cls}"{attrs}><div class="card-head"><div><h2>{title}</h2>'
            f'<p>{sub}</p></div>{action}</div>{content}</section>')


def round_link(href, label):
    return f'<a class="round" href="{href}" aria-label="{e(label)}">{icon("arrow", 14)}</a>'


# ---------------------------------------------------------------------------------------------- app


def release_token_or_new(token=None):
    """The configured release token, else a random one printed on the console (releases always need one)."""
    if token:
        return token
    token = secrets.token_urlsafe(16)
    print(f"Dashboard release token (CIS_RELEASE_TOKEN not set): {token}", file=sys.stderr, flush=True)
    return token


def same_origin(request):
    """False when the browser says the request comes from another web origin (CSRF); True otherwise.

    Browsers send ``Origin`` on every cross-origin form POST and ``Sec-Fetch-Site`` on all requests;
    non-browser clients (curl, tests) send neither and are not affected."""
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    return origin is None or origin == f"{request.url.scheme}://{request.url.netloc}"


def create_app(db_path, release_token=None, anchor_key=None, policy=None, tiles=None, network=None, stations=None):
    """``release_token``: required for releases; None generates one (``release_token_or_new``).
    ``tiles``: basemap tile URL template for /map (default ``CIS_MAP_TILES``, else OpenStreetMap;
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
    release_token = release_token_or_new(release_token)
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

    def rail(active):
        """Main navigation: a floating icon rail on the left, each icon labelled underneath. A group of more than
        one page past the first opens a small flyout. id=side: live.js swaps it with fresh counts."""
        counts = nav_counts()

        def badge(n):
            return f'<b class="count">{n}</b>' if n else ""

        parts = []
        for gi, (name, items) in enumerate(NAV_GROUPS):
            if gi:
                parts.append('<hr class="rail-rule">')
            if gi and len(items) > 1:
                on = any(href == active for href, _, _ in items)
                links = "".join(
                    f'<a href="{href}" role="menuitem" class="{"active" if href == active else ""}"'
                    f'{" aria-current=page" if href == active else ""}>{icon(ic, 16)}<span>{e(label)}</span>{badge(counts.get(href))}</a>'
                    for href, label, ic in items)
                total = sum(counts.get(href, 0) for href, _, _ in items)
                parts.append(f'<div class="rail-fly"><button type="button" class="rail-item{" active" if on else ""}" '
                             f'aria-haspopup="menu"><span class="rail-ico">{icon(RAIL_ICONS.get(name, "search"), 21)}{badge(total)}</span>'
                             f'<span>{e(name)}</span></button><div class="flyout" role="menu" aria-label="{e(name)}">{links}</div></div>')
                continue
            for href, label, ic in items:
                parts.append(f'<a href="{href}" class="rail-item{" active" if href == active else ""}"'
                             f'{" aria-current=page" if href == active else ""} title="{e(label)}">'
                             f'<span class="rail-ico">{icon(ic, 21)}{badge(counts.get(href))}</span>'
                             f'<span>{e(SHORT_LABELS.get(href, label))}</span></a>')
        return (f'<nav class="rail" id="side" aria-label="main"><a class="rail-logo" href="/" aria-label="Ground Truth, overview">'
                f'{icon("shield", 22)}</a><div class="rail-items">{"".join(parts)}</div></nav>')

    def intro():
        """Full-screen intro loader, played once per browser session (static/intro.js; skipped without JS)."""
        word = "".join(f'<span style="--i:{i}">{e(c) if c != " " else "&nbsp;"}</span>' for i, c in enumerate("Ground Truth"))
        strips = "".join(f'<i style="--i:{i}"></i>' for i in range(5))
        return (f'<div class="intro" id="intro" aria-hidden="true"><div class="intro-strips">{strips}</div>'
                f'<div class="intro-mark">{icon("shield", 44)}</div>'
                f'<div class="intro-word">{word}</div>'
                '<div class="intro-foot"><span class="intro-cap">Feldbach network<br>sensor trust &amp; response</span>'
                '<span class="intro-count"><b id="intro-num">000</b><sup>%</sup></span></div>'
                '<div class="intro-line"><span id="intro-bar"></span></div></div>')

    def render(title, active, body, refresh=30, chain=None, head=""):
        chain = chain or reader.chain()
        live = (f'<span class="live"><button id="live-toggle" type="button" hidden>Live</button>'
                f'<span id="live-age"></span></span>' if refresh else "")
        meta = f'<noscript><meta http-equiv="refresh" content="{refresh}"></noscript>' if refresh else ""
        data = f' data-live data-version="{e(f"{reader.version()}:{chain.label}")}"' if refresh else ""
        search = (f'<form class="search" method="get" action="/sensors" role="search">{icon("search", 15)}'
                  '<input name="q" placeholder="Search sensors…" aria-label="search sensors"><kbd>/</kbd></form>')
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light">{meta}<title>{e(title)} · Ground Truth</title><link rel="stylesheet" href="{asset("style.css")}">
<script src="{asset("intro.js")}"></script><script src="{asset("live.js")}" defer></script><script src="{asset("motion.js")}" defer></script>{head}</head>
<body{data}>{intro()}<div class="frame">{rail(active)}<div class="content">
<header class="topbar"><a class="wordmark" href="/">Ground Truth<small>Feldbach · {nav_counts()["total"]} stations</small></a>
{search}<div class="status">{live}</div></header>
<main class="sheet">{chain_banner(chain)}{network_banner()}{body}</main>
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

    def global_hero(latest):
        """What the system does, in one band: headline over a dotted globe (Austria lit), three pillars."""
        n = len(latest)
        pillars = [("Signed at the source", "Every record carries an Ed25519 signature, a sequence number and a hash "
                    "chain, so forged, replayed or deleted readings are caught on arrival."),
                   ("Detected in minutes", f"A detector trained on three years of real data scores all {n} stations "
                    "every 5 minutes against their neighbours, their history and physics."),
                   ("Contained automatically", "A suspect station loses trust and is quarantined; its values are "
                    "replaced by trusted neighbours and every decision is logged.")]
        cols = "".join(f"<div><h3>{e(t)}</h3><p>{e(d)}</p></div>" for t, d in pillars)
        return ('<section class="global" aria-label="About the system">'
                '<span class="eyebrow"><i></i>In-situ sensing · Feldbach, Austria</span>'
                "<h1>Ground truth,<br>under attack</h1>"
                f"<p>{n} weather stations, verified end to end: who sent each reading, whether it is plausible, and "
                "whether the station can still be trusted.</p>"
                f'<div class="globe" aria-hidden="true"><img src="{asset("img/globe-dots.svg")}" alt="" decoding="async">'
                '<span class="globe-pin" style="left:51.13%;top:17.23%"></span></div>'
                f'<div class="pillars">{cols}</div></section>')

    def tile(title, action, content, cls=""):
        return f'<section class="tile {cls}"><div class="tile-head"><h2>{title}</h2>{action}</div>{content}</section>'

    def tile_link(href, text):
        return f'<a class="tile-link" href="{href}">{e(text)}<span aria-hidden="true">›</span></a>'

    def trust_tile(latest):
        counts = Counter(d.get("state") for d in latest)
        parts = [("trusted", "Trusted"), ("suspicious", "Suspicious"), ("quarantined", "Quarantined")]
        bar = "".join(f'<span class="seg-{s}" style="flex-grow:{counts.get(s, 0)}"></span>'
                      for s, _ in parts if counts.get(s, 0))
        stats = "".join(f'<a class="tile-stat" href="/sensors?state={s}"><b>{counts.get(s, 0):,}</b>'
                        f'<span><i class="sq {s}"></i>{lbl}</span></a>' for s, lbl in parts)
        return tile("Sensor trust", tile_link("/sensors", "All sensors"),
                    f'<div class="stackbar" role="img" aria-label="trust states at the last tick">{bar}</div>'
                    f'<div class="tile-stats">{stats}</div>')

    def lines_svg(values_a, values_b, first, last):
        """Small two-line chart (solid: alerts, dashed: Layer 1 failures) with the first and last time."""
        w, h, top, bottom = 220, 84, 6, 18
        hi = max([*values_a, *values_b, 1])
        def pts(vals):
            n = max(len(vals) - 1, 1)
            return " ".join(f"{i * w / n:.1f},{top + (1 - v / hi) * (h - top - bottom):.1f}" for i, v in enumerate(vals))
        end = values_a[-1] if values_a else 0
        ex, ey = w, top + (1 - end / hi) * (h - top - bottom)
        return (f'<svg class="mini-lines" viewBox="0 0 {w} {h}" preserveAspectRatio="none" aria-hidden="true">'
                f'<line x1="0" x2="{w}" y1="{top}" y2="{top}" class="ref"/><line x1="0" x2="{w}" y1="{h - bottom}" y2="{h - bottom}" class="base"/>'
                f'<polyline class="b" points="{pts(values_b)}"/><polyline class="a" points="{pts(values_a)}"/>'
                f'<circle cx="{ex:.1f}" cy="{ey:.1f}" r="3.2"/></svg>'
                f'<div class="mini-axis"><span>{e(first)}</span><span>{e(last)}</span></div>')

    def detection_tile(series):
        rows = series[-DAY:]
        alerts = sum(r["alerted"] or 0 for r in rows)
        fails = sum(r["l1_failures"] or 0 for r in rows)
        # hourly buckets so the small chart reads as a trend, not as 5-minute noise
        size = max(1, len(rows) // 24)
        buckets = [rows[i:i + size] for i in range(0, len(rows), size)]
        a = [sum(r["alerted"] or 0 for r in g) for g in buckets]
        b = [sum(r["l1_failures"] or 0 for r in g) for g in buckets]
        first = f"{_when(rows[0]['ts']):%d %b %H:%M}" if rows else ""
        last = f"{_when(rows[-1]['ts']):%d %b %H:%M}" if rows else ""
        body = (f'<div class="tile-split"><div class="tile-metrics">'
                f'<div><span><i class="sq accent"></i>Layer 3 alerts · 24 h</span><b>{alerts:,}</b></div>'
                f'<div><span><i class="sq grey"></i>Layer 1 rejections · 24 h</span><b>{fails:,}</b></div></div>'
                f'<div class="tile-chart">{lines_svg(a, b, first, last)}</div></div>')
        return tile("Detection", tile_link("/suspicious", "Investigate"), body)

    def integrity_tile(chain):
        f = reader.funnel()
        kept = 1 - f["replaced"] / max(f["readings"], 1)
        r, c = 30, 2 * math.pi * 30
        ring = (f'<svg class="donut" viewBox="0 0 80 80" aria-hidden="true"><circle cx="40" cy="40" r="{r}" class="track"/>'
                f'<circle cx="40" cy="40" r="{r}" class="value" stroke-dasharray="{kept * c:.1f} {c:.1f}"/></svg>')
        state = "verified" if chain.healthy else "check"
        body = (f'<div class="tile-split"><div class="tile-metrics">'
                f'<div><span>Raw values released</span><b>{kept * 100:.2f}%</b></div>'
                f'<div><span>Audit entries · chain {e(state)}</span><b>{chain.count:,}</b></div></div>{ring}</div>')
        return tile("Integrity", tile_link("/audit", "Audit log"), body)

    def evidence_chart(series, range_):
        """Stacked bars over time: Layer 3 alerts (green) on Layer 1 rejections (grey), at most 36 bars."""
        n = TREND_RANGES[range_]
        rows = series[-n:] if n else series
        if len(rows) < 2:
            return tile("Evidence over time", "", '<p class="empty">Not enough ticks yet.</p>', cls="wide")
        size = -(-len(rows) // 36)
        groups = [rows[i:i + size] for i in range(0, len(rows), size)]
        vals = [(sum(r["alerted"] or 0 for r in g), sum(r["l1_failures"] or 0 for r in g), g[0]["ts"], g[-1]["ts"]) for g in groups]
        top = _nice_max(max(a + b for a, b, _, _ in vals) or 1)
        w, h, left, bottom, pad = 1000, 230, 48, 26, 10
        slot = (w - left) / len(vals)
        bw = min(26, slot * 0.62)
        y = lambda v: pad + (1 - v / top) * (h - pad - bottom)                                  # noqa: E731
        parts = []
        for k in range(5):
            v = top * k / 4
            parts.append(f'<line class="g" x1="{left}" x2="{w}" y1="{y(v):.1f}" y2="{y(v):.1f}"/>'
                         f'<text x="{left - 10}" y="{y(v) + 4:.1f}" text-anchor="end">{compact(v) if v >= 1000 else f"{v:g}"}</text>')
        for i, (a, b, t0, t1) in enumerate(vals):
            x = left + i * slot + (slot - bw) / 2
            tip = f"{short_ts(t0)}–{short_ts(t1)[-5:]} UTC: {a} alerts, {b} Layer 1 rejections"
            parts.append(f'<g class="bar" style="--i:{i}"><title>{e(tip)}</title>'
                         f'<rect class="b" x="{x:.1f}" y="{y(b):.1f}" width="{bw:.1f}" height="{y(0) - y(b):.1f}" rx="2"/>'
                         f'<rect class="a" x="{x:.1f}" y="{y(a + b):.1f}" width="{bw:.1f}" height="{y(b) - y(a + b):.1f}" rx="2"/></g>')
        start, end = f"{_when(rows[0]['ts']):%d %b %H:%M}", f"{_when(rows[-1]['ts']):%d %b %H:%M}"
        parts.append(f'<text x="{left}" y="{h - 6}">{e(start)}</text>'
                     f'<text x="{w}" y="{h - 6}" text-anchor="end">{e(end)} UTC</text>')
        svg = f'<svg class="bars" viewBox="0 0 {w} {h}" role="img" aria-label="alerts and Layer 1 rejections over time">{"".join(parts)}</svg>'
        ranges = "".join(f'<a class="seg {"on" if r == range_ else ""}" href="?{e(urlencode({"range": r}))}#evidence">{e(r)}</a>'
                         for r in TREND_RANGES)
        minutes = size * TICK_MINUTES
        legend = ('<div class="chart-legend"><span><i class="sq accent"></i>Layer 3 alerts</span>'
                  f'<span><i class="sq grey"></i>Layer 1 rejections</span><span class="muted">one bar = {minutes} min</span></div>')
        return (f'<section class="chart-block" id="evidence"><div class="chart-top"><h2>Evidence over time</h2>'
                f'<span class="seg-group">{ranges}</span></div>{legend}{svg}</section>')

    def activity_rows(limit=12):
        items = []
        for d in reader.decisions(where="json_extract(payload, '$.state') != json_extract(payload, '$.previous_state')",
                                  limit=limit):
            items.append((d["ts"], d["sensor_id"], f'{badge(d.get("previous_state"))} → {badge(d.get("state"))}', "state change"))
        for x in reader.events(["provenance_event", *RELEASE_KINDS], limit=limit):
            if x["kind"] == "provenance_event":
                resend = "duplicate_of_accepted_record" in (x.get("findings") or ())
                verb = ("rejected" if x.get("status") in PROVENANCE_FAILURES | {"unknown_sensor", "malformed"}
                        and not resend else "noted")
                items.append((x["ts"], x.get("sensor_id"), f'Layer 1 {verb} {e(x.get("quantity"))}: {e(x.get("status"))}', "Layer 1"))
            else:
                items.append((x["ts"], x.get("sensor_id"), f'{e(x["kind"].replace("_", " "))} by {e(x.get("analyst", "")) or "—"}', "analyst"))
        items.sort(key=lambda i: str(i[0]), reverse=True)
        return [[short_ts(ts), sensor_link(sid) if sid else "—", e(src), text] for ts, sid, text, src in items[:limit]]

    def tabs_block(latest, tab):
        held = sorted((d for d in latest if d.get("state") != "trusted"),
                      key=lambda d: (rank(d.get("state")), d.get("trust_score", 0), d["sensor_id"]))
        attention = [[sensor_link(d["sensor_id"]), badge(d.get("state")), e(d.get("cause") or "—"), trust_bar(d.get("trust_score")),
                      f'{d.get("alert_count_long", 0)}', f'{d.get("provenance_failures_recent", 0)}', short_ts(d["ts"])] for d in held]
        watch = [[sensor_link(r["sensor_id"]), f'{round(r["held"] / TICKS_PER_HOUR, 1):g} h',
                  f'{round(r["quarantined"] / TICKS_PER_HOUR, 1):g} h', short_ts(r["last"])] for r in reader.watchlist(8)]
        panels = [
            ("attention", f"Needs attention <b>{len(held)}</b>",
             table(["sensor", "state", "cause", "trust", f"alerts {limits.hours(limits.long_window)}",
                    f"L1 failures {limits.hours(limits.provenance_window)}", "last decision"], attention)
             if attention else '<p class="empty">Every sensor is trusted at the last tick.</p>'),
            ("activity", "Recent activity", table(["time (UTC)", "sensor", "source", "event"], activity_rows())),
            ("watchlist", "Held longest", table(["sensor", "held", "quarantined", "last held"], watch)
             if watch else '<p class="empty">No sensor was ever held.</p>'),
        ]
        tab = tab if tab in {k for k, _, _ in panels} else "attention"
        heads = "".join(f'<a class="tab {"on" if k == tab else ""}" href="?{e(urlencode({"tab": k}))}#tabs" data-tab="{k}"'
                        f' role="tab" aria-selected="{"true" if k == tab else "false"}">{lbl}</a>' for k, lbl, _ in panels)
        bodies = "".join(f'<div class="tab-panel" data-panel="{k}" role="tabpanel"{"" if k == tab else " hidden"}>{html}</div>'
                         for k, _, html in panels)
        return f'<section class="tabs-block" id="tabs"><nav class="tabs" role="tablist">{heads}</nav>{bodies}</section>'

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request, range: str = "48h", tab: str = "attention"):  # noqa: A002 - query name
        if not reader.exists():
            return missing()
        if {"state", "cause", "q", "sort"} & set(request.query_params):     # old overview filter links
            return RedirectResponse(f"/sensors?{request.url.query}#sensors", status_code=303)
        chain = reader.chain()
        latest = reader.latest()
        if not latest:
            return render("Overview", "/", '<p class="empty">No trust decisions yet.</p>', chain=chain)
        range = range if range in TREND_RANGES else "48h"  # noqa: A001
        series = reader.network_series()
        last = max(d["ts"] for d in latest)
        head = (f'<div class="dash-head"><div><h2>Network overview</h2><p>Last decision {short_ts(last)} UTC</p></div>'
                f'<a class="btn ghost" href="/map">{icon("map", 15)}Sensor map</a></div>')
        body = (global_hero(latest) + head
                + f'<div class="tiles">{trust_tile(latest)}{detection_tile(series)}{integrity_tile(chain)}</div>'
                + evidence_chart(series, range) + tabs_block(latest, tab))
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

    def atlas(stations, decided):
        """Map intro: a dotted world that zooms into Austria (static/motion.js), then pins drop on the
        WegenerNet Feldbach region and on Vienna (GeoSphere Austria, the network check's reference).
        Without JavaScript it shows the zoomed-in view with both pins. Positions are equirectangular:
        world map lon -180..180, lat 83..-57; the inset window lon 0.45..26.15, lat 52.6..42.6."""
        pin = ('<svg class="pin-svg" viewBox="0 0 28 36" aria-hidden="true"><path d="M14 35s11-11.6 11-20.5C25 7.6 '
               '20.1 3 14 3S3 7.6 3 14.5C3 23.4 14 35 14 35z"/><circle cx="14" cy="14.5" r="5"/></svg>')
        world = lambda lon, lat: f"left:{(lon + 180) / 360 * 100:.2f}%;top:{(83 - lat) / 140 * 100:.2f}%"      # noqa: E731
        inset = lambda lon, lat: f"left:{(lon - 0.45) / 25.7 * 100:.2f}%;top:{(52.6 - lat) / 10 * 100:.2f}%"  # noqa: E731
        facts = [(f"{stations}", "stations"), ("1.5 km", "per block"), ("5 min", "per decision"), (f"{decided}", "decided now")]
        facts_html = "".join(f"<li><b>{e(v)}</b><span>{e(lbl)}</span></li>" for v, lbl in facts)
        return (
            '<section class="atlas card-x" id="atlas"><div class="atlas-copy">'
            '<span class="eyebrow"><i></i>Where the sensors are</span>'
            "<h2>From the world to Feldbach, Austria</h2>"
            f"<p>The monitored network is the WegenerNet grid in south-east Styria: {stations} stations, one every 1.5 km, "
            "each decided every 5 minutes. Independent GeoSphere Austria stations are the reference for the network-wide "
            "check.</p>"
            f'<ul class="atlas-facts">{facts_html}</ul>'
            f'<div class="atlas-actions"><a class="btn dark" href="#map" data-fly>{icon("map", 15)}Fly to the network</a>'
            '<button type="button" class="btn ghost" data-replay>Replay</button></div></div>'
            '<div class="atlas-stage" data-atlas role="img" aria-label="World map zooming into Austria; pins on the '
            'Feldbach region and on Vienna">'
            f'<div class="atlas-world"><img src="{asset("img/world-dots.svg")}" alt="" decoding="async">'
            f'<span class="atlas-ping" style="{world(13.3, 47.6)}"></span></div>'
            f'<div class="atlas-inset"><img src="{asset("img/europe-dots.svg")}" alt="" decoding="async">'
            f'<span class="atlas-pin main" style="{inset(15.9, 46.95)}">{pin}<span class="atlas-label">Feldbach region'
            f'<small>{stations} stations · WegenerNet</small></span></span>'
            f'<span class="atlas-pin ref" style="{inset(16.37, 48.21)}">{pin}<span class="atlas-label up">Vienna'
            '<small>GeoSphere Austria · reference</small></span></span>'
            '<span class="atlas-country">AUSTRIA</span></div></div></section>')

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
        located = sensor_features(latest, network_ids)["properties"]
        total = located["network"] + located["outside_network"]
        body = (atlas(located["network"], located["decided"])
                + f'<div class="title-row"><h2>Sensor map</h2><span class="muted">{total} sensors '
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
                '<p id="map-unlocated" class="muted small"></p><p id="map-status" class="muted small"></p></aside></div>')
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
        token_field = '<label>Release token<input type="password" name="token" required autocomplete="off"></label>'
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
        if not same_origin(request):
            return HTMLResponse('<p>Cross-site release request refused.</p>', status_code=403)
        if not hmac.compare_digest(form.get("token", "").encode(), release_token.encode()):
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
        # plain-language status for the two integrity checks: (value shown, one-line explanation)
        complete = {"ok": ("Complete", "No recent entries have been removed"),
                    "unanchored": ("Not confirmed", "No checkpoint saved, so removed entries cannot be detected"),
                    "truncated": ("Entries missing", "Recent entries were deleted after they were written"),
                    "anchor_mismatch": ("Mismatch", "The record does not match its saved checkpoint"),
                    "broken": ("Not checked", "Skipped because the integrity check failed")}
        done, done_note = complete.get(chain.anchor, (chain.anchor, ""))
        intact = ("Intact", f"All {chain.count:,} entries are unchanged") if chain.ok else \
                 ("Tampered", f"Entry #{chain.bad} was altered after it was written")
        facts = (f'<div class="cards"><div class="card {"trusted" if chain.ok else "quarantined"}"><div class="label">Record integrity</div>'
                 f'<div class="value">{e(intact[0])}</div><div class="muted">{e(intact[1])}</div></div>'
                 f'<div class="card {"trusted" if chain.anchor == "ok" else "suspicious" if chain.anchor == "unanchored" else "quarantined"}">'
                 f'<div class="label">Completeness</div><div class="value">{e(done)}</div>'
                 f'<div class="muted">{e(done_note)}</div></div></div>')
        form = (f'<form class="filters" method="get"><label>Kind<select name="kind">'
                f'{options(["", *[k for k, _ in kinds]], kind)}</select></label><button type="submit">Apply</button></form>')
        body = (page_head("Audit log", "A tamper-evident record of every decision. Entries can be added but never edited or "
                          "deleted. Each one carries a fingerprint (hash) linked to the entry before it, so any change "
                          "to the past breaks the chain, and a saved checkpoint shows if recent entries are removed.")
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


def __getattr__(name):
    """``app`` for ``uvicorn dashboard.app:app``, built on first use (so importing the module prints no token)."""
    if name == "app":
        globals()["app"] = create_app(os.environ.get("CIS_AUDIT_DB", ROOT / "local/demo-audit-log.sqlite3"),
                                      os.environ.get("CIS_RELEASE_TOKEN") or None)
        return globals()["app"]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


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
