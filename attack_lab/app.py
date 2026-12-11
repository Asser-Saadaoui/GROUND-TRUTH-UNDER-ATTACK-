"""Attack lab console: a separate web page, beside the HawkEye dashboard, to launch attacks into a running
``scripts.attack_lab`` and watch which layer catches them.

    python -m scripts.attack_lab                    # starts the runner and this console on :8001
    python -m attack_lab.app --db local/attack-lab.sqlite3 --port 8001      # the console alone

The console only reads the audit log (read-only) and appends commands to the lab's queue file
(``attacks.live_lab``). The analyst dashboard is untouched; point it at the same audit log to see the
effects there (``python -m dashboard.app --db local/attack-lab.sqlite3``).
"""
from __future__ import annotations

import argparse
import json
import sqlite3
from datetime import datetime
from html import escape
from pathlib import Path
from urllib.parse import parse_qs, quote, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from attacks.live_lab import ATTACKS, DURATIONS, VARIABLES, append_command, make_command, queue_path, read_commands

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
L3_NAMES = {"T": "temperature_c", "RH": "relative_humidity_pct", "Precip": "precip_mm_5min"}
PRETTY = {"temperature_c": "temperature", "relative_humidity_pct": "humidity", "precip_mm_5min": "precipitation"}
FAILURES = frozenset({"bad_signature", "revoked_key", "replay", "out_of_window", "chain_anomaly"})
GRACE_S = 3600                                  # a detection up to 1 h after the attack ended still counts


def e(value):
    return escape("" if value is None else str(value), quote=True)


def when(ts):
    return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))


def hhmm(ts):
    return e(str(ts)[11:16]) if ts else "–"


def load_stations(path=ROOT / "config/stations.csv"):
    try:
        return [line.split(",", 1)[0] for line in Path(path).read_text().splitlines()[1:] if line.strip()]
    except OSError:
        return []


def same_origin(request):
    if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        return False
    origin = request.headers.get("origin")
    return origin is None or origin == f"{request.url.scheme}://{request.url.netloc}"


class Log:
    """Read-only queries on the audit log."""

    def __init__(self, path):
        self.path = Path(path)

    def exists(self):
        return self.path.exists()

    def query(self, sql, args=()):
        with sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, timeout=10) as db:
            return db.execute(sql, args).fetchall()

    def entries(self, kinds, limit=200, since=0):
        marks = ",".join("?" * len(kinds))
        rows = self.query(f"SELECT seq, ts, kind, sensor_id, payload FROM audit_log WHERE kind IN ({marks}) "
                          f"AND seq > ? ORDER BY seq DESC LIMIT {int(limit)}", (*kinds, since))
        return [{**json.loads(p), "seq": s, "ts": t, "entry": k, "sensor_id": sid} for s, t, k, sid, p in rows]

    def head(self):
        row = self.query("SELECT MAX(seq), MAX(ts) FROM audit_log")[0]
        return (row[0] or 0), row[1]


def attack_rows(log, queue):
    """Every attack the lab ran or has queued, newest first, with what caught it and how fast."""
    started = log.entries(["attack_started"])
    ended = {x.get("id"): x for x in log.entries(["attack_ended"], limit=400)}
    _, clock = log.head()
    clock = when(clock) if clock else None
    out = []
    known = {x.get("id") for x in started}
    for cmd in reversed(read_commands(queue)):
        if cmd.get("action") == "launch" and cmd.get("id") not in known:
            out.append({**cmd, "status": "queued"})
    for x in started:
        sid, end = x["sensor_id"], ended.get(x.get("id"))
        t0 = when(x["ts"])
        hit = None
        for ts, kind, payload in log.query(
                "SELECT ts, kind, payload FROM audit_log WHERE kind IN ('layer3_alert', 'provenance_event') "
                "AND sensor_id = ? AND seq > ? ORDER BY seq LIMIT 400", (sid, x["seq"])):
            if end is not None and (when(ts) - when(end["ts"])).total_seconds() > GRACE_S:
                break
            p = json.loads(payload)
            if kind == "layer3_alert" and p.get("variable") == L3_NAMES.get(x.get("variable")):
                hit = (ts, "Layer 3", "detector alert")
            elif kind == "provenance_event" and p.get("status") in FAILURES:
                hit = (ts, "Layer 1", p.get("status"))
            if hit:
                break
        flagged = log.query(
            "SELECT ts, json_extract(payload, '$.state') FROM audit_log WHERE kind = 'trust_decision' "
            "AND sensor_id = ? AND seq > ? AND json_extract(payload, '$.state') != 'trusted' ORDER BY seq LIMIT 1",
            (sid, x["seq"]))
        now = log.query("SELECT json_extract(payload, '$.state') FROM audit_log WHERE kind = 'trust_decision' "
                        "AND sensor_id = ? ORDER BY seq DESC LIMIT 1", (sid,))
        out.append({**x, "station": sid, "status": "ended" if end else "active", "end": end, "hit": hit,
                    "latency": (when(hit[0]) - t0).total_seconds() / 60 if hit else None,
                    "flagged": flagged[0] if flagged else None, "now": now[0][0] if now else None,
                    "missed": bool(end and not hit and clock and (clock - when(end["ts"])).total_seconds() > GRACE_S)})
    return out


def feed(log, limit=40):
    """The latest lab-relevant events: attacks, Layer 3 alerts, Layer 1 failures, Layer 4 state changes."""
    head, _ = log.head()
    since = max(0, head - 20000)
    items = log.entries(["attack_started", "attack_ended", "layer3_alert", "provenance_event"], limit=limit, since=since)
    changes = log.query(
        "SELECT seq, ts, sensor_id, json_extract(payload, '$.previous_state'), json_extract(payload, '$.state'), "
        "json_extract(payload, '$.cause') FROM audit_log WHERE kind = 'trust_decision' AND seq > ? "
        "AND json_extract(payload, '$.previous_state') != json_extract(payload, '$.state') ORDER BY seq DESC LIMIT ?",
        (since, limit))
    items += [{"seq": s, "ts": t, "entry": "state_change", "sensor_id": sid, "from": a, "to": b, "cause": c}
              for s, t, sid, a, b, c in changes]
    return sorted(items, key=lambda x: -x["seq"])[:limit]


def create_app(db_path, dashboard_url="http://127.0.0.1:8000"):
    log = Log(db_path)
    queue = queue_path(db_path)
    stations = load_stations()
    dashboard_url = dashboard_url.rstrip("/")
    app = FastAPI(title="HawkEye attack lab", docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def station(sid):
        return (f'<a class="mono" href="{e(dashboard_url)}/sensors/{quote(sid, safe="")}" target="hawkeye">{e(sid)}</a>'
                if dashboard_url else f'<span class="mono">{e(sid)}</span>')

    def badge(state):
        return f'<span class="badge {e(state)}">{e(state)}</span>' if state else ""

    def outcome(a):
        if a["status"] == "queued":
            return '<span class="muted">starts at the next interval</span>'
        if a["hit"]:
            lat = a["latency"]
            return (f'<span class="badge trusted">caught</span> <b>{e(a["hit"][1])}</b> '
                    f'<span class="muted">{e(a["hit"][2])}, {"at once" if lat < 5 else f"after {lat:.0f} min"}</span>')
        if a.get("missed"):
            return '<span class="badge quarantined">missed</span>'
        return '<span class="badge suspicious">watching…</span>'

    def live_fragment():
        if not log.exists():
            return '<p class="empty">Waiting for the lab to write its audit log…</p>'
        attacks = attack_rows(log, queue)
        done = [a for a in attacks if a["status"] != "queued"]
        caught = sorted(a["latency"] for a in done if a["hit"])
        stats = (("Launched", len(attacks), "ink"), ("Active", sum(a["status"] == "active" for a in attacks), "amber"),
                 ("Caught", len(caught), "green"), ("Missed", sum(bool(a.get("missed")) for a in done), "red"),
                 ("Median time to catch", f"{caught[len(caught) // 2]:.0f} min" if caught else "–", "ink"))
        tiles = "".join(f'<div class="stat {tone}"><span>{label}</span><b>{e(v)}</b></div>' for label, v, tone in stats)
        rows = []
        for a in attacks:
            name, unit = VARIABLES.get(a.get("variable"), ("", a.get("variable"), "", 0))[1:3]
            kind = a.get("attack")
            size = "" if kind in ("freeze", "replay") else f' {float(a.get("magnitude") or 0):+g} {unit}'
            status = a["status"] if a["status"] != "ended" else f'ended · {a["end"].get("reason", "")}'
            stop = (f'<form method="post" action="/attacks"><input type="hidden" name="action" value="stop">'
                    f'<input type="hidden" name="id" value="{e(a.get("id"))}"><button class="ghost small">Stop</button></form>'
                    if a["status"] == "active" else "")
            flagged = (f'{badge(a["flagged"][1])} <span class="muted">{hhmm(a["flagged"][0])}</span>'
                       if a.get("flagged") else '<span class="muted">–</span>')
            rows.append(f'<tr class="{a["status"]}"><td class="mono">{e(a.get("id"))}</td><td>{station(a["station"])}</td>'
                        f'<td><b>{e(ATTACKS.get(kind, (kind,))[0])}</b>{e(size)}<br><span class="muted">{e(name)} · '
                        f'{e(a.get("minutes"))} min</span></td><td>{hhmm(a.get("ts"))}</td><td>{e(status)}</td>'
                        f'<td>{outcome(a)}</td><td>{flagged}</td><td>{badge(a.get("now"))}</td><td>{stop}</td></tr>')
        table = ('<table><thead><tr><th>id</th><th>station</th><th>attack</th><th>start</th><th>status</th>'
                 '<th>caught?</th><th>Layer 4 flagged</th><th>state now</th><th></th></tr></thead><tbody>'
                 + "".join(rows) + '</tbody></table>') if rows else '<p class="empty">No attacks yet. Launch one above.</p>'
        events = []
        for x in feed(log):
            sid = x.get("sensor_id")
            if x["entry"] == "attack_started":
                text, cls = f'attack <b>{e(x.get("id"))}</b> started: {e(x.get("description"))}', "red"
            elif x["entry"] == "attack_ended":
                text, cls = f'attack <b>{e(x.get("id"))}</b> ended ({e(x.get("reason"))})', "ink"
            elif x["entry"] == "layer3_alert":
                p = x.get("p_value")
                text, cls = (f'Layer 3 alert on {e(PRETTY.get(x.get("variable"), x.get("variable")))}'
                             f'{f" (p = {p:.1e})" if isinstance(p, (int, float)) else ""}'), "amber"
            elif x["entry"] == "provenance_event":
                text, cls = f'Layer 1: {e(x.get("status"))}', "red" if x.get("status") in FAILURES else "ink"
            else:
                text, cls = (f'Layer 4: {badge(x["from"])} → {badge(x["to"])}'
                             f'{f" <span class=muted>({e(x.get("cause"))})</span>" if x.get("cause") else ""}'), "green"
            events.append(f'<li class="{cls}"><time>{hhmm(x["ts"])}</time><span>{station(sid) if sid else ""}</span>'
                          f'<span>{text}</span></li>')
        _, clock = log.head()
        return (f'<div class="clock">Simulated time <b>{e(str(clock)[:16].replace("T", " "))} UTC</b></div>'
                f'<div class="stats">{tiles}</div><div class="cols"><section class="card"><div class="card-head">'
                '<h2>Attacks</h2><form method="post" action="/attacks"><input type="hidden" name="action" '
                'value="stop_all"><button class="ghost small">Stop all</button></form></div>'
                '<p class="hint">Caught = a Layer 3 alert on the attacked variable or a Layer 1 failure, up to 1 h after '
                f'the attack ended.</p>{table}</section><section class="card"><h2>Live events</h2>'
                f'<ol class="feed">{"".join(events) or "<li class=empty>Nothing yet.</li>"}</ol></section></div>')

    def page(message=""):
        running = queue.exists()
        notice = log.entries(["demo_notice"], limit=1) if log.exists() else []
        if not running:
            banner = (f'<div class="banner error">No lab is running on this audit log. Start one: <span class="mono">'
                      f'python -m scripts.attack_lab --out {e(db_path)}</span></div>')
        elif notice:
            banner = f'<div class="banner info"><b>Running:</b> {e(notice[0].get("data"))}</div>'
        else:
            banner = '<div class="banner info">Starting…</div>'
        off = "" if running else " disabled"
        attack_items = [(k, f"{label} ({'before signing' if where == 'source' else 'in transit'})")
                        for k, (label, where, _) in ATTACKS.items()]
        options = lambda items: "".join(f'<option value="{e(v)}">{e(t)}</option>' for v, t in items)  # noqa: E731
        form = ('<form method="post" action="/attacks" class="launch"><input type="hidden" name="action" value="launch">'
                f'<label>Station<select name="station">{options([("random", "Random station")] + [(s, s) for s in stations])}'
                f'</select></label><label>Attack<select name="attack">'
                f'{options(attack_items)}'
                f'</select></label><label>Variable<select name="variable">'
                f'{options((k, f"{v[1]} ({v[2]}, e.g. {v[3]:g})") for k, v in VARIABLES.items())}</select></label>'
                '<label>Magnitude<input name="magnitude" type="number" step="any" placeholder="default"></label>'
                f'<label>Duration<select name="minutes">'
                + "".join(f'<option value="{m}"{" selected" if m == 60 else ""}>{m} min</option>' for m in DURATIONS)
                + f'</select></label><button type="submit"{off}>Launch attack</button></form>'
                '<details><summary>What each attack does</summary><ul>'
                + "".join(f'<li><b>{e(label)}</b>: {e(text)}</li>' for label, _, text in ATTACKS.values())
                + '</ul></details>')
        link = (f'<a class="ghost" href="{e(dashboard_url)}" target="hawkeye">Open HawkEye dashboard ↗</a>'
                if dashboard_url else "")
        return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Attack lab · HawkEye</title><link rel="stylesheet" href="/static/lab.css">
<script src="/static/lab.js" defer></script></head>
<body><header><div class="brand"><span class="mark">◆</span><div><h1>Attack lab</h1>
<p>Labelled attacks into the running HawkEye pipeline, for testing our own detectors. One 5-minute interval per tick.</p>
</div></div>{link}</header><main>{banner}{message}<section class="card"><h2>Launch an attack</h2>{form}</section>
<div id="live">{live_fragment()}</div></main></body></html>""", headers={"Cache-Control": "no-cache"})

    @app.get("/", response_class=HTMLResponse)
    def index(queued: str = "", error: str = ""):
        message = (f'<div class="banner ok">Queued: {e(queued)}. The lab picks it up at the next interval.</div>'
                   if queued else f'<div class="banner error">{e(error)}</div>' if error else "")
        return page(message)

    @app.get("/live", response_class=HTMLResponse)
    def live():
        return HTMLResponse(live_fragment(), headers={"Cache-Control": "no-cache"})

    @app.post("/attacks")
    async def submit(request: Request):
        if not same_origin(request):
            return HTMLResponse("<p>Cross-site request refused.</p>", status_code=403)
        if not queue.exists():
            return RedirectResponse(f"/?{urlencode({'error': 'No lab is running on this audit log.'})}", status_code=303)
        form = {k: v[0].strip() for k, v in parse_qs((await request.body()).decode("utf-8", "replace")).items()}
        try:
            command = make_command(form, set(stations))
        except ValueError as exc:
            return RedirectResponse(f"/?{urlencode({'error': str(exc)})}", status_code=303)
        append_command(queue, command)
        what = {"stop_all": "stop all attacks", "stop": f"stop {command.get('id')}"}.get(
            command["action"], f"{command.get('id')} on {command.get('station')}")
        return RedirectResponse(f"/?{urlencode({'queued': what})}", status_code=303)

    return app


def main(argv=None):
    import uvicorn
    parser = argparse.ArgumentParser(description="Attack lab console")
    parser.add_argument("--db", default=str(ROOT / "local/attack-lab.sqlite3"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8000",
                        help="HawkEye dashboard to link station ids to ('' for no links)")
    a = parser.parse_args(argv)
    uvicorn.run(create_app(a.db, a.dashboard_url), host=a.host, port=a.port)


if __name__ == "__main__":
    main()
