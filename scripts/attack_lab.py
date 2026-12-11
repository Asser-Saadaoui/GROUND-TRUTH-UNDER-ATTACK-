"""Attack lab: the four layers run live, and a separate console launches attacks into them while they run.

    python -m scripts.attack_lab                          # synthetic weather + stand-in detector, no data needed
    python -m scripts.attack_lab --source wegenernet      # real 5-minute data + frozen detector (data pack)

It also serves the attack lab console (``attack_lab.app``) on http://127.0.0.1:8001, a page of its own, apart
from the analyst dashboard. To watch the effects in the dashboard too, point it at the same audit log:

    python -m dashboard.app --db local/attack-lab.sqlite3

Every 5-minute interval of all stations is signed at its station (public OFFLINE TEST keys), checked by
the production verifier (Layer 1), scored by Layer 3 and decided by the production Layer 4 engine, which
writes the hash-chained audit log the console reads. ``--pace`` seconds of wall clock per interval
(default 1 s: one simulated hour every 12 s).

Layer 3:

- ``--source synthetic`` (default): a smooth synthetic weather field on the 155 grid stations
  (``config/stations.csv``) and a **stand-in detector**: robust z-score of each station against the median
  of its 6 nearest neighbours (level and 5-minute step) plus a stuck-value check, alerting at the frozen
  selection's per-variable alpha. It exists so the lab runs on any machine; it is not the trained detector.
- ``--source wegenernet``: the real station snapshots, Layer 2 and the frozen detector selection, exactly
  as ``scripts.demo_end_to_end`` runs them (needs the data pack; at most 72 h).

Attacks come from the console through ``attacks.live_lab``; each one is written to the audit
log as ``attack_started`` / ``attack_ended`` (simulation ground truth, read by no layer).
"""
from __future__ import annotations

import argparse
import math
import signal
import tempfile
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from adapters.dataset import Measurement
from attacks.live_lab import Attack, CommandQueue, queue_path
from core.utils import ROOT

STEP = timedelta(minutes=5)
QUANTITY_NAMES = ("T_z300m", "RH", "Precip")
UNITS = ("K", "%", "mm")
L3_VARIABLES = ("temperature_c", "relative_humidity_pct", "precip_mm_5min")
FLOORS = np.array([0.3, 2.0, 0.1])            # smallest robust spread per variable (K, %, mm)


def nearest(sites, k=6):
    xy = sites[["easting_m", "northing_m"]].to_numpy(float)
    d = np.hypot(xy[:, None, 0] - xy[None, :, 0], xy[:, None, 1] - xy[None, :, 1])
    np.fill_diagonal(d, np.inf)
    order = np.argsort(d, axis=1, kind="stable")[:, :k]
    ids = list(sites.site_id)
    return {ids[i]: [ids[j] for j in row] for i, row in enumerate(order)}


def p_value(z):
    return math.erfc(abs(z) / math.sqrt(2.0))


# ------------------------------------------------------------------------------------ synthetic source

class SyntheticWeather:
    """Deterministic weather on the grid stations: diurnal temperature, humidity, a drifting rain cell."""

    def __init__(self, sites, seed=7):
        self.sites = sites.reset_index(drop=True)
        self.site_ids = list(self.sites.site_id)
        self.rng = np.random.default_rng(seed)
        n = len(self.sites)
        x, y = self.sites.easting_m.to_numpy(float), self.sites.northing_m.to_numpy(float)
        self.x, self.y = x - x.mean(), y - y.mean()
        self.t_off = self.rng.normal(0, 0.4, n) + 0.00004 * self.y
        self.rh_off = self.rng.normal(0, 2.0, n)
        self.region_t = self.region_rh = 0.0
        self.cell = None

    def values(self, end):
        """``(S, 3)``: T in K, RH in %, precipitation in mm per 5 minutes."""
        rng, n = self.rng, len(self.site_ids)
        hour = end.hour + end.minute / 60 + 1.0                      # local solar time, roughly UTC+1
        diurnal = math.sin(2 * math.pi * (hour - 9) / 24)
        self.region_t = 0.995 * self.region_t + rng.normal(0, 0.05)
        self.region_rh = 0.995 * self.region_rh + rng.normal(0, 0.25)
        if self.cell is None and rng.random() < 1 / 72:              # a rain cell about every 6 h
            self.cell = {"x": -15000.0, "y": rng.uniform(-8000, 8000), "vx": rng.uniform(300, 600),
                         "peak": rng.uniform(0.2, 0.6), "r": rng.uniform(4000, 7000)}
        rain = cool = np.zeros(n)
        if self.cell is not None:
            c = self.cell
            rain = c["peak"] * np.exp(-((self.x - c["x"]) ** 2 + (self.y - c["y"]) ** 2) / (2 * c["r"] ** 2))
            cool = rain / c["peak"]                                    # smooth cooling under the cell
            rain = np.where(rain < 0.02, 0.0, np.round(rain, 2))
            c["x"] += c["vx"]
            if c["x"] > 15000:
                self.cell = None
        t = 281.0 + 5.0 * diurnal + self.region_t + self.t_off + rng.normal(0, 0.08, n) - 1.2 * cool
        rh = np.clip(80 - 15 * diurnal + self.region_rh + self.rh_off + 25 * np.minimum(rain, 0.4)
                     + rng.normal(0, 0.6, n), 5, 100)
        return np.column_stack([t, rh, rain])


class SyntheticBackend:
    label = "synthetic weather on the 155 grid stations; Layer 3 = stand-in detector (neighbour z-score)"

    def __init__(self, start, alphas):
        sites = pd.read_csv(ROOT / "config/stations.csv").rename(columns={"sensor_id": "site_id"})
        self.weather = SyntheticWeather(sites)
        self.site_ids = self.weather.site_ids
        self.neighbors = nearest(sites)
        self.start = start
        self.detector = StandIn(self.site_ids, self.neighbors, alphas)
        for k in range(288, 0, -1):                                   # 24 h of history for the baselines
            self.detector.score(start - k * STEP, self.weather.values(start - k * STEP))

    def ticks(self):
        end = self.start
        while True:
            values = self.weather.values(end)
            stamp = end.strftime("%Y%m%dT%H%M")
            samples = [Measurement(sensor_id=sid, observed_at=end, quantity=q, value=float(values[s, v]), unit=u,
                                   source_id="attack-lab-synthetic", source_record_id=f"{stamp}:{sid}:{q}")
                       for s, sid in enumerate(self.site_ids) for v, (q, u) in enumerate(zip(QUANTITY_NAMES, UNITS))]
            yield end, samples, [None] * len(samples)
            end += STEP

    def score(self, end, verdicts, evidence):
        index = {sid: s for s, sid in enumerate(self.site_ids)}
        x = np.full((len(self.site_ids), 3), np.nan)
        for verdict in verdicts:
            r = verdict.reading
            if verdict.status == "valid" and r is not None and r.value is not None and r.observed_at == end \
                    and r.sensor_id in index and r.quantity in QUANTITY_NAMES:
                x[index[r.sensor_id], QUANTITY_NAMES.index(r.quantity)] = r.value
        return self.detector.score(end, x)


class StandIn:
    """Stand-in Layer 3: per station and variable, the larger of two robust z-scores (level against the
    neighbours' median, 5-minute step against the neighbours' step), each against the station's own
    last 24 h; plus a stuck-value check. Alerts at p < alpha (two-sided normal)."""

    def __init__(self, site_ids, neighbors, alphas):
        self.site_ids = list(site_ids)
        pos = {s: i for i, s in enumerate(self.site_ids)}
        self.nb = np.array([[pos[n] for n in neighbors[s]] for s in self.site_ids])
        self.alpha = np.array([alphas.get(v, 1e-3) for v in L3_VARIABLES])
        self.level, self.step = deque(maxlen=288), deque(maxlen=288)
        self.prev = None
        self.flat = np.zeros((len(self.site_ids), 3), int)

    @staticmethod
    def _robust(history, current):
        h = np.stack(history)
        med = np.nanmedian(h, axis=0)
        mad = np.nanmedian(np.abs(h - med), axis=0)
        return (current - med) / np.maximum(1.4826 * mad, FLOORS)

    def score(self, end, x):
        with np.errstate(invalid="ignore"), _quiet():
            level = x - np.nanmedian(x[self.nb], axis=1)
            d = x - self.prev if self.prev is not None else np.zeros_like(x)
            step = d - np.nanmedian(d[self.nb], axis=1)
            z_level = self._robust(self.level, level) if len(self.level) > 12 else np.zeros_like(x)
            z_step = self._robust(self.step, step) if len(self.step) > 12 else np.zeros_like(x)
            moving = np.abs(np.nanmedian(d[self.nb], axis=1)) > 1e-6
            self.flat = np.where((d == 0) & moving, self.flat + 1, 0)
            self.flat[:, 2] = 0                                         # dry precipitation is legitimately flat
        z_flat = np.where(self.flat >= 6, 6.0, 0.0)
        z = np.fmax(np.fmax(np.abs(z_level), np.abs(z_step)), z_flat)
        p = np.vectorize(p_value)(np.nan_to_num(z, nan=0.0))
        p[np.isnan(x)] = np.nan
        alert = p < self.alpha
        # history keeps only unalerted points, so a long attack does not become the baseline
        self.level.append(np.where(alert, np.nan, level))
        self.step.append(np.where(alert, np.nan, step))
        self.prev = x
        s, v = np.nonzero(np.isfinite(p))
        rows = pd.DataFrame({"time": np.full(len(s), np.datetime64(end.replace(tzinfo=None), "ns")),
                             "site_id": np.asarray(self.site_ids)[s], "variable": np.asarray(L3_VARIABLES)[v],
                             "p_value": p[s, v], "alert": alert[s, v], "station_alert": alert[s, v],
                             "network_alarm": np.zeros(len(s), bool)})
        explanations = []
        for s, v in np.argwhere(alert):
            parts = {"level vs neighbours": float(z_level[s, v]), "5-min step vs neighbours": float(z_step[s, v]),
                     "unchanged intervals": float(self.flat[s, v])}
            explanations.append({"station": self.site_ids[s], "variable": L3_VARIABLES[v], "p_value": float(p[s, v]),
                                 "strongest_family": "temporal" if self.flat[s, v] >= 6 or abs(z_step[s, v]) > abs(z_level[s, v])
                                 else "spatial", "top_evidence": parts, "detector": "attack-lab stand-in"})
        return rows, explanations


class _quiet:
    """Silence numpy's all-NaN slice warnings inside a block."""
    def __enter__(self):
        import warnings
        self.ctx = warnings.catch_warnings()
        self.ctx.__enter__()
        warnings.simplefilter("ignore", RuntimeWarning)

    def __exit__(self, *exc):
        return self.ctx.__exit__(*exc)


# ------------------------------------------------------------------------------------ real backend

class WegenerNetBackend:
    """The real station data, Layer 2 and the frozen detector, as ``scripts.demo_end_to_end`` runs them."""
    label = "WegenerNet 5-minute data; Layer 3 = frozen detector selection (live scorer)"

    def __init__(self, day, hours):
        from adapters.wegenernet import load_range
        from adapters.wegenernet_stations import StationSource, nearest as nearest_sites
        from core.detection.detector import Detector, Snapshot
        from core.processing.stations import StationEngine
        day = np.datetime64(day, "D")
        self.ticks_max = int(hours * 12)
        if not 0 < self.ticks_max <= 3 * 288:
            raise ValueError("hours must be in (0, 72]")
        self.source = StationSource(day, day + np.timedelta64(int(np.ceil(self.ticks_max / 288)), "D"))
        self.site_ids = self.source.site_ids
        self.neighbors = nearest_sites(self.source.sites)
        self.detector = Detector.from_disk()
        archive = load_range(day - np.timedelta64(2, "D"), day)
        n = self.detector.scorer.size
        self.detector.prefill(archive.starts[-n:], archive.values[-n:], archive.flags[-n:])
        self.engine = StationEngine(self.site_ids, self.neighbors, self.source.quantities)
        self.snapshot = Snapshot(self.site_ids, self.source.quantities)

    def ticks(self):
        for k, item in enumerate(self.source.snapshots()):
            if k >= self.ticks_max:
                return
            yield item

    def score(self, end, verdicts, evidence):
        self.snapshot.start(end)
        for window, _, _ in self.engine.process(end, verdicts, evidence):
            self.snapshot.add_window(window)
        rows = self.detector.push(self.snapshot)
        return rows, self.detector.explanations()


# ------------------------------------------------------------------------------------ the loop

def run(out, source="synthetic", pace=1.0, day=None, hours=None, max_ticks=None, commands=()):
    """Run until interrupted (synthetic) or the data ends. ``commands``: queue commands to inject before
    the first tick (tests); ``max_ticks`` stops early."""
    from attacks.scenario import DatasetExperiment
    from core.detection.common import REPORTS, read_json
    from core.provenance.codec import decode_reading, encode_reading
    from core.response.auditlog import AuditLog, anchor_path
    from core.response.trust import ResponseEngine, alphas_from_selection

    alphas = alphas_from_selection(read_json(REPORTS / "selection.json")["selected"])
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    for stale in (out, anchor_path(out), out.with_name(out.name + "-wal"), out.with_name(out.name + "-shm")):
        stale.unlink(missing_ok=True)
    # the queue exists from the start (the console accepts attacks while the backend warms up; they start at
    # the first interval) and is removed on every exit, so a stale file never looks like a running lab
    queue = CommandQueue(queue_path(out))
    try:
        if source == "synthetic":
            now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
            backend = SyntheticBackend(now - timedelta(minutes=now.minute % 5), alphas)
        else:
            backend = WegenerNetBackend(day or "2024-03-05", hours or 72)
    except BaseException:
        queue.close()
        raise
    pending = list(commands)
    active, history, counts = {}, defaultdict(lambda: deque(maxlen=12)), defaultdict(int)
    print(f"Attack lab: {backend.label}\n  audit log {out}\n  analyst dashboard (optional): "
          f"python -m dashboard.app --db {out}", flush=True)
    try:
        with tempfile.TemporaryDirectory() as td, AuditLog(out) as log:
            session = DatasetExperiment(Path(td), backend.site_ids, "attack-lab", offline_memory=True)
            response = ResponseEngine(audit=log, alphas=alphas, neighbors=backend.neighbors)
            try:
                for k, (end, samples, evidence) in enumerate(backend.ticks()):
                    if max_ticks is not None and k >= max_ticks:
                        break
                    started = time.monotonic()
                    if k == 0:
                        log.append(end, "demo_notice", {
                            "data": backend.label, "layer1": "real signer and verifier, public OFFLINE TEST keys",
                            "layer4": "production ResponseEngine", "attacks": "launched live from the attack lab console"})
                    for cmd in pending + queue.poll():
                        handle(cmd, active, log, end, set(backend.site_ids))
                    pending = []
                    by_key = {(a.station, a.quantity): a for a in active.values()}

                    verdicts, l2_events, l2_evidence = [], [], []
                    for sample, meta in zip(samples, evidence):
                        attack = by_key.get((sample.sensor_id, sample.quantity))
                        if attack and attack.where == "source" and sample.value is not None:
                            sample = sample.model_copy(update={"value": float(attack.source_value(sample.value))})
                        payload = session.sign(sample)
                        history[sample.sensor_id, sample.quantity].append(payload)
                        if attack and attack.kind == "replay" and attack.old_payload is None:
                            attack.old_payload = history[sample.sensor_id, sample.quantity][0]
                        if attack and attack.kind == "forge":
                            # the altered copy arrives first and is rejected; the sensor's outbox then resends
                            # the genuine record, so the station's hash chain does not stay broken
                            reading = decode_reading(payload)
                            forged = encode_reading(reading.model_copy(
                                update={"value": (reading.value or 0.0) + attack.magnitude}))
                            event_id, verdict = session.deliver(forged, sample.sensor_id)
                            session.verifier.acknowledge(event_id)
                            verdicts.append((event_id, verdict))
                        event_id, verdict = session.deliver(payload, sample.sensor_id)
                        session.verifier.acknowledge(event_id)
                        verdicts.append((event_id, verdict))
                        l2_events.append(verdict)
                        l2_evidence.append(meta)
                    for attack in active.values():
                        if attack.kind == "replay" and attack.old_payload is not None:
                            event_id, verdict = session.deliver(attack.old_payload, attack.station)
                            session.verifier.acknowledge(event_id)
                            verdicts.append((event_id, verdict))
                    session.discard_delivered()

                    rows, explanations = backend.score(end, l2_events, l2_evidence)
                    for item in explanations:
                        if item.get("station") is None:
                            log.append(end, "layer3_network_alarm", item)
                        else:
                            log.append(end, "layer3_alert", item, sensor_id=item["station"])
                            counts["layer3_alerts"] += 1
                    for event_id, verdict in verdicts:
                        response.on_verdict(event_id, verdict)
                    for d in response.step(end, rows):
                        if d.state != d.previous_state:
                            print(f"{end:%m-%d %H:%M} {d.sensor_id} {d.previous_state} -> {d.state} "
                                  f"({d.cause or 'recovered'})", flush=True)
                    for attack in list(active.values()):
                        attack.elapsed += 1
                        attack.ticks -= 1
                        if attack.ticks <= 0:
                            finish(active, attack, log, end, "completed")
                    if k % 12 == 11:
                        print(f"{end:%m-%d %H:%M} UTC  tick {k + 1}  active attacks {len(active)}  "
                              f"Layer 3 alerts {counts['layer3_alerts']}", flush=True)
                    time.sleep(max(0.0, pace - (time.monotonic() - started)))
            finally:
                for attack in list(active.values()):
                    finish(active, attack, log, response.last_tick or datetime.now(timezone.utc), "lab stopped")
                session.close()
    except KeyboardInterrupt:
        print("stopped", flush=True)
    finally:
        queue.close()
    return out


def handle(cmd, active, log, end, stations):
    action = cmd.get("action")
    if action == "stop_all":
        for attack in list(active.values()):
            finish(active, attack, log, end, "stopped from the console")
    elif action == "stop" and cmd.get("id") in active:
        finish(active, active[cmd["id"]], log, end, "stopped from the console")
    elif action == "launch":
        try:
            attack = Attack.from_command(cmd)
        except (KeyError, TypeError, ValueError):
            return
        if attack.station not in stations or attack.kind not in ("bias", "drift", "spike", "freeze", "noise",
                                                                 "forge", "replay"):
            return
        clash = [a for a in active.values() if (a.station, a.quantity) == (attack.station, attack.quantity)]
        for old in clash:                       # one attack per station and variable: the newest wins
            finish(active, old, log, end, "replaced by a newer attack")
        active[attack.id] = attack
        log.append(end, "attack_started", {**attack.payload(), "requested_at": cmd.get("requested_at")},
                   sensor_id=attack.station)
        print(f"{end:%m-%d %H:%M} attack {attack.id} on {attack.station}: {attack.describe()}", flush=True)


def finish(active, attack, log, end, reason):
    active.pop(attack.id, None)
    log.append(end, "attack_ended", {"id": attack.id, "attack": attack.kind, "variable": attack.variable,
                                     "intervals": attack.elapsed, "reason": reason}, sensor_id=attack.station)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source", choices=("synthetic", "wegenernet"), default="synthetic")
    parser.add_argument("--out", default=str(ROOT / "local/attack-lab.sqlite3"))
    parser.add_argument("--pace", type=float, default=1.0, help="wall-clock seconds per 5-minute interval")
    parser.add_argument("--day", help="wegenernet: first day (default 2024-03-05)")
    parser.add_argument("--hours", type=float, help="wegenernet: hours to run (default and maximum 72)")
    parser.add_argument("--port", type=int, default=8001, help="attack lab console port")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8000",
                        help="HawkEye dashboard the console links station ids to ('' for none)")
    parser.add_argument("--no-console", action="store_true", help="run without the web console")
    a = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, _interrupt)          # docker stop / kill: same clean exit as Ctrl+C
    if not a.no_console:
        serve_console(a.out, a.host, a.port, a.dashboard_url)
    run(a.out, a.source, a.pace, a.day, a.hours)


def _interrupt(signum, frame):
    raise KeyboardInterrupt


def serve_console(db, host, port, dashboard_url):
    """The attack lab console in a background thread of this process."""
    import threading
    import uvicorn
    from attack_lab.app import create_app
    server = uvicorn.Server(uvicorn.Config(create_app(db, dashboard_url), host=host, port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True, name="attack-lab-console").start()
    print(f"Attack lab console: http://{host}:{port}", flush=True)


if __name__ == "__main__":
    main()
