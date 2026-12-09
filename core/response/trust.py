"""Layer 4: trust state, response actions and value release.

Two inputs, nothing else:

* **Layer 1**: every ``VerifiedReading``, through :meth:`ResponseEngine.on_verdict` (the L4 sink of
  ``core.pipeline.ProvenancePipeline``). It gives the provenance status, the raw signed value and,
  for imputation, the values of neighbouring stations.
* **Layer 3**: the detector's output as ``core.detection.detector.Detector`` returns it: rows
  ``time, site_id, variable, p_value, alert, station_alert, network_alarm``.

A sensor is a station; Layer 1 ``sensor_id`` and Layer 3 ``site_id`` are the same id
(``grid_y008_x023``). One tick is one 5-minute interval, named by its end (the readings' timestamp).
Verdicts are buffered as they arrive; :meth:`ResponseEngine.step` closes one tick and decides.
Verdicts *arriving* by the tick count against the sensor (an old or future-dated rejected record counts
when it arrives, not at its forged timestamp); only valid readings timestamped at the tick supply its value,
and a valid reading timestamped after the tick waits for its own tick.

The rule (thresholds and how they were measured: ``docs/layer4-thresholds.md``):

* **Anomaly: alert counts.** A tick is *alerted* when Layer 3's station detector alerted on any
  variable of the sensor (``station_alert``; rows without that column: ``alert``).
  Over the sensor's last scored ticks: >= ``suspicious_alerts`` in ``short_window`` -> suspicious;
  >= ``quarantine_alerts`` in ``long_window`` -> quarantined. Exit: quarantined -> suspicious when the
  long count falls to ``quarantine_exit_alerts``; suspicious -> trusted when the short count reaches
  ``trusted_exit_alerts``. Recovery from anomaly quarantine is automatic.
* **Provenance.** One Layer 1 failure flags, notifies and is audited, but does not quarantine: anyone can
  send junk under a sensor's id, and that must not silence the sensor's genuinely signed readings.
  ``provenance_quarantine_failures`` failures within ``provenance_window`` ticks, or a failure in the
  same tick as a Layer 3 alert, quarantine the sensor. Leaving a provenance quarantine needs an analyst:
  :meth:`ResponseEngine.release` (or a release entry written by the dashboard into the audit log, applied
  only if it carries a valid HMAC under the shared ``CIS_RELEASE_TOKEN``).
  ``gap`` is noted, not counted (a gap is not proof of deletion). ``unknown_sensor``/``malformed``
  name no enrolled sensor: audited only. A resend of the last accepted record is audited, not counted.
  Failures count against the publishing sensor (``publisher_id``), not the one the payload names.
* **Network alarm.** Layer 3's network check compares the whole network with independent stations; when
  it fires, every station's reading of that variable is alerted (``alert``), so none is released raw and
  none can serve to impute another: the variable is withheld network-wide while the alarm lasts. It is
  not counted against any station (``station_alert`` is the station's own evidence): a network-wide shift
  is not one station's fault, and quarantining all of them would only delay recovery. Start and end are
  audited once (``network_alarm``) and each decision's explanation names it.
* **Release.** A valid, non-alerted reading of a *trusted* sensor is released raw; otherwise the median of
  the same quantity at trusted neighbours whose reading this tick is valid, not alerted and in the
  sensor's unit (``impute``),
  if at least ``min_neighbors``; else withheld. Neighbours: ``neighbors`` (the detector's 6 nearest stations,
  ``adapters.wegenernet_stations.nearest``). Raw values are always kept in the decision and the audit log.
* ``trust_score`` is a [0, 1] summary of the same counts for display and ranking; the *state* is decided
  by the count thresholds above.

Restart safety: give the engine an ``EngineStore`` (``core.response.state``). Buffered verdicts are then
persisted before ``on_verdict`` returns and the state is saved after every tick;
:meth:`ResponseEngine.restore` resumes from it, provenance quarantines included.

Time: ``ts`` of decisions and of applied/ignored releases is the *tick* time; analyst release *requests*
carry the wall-clock UTC time at which they were made (kept as ``request_ts`` when applied).
"""
from __future__ import annotations

import hmac
import os
import statistics
from collections import Counter, OrderedDict, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from core.contracts import TrustDecision, VariableEvidence
from core.response.auditlog import release_mac

# The detector's variables and the Layer 1 quantity of each (config/data.yaml)
QUANTITIES = {"temperature_c": "T_z300m", "relative_humidity_pct": "RH", "precip_mm_5min": "Precip"}
VARIABLES = tuple(QUANTITIES)
SHORT = ("T", "RH", "Precip")                      # the detector's names in reports/detection/selection.json
FAILURES = frozenset({"bad_signature", "revoked_key", "replay", "out_of_window", "chain_anomaly"})
NO_SENSOR = frozenset({"unknown_sensor", "malformed"})   # audit only
MISMATCH = "topic_identity_mismatch"
RESEND = "duplicate_of_accepted_record"
TICK = timedelta(minutes=5)


def blamed_sensor(verdict):
    if MISMATCH in verdict.findings:
        return verdict.publisher_id
    if verdict.reading is None or verdict.status in NO_SENSOR:
        return None
    return verdict.reading.sensor_id


def is_failure(verdict):
    if MISMATCH in verdict.findings:
        return True
    return verdict.status in FAILURES and RESEND not in verdict.findings


def _key(ts):
    """Aware timestamp -> UTC-naive ``datetime64[ns]``, the time convention of the Layer 3 rows."""
    return np.datetime64(pd.Timestamp(ts).tz_convert("UTC").tz_localize(None), "ns")


@dataclass(frozen=True)
class TrustPolicy:
    """Layer 4 thresholds, in 5-minute ticks. Values and their derivation: docs/layer4-thresholds.md."""
    short_window: int = 36                 # scored ticks (3 h)
    suspicious_alerts: int = 2             # alerted ticks in short_window -> suspicious
    trusted_exit_alerts: int = 0           # suspicious -> trusted when the short count is at most this
    long_window: int = 288                 # scored ticks (24 h)
    quarantine_alerts: int = 18            # alerted ticks in long_window -> quarantined
    quarantine_exit_alerts: int = 6        # anomaly quarantine -> suspicious when the long count is at most this
    provenance_window: int = 24            # ticks (2 h)
    provenance_quarantine_failures: int = 3
    min_neighbors: int = 2
    audit_nominal: bool = True             # log every decision, not only non-nominal ones
    dedup_memory: int = 200_000            # recent L1 event IDs remembered to drop redeliveries

    def __post_init__(self):
        if not (0 <= self.trusted_exit_alerts < self.suspicious_alerts <= self.short_window):
            raise ValueError("need 0 <= trusted_exit_alerts < suspicious_alerts <= short_window")
        if not (0 <= self.quarantine_exit_alerts < self.quarantine_alerts <= self.long_window):
            raise ValueError("need 0 <= quarantine_exit_alerts < quarantine_alerts <= long_window")
        if self.long_window < self.short_window:
            raise ValueError("long_window must be at least short_window")
        if self.provenance_window < 1 or self.provenance_quarantine_failures < 1 or self.min_neighbors < 1:
            raise ValueError("provenance_window, provenance_quarantine_failures and min_neighbors must be >= 1")


def alphas_from_selection(selected):
    """``{variable: alpha}`` from the detector's frozen selection (``selection.json`` -> ``selected``)."""
    return {v: float(selected[s]["alpha"]) for v, s in zip(VARIABLES, SHORT)}


def score_index(scores):
    """Index Layer 3 rows as ``{(time_ns, sensor_id): {variable: (p_value, alert, station_alert, network_alarm)}}``.

    Rows without ``station_alert`` / ``network_alarm`` count every alert against the station."""
    index = defaultdict(dict)
    if scores is None or len(scores) == 0:
        return index
    station = scores["station_alert"] if "station_alert" in scores else scores["alert"]
    network = scores["network_alarm"] if "network_alarm" in scores else np.zeros(len(scores), bool)
    for time, site, variable, p, alert, st, net in zip(scores["time"], scores["site_id"], scores["variable"],
                                                      scores["p_value"], scores["alert"], station, network):
        index[(np.datetime64(pd.Timestamp(time), "ns"), site)][variable] = (float(p), bool(alert), bool(st), bool(net))
    return index


@dataclass
class SensorTrust:
    state: str = "trusted"
    cause: str | None = None
    alerts: deque = field(default_factory=deque)        # alerted flag of the last long_window scored ticks
    failures: deque = field(default_factory=deque)      # failure count of the last provenance_window ticks
    trust: float = 1.0
    units: dict = field(default_factory=dict)           # quantity -> unit of the last valid reading

    def to_dict(self):
        return {"state": self.state, "cause": self.cause, "alerts": [bool(a) for a in self.alerts],
                "failures": [int(f) for f in self.failures], "trust": self.trust, "units": dict(self.units)}

    @classmethod
    def from_dict(cls, data):
        return cls(state=data["state"], cause=data.get("cause"), alerts=deque(data.get("alerts", ())),
                   failures=deque(data.get("failures", ())), trust=float(data.get("trust", 1.0)),
                   units=dict(data.get("units", {})))


@dataclass
class ResponseEngine:
    """Stateful Layer 4. Call :meth:`on_verdict` for every L1 verdict, then :meth:`step` once per tick."""
    policy: TrustPolicy = field(default_factory=TrustPolicy)
    audit: object | None = None                       # core.response.auditlog.AuditLog
    alphas: dict = field(default_factory=dict)
    quantities: dict = field(default_factory=lambda: dict(QUANTITIES))
    neighbors: dict = field(default_factory=dict)     # {sensor_id: [sensor_id, ...]}; none: no imputation
    sensors: dict = field(default_factory=lambda: defaultdict(SensorTrust))
    pending: list = field(default_factory=list)
    seen: OrderedDict = field(default_factory=OrderedDict)
    last_tick: object = None
    release_cursor: int = 0                           # last audit seq scanned for dashboard releases
    network_active: set = field(default_factory=set)  # variables whose network alarm is on
    store: object | None = None                       # core.response.state.EngineStore
    # shared with the dashboard; release requests without a valid MAC under it are ignored
    release_key: str | None = field(default_factory=lambda: os.environ.get("CIS_RELEASE_TOKEN") or None)

    # ---------------------------------------------------------------- persistence

    def state_dict(self):
        head = self.audit.head() if self.audit is not None else (0, None)
        return {"version": 1, "last_tick": self.last_tick.isoformat() if self.last_tick else None,
                "release_cursor": self.release_cursor, "audit_head": list(head),
                "network_active": sorted(self.network_active),
                "sensors": {sid: s.to_dict() for sid, s in self.sensors.items()}}

    def _save(self, consumed=()):
        if self.store is not None:
            self.store.commit_tick(consumed, self.state_dict())

    @classmethod
    def restore(cls, store, audit=None, **kwargs):
        """Resume from ``store``: sensor states, tick clock, release cursor and buffered verdicts.

        Refuses to resume if the audit log no longer contains the head recorded with the snapshot (the log
        was replaced, truncated or rolled back): the saved state would then disagree with the evidence.
        """
        engine = cls(audit=audit, store=store, **kwargs)
        snap = store.snapshot()
        if snap is not None:
            seq, digest = snap.get("audit_head") or (0, None)
            if audit is not None and seq:
                if audit.hash_at(seq) != digest:
                    raise RuntimeError(f"Audit log does not contain the saved head #{seq}; "
                                       "refusing to resume from a state the log does not back")
            engine.sensors.update({sid: SensorTrust.from_dict(d) for sid, d in snap.get("sensors", {}).items()})
            engine.last_tick = datetime.fromisoformat(snap["last_tick"]) if snap.get("last_tick") else None
            engine.release_cursor = int(snap.get("release_cursor", 0))
            engine.network_active = set(snap.get("network_active", ()))
        for event_id in store.seen()[-engine.policy.dedup_memory:]:
            engine.seen[event_id] = None
        engine.pending = store.pending()
        if audit is not None:
            held = sorted(sid for sid, s in engine.sensors.items() if s.state == "quarantined")
            audit.append(engine.last_tick or datetime.now(timezone.utc), "engine_restored",
                         {"snapshot": snap is not None, "pending_verdicts": len(engine.pending),
                          "quarantined": held, "last_tick": snap.get("last_tick") if snap else None})
        return engine

    # ---------------------------------------------------------------- Layer 1 input

    def on_verdict(self, event_id, verdict):
        """``ProvenancePipeline`` L4 sink: audit every non-valid verdict and buffer it for the next step.

        Redelivered event IDs (at-least-once delivery) are ignored.
        """
        if event_id in self.seen:
            return
        self.seen[event_id] = None
        while len(self.seen) > self.policy.dedup_memory:
            self.seen.popitem(last=False)
        raw = verdict.reading
        if verdict.status != "valid" and self.audit is not None:
            self.audit.append(verdict.checked_at, "provenance_event",
                              {"event_id": event_id, "status": verdict.status, "findings": list(verdict.findings),
                               "quantity": raw.quantity if raw else None, "timestamp": raw.timestamp if raw else None,
                               "sequence": raw.sequence if raw else None, "value": raw.value if raw else None,
                               "raw_message_sha256": verdict.raw_message_sha256.hex() if verdict.raw_message_sha256 else None,
                               "publisher_id": verdict.publisher_id,
                               "claimed_sensor": raw.sensor_id if raw else None},
                              sensor_id=(verdict.publisher_id if MISMATCH in verdict.findings
                                         else raw.sensor_id if raw else None),
                              dedup_key=f"verdict:{event_id}")
        if raw is not None and blamed_sensor(verdict) is not None:
            if self.store is not None:
                self.store.add(event_id, verdict)        # durable before Layer 1 acknowledges the event
            self.pending.append((event_id, verdict))

    # ---------------------------------------------------------------- analyst release

    def release(self, sensor_id, analyst, reason, ts=None, request=None):
        """Analyst releases a quarantined sensor back to trusted (required after a provenance quarantine).

        Clears the sensor's alert and failure history and audits who released it and why. ``ts`` is the
        tick time the release takes effect; ``request`` (``{"request_seq", "request_ts"}``) links it to a
        dashboard request. Returns ``True`` if the sensor was quarantined and is now trusted.
        """
        if not analyst or not reason:
            raise ValueError("A release needs the analyst's name and a reason")
        sensor = self.sensors.get(sensor_id)
        if sensor is None or sensor.state != "quarantined":
            return False
        cause = sensor.cause
        self.sensors[sensor_id] = SensorTrust(units=dict(sensor.units))
        if self.audit is not None:
            self.audit.append(ts or self.last_tick or datetime.now(timezone.utc), "analyst_release_applied",
                              {"analyst": analyst, "reason": reason, "previous_cause": cause, **(request or {})},
                              sensor_id=sensor_id)
        if request is None:
            self._save()
        return True

    def sync_releases(self, ts=None):
        """Apply ``analyst_release`` entries written into the audit log (e.g. by the dashboard) at tick ``ts``."""
        if self.audit is None:
            return
        for entry in self.audit.entries("analyst_release", after=self.release_cursor):
            self.release_cursor = entry["seq"]
            payload = entry["payload"]
            analyst, reason = payload.get("analyst"), payload.get("reason")
            request = {"request_seq": entry["seq"], "request_ts": entry["ts"]}
            when = ts or entry["ts"]
            mac = payload.get("mac")
            signed = bool(self.release_key and isinstance(mac, str) and hmac.compare_digest(
                mac, release_mac(self.release_key, entry["sensor_id"], analyst, reason, entry["ts"])))
            if not signed:
                self.audit.append(when, "analyst_release_ignored",
                                  {**request, "reason": "release request not signed with the release token"},
                                  sensor_id=entry["sensor_id"])
            elif not (analyst and reason and self.release(entry["sensor_id"], analyst, reason, when, request)):
                self.audit.append(when, "analyst_release_ignored",
                                  {**request, "reason": "sensor not quarantined or request incomplete"},
                                  sensor_id=entry["sensor_id"])

    # ---------------------------------------------------------------- per tick

    def run(self, ticks, scores):
        """Replay helper: ``ticks`` yields ``(ts, [(event_id, verdict), ...])``; yields each tick's decisions."""
        index = score_index(scores)
        for ts, verdicts in ticks:
            for event_id, verdict in verdicts:
                self.on_verdict(event_id, verdict)
            yield self.step(ts, index)

    def step(self, ts, scores):
        """Close tick ``ts`` (the readings' interval-end timestamp) and decide for every sensor that sent
        a verdict or has a Layer 3 row at ``ts``. ``scores``: a ``score_index`` dict or a DataFrame."""
        if not isinstance(scores, dict):
            scores = score_index(scores)
        if ts.tzinfo is None:
            raise ValueError("Tick timestamp must be timezone-aware")
        if self.last_tick is not None and ts <= self.last_tick:
            raise ValueError("Ticks must increase")
        self.sync_releases(ts)
        elapsed = 1 if self.last_tick is None else max(1, round((ts - self.last_tick) / TICK))
        self.last_tick = ts
        key_time = _key(ts)
        arrived, later = defaultdict(list), []
        for event_id, verdict in self.pending:
            # only valid readings wait for their own tick; a future-dated failure counts on arrival
            (later.append((event_id, verdict)) if verdict.status == "valid" and verdict.reading.observed_at > ts
             else arrived[blamed_sensor(verdict)].append((event_id, verdict)))
        self.pending = later
        consumed = [event_id for items in arrived.values() for event_id, _ in items]
        sensors = set(arrived) | {sid for (t, sid) in scores if t == key_time}
        current = {}
        for sid, items in arrived.items():
            for event_id, verdict in items:
                if verdict.reading.observed_at == ts:
                    current.setdefault((sid, verdict.reading.quantity), []).append((event_id, verdict))
        # Pass 1: state of every sensor, so imputation sees this tick's states.
        staged = [(sid, self._update(sid, arrived.get(sid, []), scores.get((key_time, sid), {}), elapsed))
                  for sid in sorted(sensors)]
        for sid, sensor in self.sensors.items():
            if sid not in sensors:               # silent this tick: its provenance failures still age
                sensor.failures.extend([0] * min(elapsed, self.policy.provenance_window))
                while len(sensor.failures) > self.policy.provenance_window:
                    sensor.failures.popleft()
        self._network(ts, {v for _, update in staged for v in update["network"]})
        alerted_now = {(sid, self.quantities[v]) for sid, update in staged
                       for v, (_, alert, _) in update["per_variable"].items() if alert}
        # Pass 2: release / impute and the decision record.
        decisions = []
        for sid, update in staged:
            decision = self._decide(ts, sid, update, current, alerted_now)
            decisions.append(decision)
            if self.audit is not None and (self.policy.audit_nominal or decision.category != "nominal"
                                           or decision.actions or decision.state != decision.previous_state):
                self.audit.append(ts, "trust_decision", decision.model_dump(mode="json"),
                                  sensor_id=sid, dedup_key=f"decision:{sid}:{ts.isoformat()}")
        self._save(consumed)
        return decisions

    def _update(self, sid, items, sensor_scores, elapsed=1):
        p = self.policy
        sensor = self.sensors[sid]
        previous = sensor.state
        failed = sorted({(v.reading.quantity, v.status, e) for e, v in items if is_failure(v)})
        for _, v in items:
            if v.analysis_eligible:
                sensor.units[v.reading.quantity] = v.reading.unit
        gap = any(v.status == "gap" for _, v in items)
        per_variable, station_alerted, network = {}, [], []
        for variable in VARIABLES:
            pv, alert, station_alert, network_alarm = sensor_scores.get(variable, (None, False, False, False))
            per_variable[variable] = (pv, alert, self.alphas.get(variable) if pv is not None else None)
            if station_alert:
                station_alerted.append(variable)
            if network_alarm:
                network.append(variable)
        scored = any(pv is not None for pv, _, _ in per_variable.values())
        alerted = bool(station_alerted)          # evidence against this sensor; network alarms are not
        if scored:   # unscored ticks give no evidence and do not age the alert window
            sensor.alerts.append(alerted)
            while len(sensor.alerts) > p.long_window:
                sensor.alerts.popleft()
        sensor.failures.extend([0] * min(elapsed - 1, p.provenance_window))   # skipped ticks age the window
        sensor.failures.append(len(failed))
        while len(sensor.failures) > p.provenance_window:
            sensor.failures.popleft()
        short = sum(list(sensor.alerts)[-p.short_window:])
        long = sum(sensor.alerts)
        recent_failures = sum(sensor.failures)

        if sensor.state == "quarantined" and sensor.cause == "provenance":
            pass                                                  # only an analyst releases it
        elif failed and (recent_failures >= p.provenance_quarantine_failures or alerted):
            sensor.state, sensor.cause = "quarantined", "provenance"
        elif long >= p.quarantine_alerts:
            sensor.state, sensor.cause = "quarantined", "anomaly"
        elif sensor.state == "quarantined":
            if long <= p.quarantine_exit_alerts:
                sensor.state = "suspicious"
        elif sensor.state == "suspicious":
            if short <= p.trusted_exit_alerts:
                sensor.state, sensor.cause = "trusted", None
        elif short >= p.suspicious_alerts:
            sensor.state, sensor.cause = "suspicious", "anomaly"

        if failed:
            category = "provenance_failure"
        elif not scored:
            category = "unscored"
        else:
            category = "authentic_but_suspicious" if any(al for _, al, _ in per_variable.values()) else "nominal"
        if sensor.state == "quarantined" and sensor.cause == "provenance":
            sensor.trust = 0.0
        else:
            pressure = max(0.5 * min(1.0, short / p.suspicious_alerts), min(1.0, long / p.quarantine_alerts))
            sensor.trust = float((1.0 - pressure) * (1.0 - min(1.0, recent_failures / p.provenance_quarantine_failures)))
        stale = sum(1 for _, v in items if v.status == "valid" and v.reading.observed_at != self.last_tick)
        return dict(previous=previous, category=category, failed=failed, gap=gap, stale=stale, short=short,
                    long=long, recent_failures=recent_failures, per_variable=per_variable,
                    station_alerted=station_alerted, network=network)

    def _network(self, ts, now):
        """Audit the start and the end of a network-check alarm, once for the whole network."""
        for variable in sorted(now - self.network_active):
            if self.audit is not None:
                self.audit.append(ts, "network_alarm", {"variable": variable, "state": "start",
                                                        "response": "variable withheld network-wide; not counted against stations"})
        for variable in sorted(self.network_active - now):
            if self.audit is not None:
                self.audit.append(ts, "network_alarm", {"variable": variable, "state": "end"})
        self.network_active = set(now)

    def _neighbors(self, sid):
        return tuple(self.neighbors.get(sid, ()))

    @staticmethod
    def _usable(entries):
        """The single valid, non-null reading among a sensor/quantity's tick entries (None if absent/ambiguous)."""
        valid = [(e, v) for e, v in entries or () if v.analysis_eligible]
        return valid[0] if len(valid) == 1 else None

    def _impute(self, sid, quantity, current, unit=None, alerted_now=frozenset()):
        """Median of the quantity at trusted neighbours with a usable, unalerted reading this tick.

        Only peers reporting in the sensor's unit (its own reading's unit, else the unit of its last valid
        reading, else the most common unit among the peers) are used: a median across units is meaningless.
        Returns ``(value, neighbours_used, unit)``.
        """
        peers = []
        for peer in self._neighbors(sid):
            usable = self._usable(current.get((peer, quantity)))
            if (usable is not None and peer in self.sensors and self.sensors[peer].state == "trusted"
                    and (peer, quantity) not in alerted_now):
                peers.append(usable[1].reading)
        unit = unit or self.sensors[sid].units.get(quantity)
        if unit is None and peers:
            unit = Counter(r.unit for r in peers).most_common(1)[0][0]
        peers = [r for r in peers if r.unit == unit]
        if len(peers) < self.policy.min_neighbors:
            return None, len(peers), unit
        return float(statistics.median(r.value for r in peers)), len(peers), unit

    def _decide(self, ts, sid, update, current, alerted_now=frozenset()):
        sensor = self.sensors[sid]
        evidence, imputed, withheld = [], [], []
        for variable in VARIABLES:
            quantity = self.quantities[variable]
            entries = current.get((sid, quantity), [])
            usable = self._usable(entries)
            shown = usable or (entries[0] if entries else None)
            event_id, verdict = shown if shown else (None, None)
            status = verdict.status if verdict else "missing"
            if len(entries) > 1 and usable is None:
                status = "ambiguous"
            raw_value = verdict.reading.value if verdict else None
            unit = verdict.reading.unit if verdict else None
            pv, alert, alpha = update["per_variable"][variable]
            if sensor.state == "trusted" and usable is not None and not alert:
                release, released, n = "raw", raw_value, 0
            else:
                released, n, unit = self._impute(sid, quantity, current, unit, alerted_now)
                release = "imputed" if released is not None else "withheld"
                (imputed if released is not None else withheld).append(variable)
            evidence.append(VariableEvidence(
                variable=variable, quantity=quantity, provenance_status=status, event_id=event_id,
                raw_value=raw_value, unit=unit, p_value=pv, alpha=alpha, alert=alert,
                anomaly=1.0 if alert else (0.0 if pv is not None else None),
                released_value=released, release=release, imputation_neighbors=n))
        alerted = [v for v, (_, al, _) in update["per_variable"].items() if al]
        entered = sensor.state != update["previous"] and sensor.state != "trusted"
        actions = []
        if update["failed"] or alerted:
            actions.append("flag")
        if sensor.state == "quarantined" and update["previous"] != "quarantined":
            actions.append("quarantine")
        if imputed:
            actions.append("impute")
        if entered or update["failed"]:
            actions.append("notify")
        return TrustDecision(
            sensor_id=sid, ts=ts, trust_score=sensor.trust, state=sensor.state, previous_state=update["previous"],
            category=update["category"], cause=sensor.cause, actions=tuple(actions),
            alert_count_short=update["short"], alert_count_long=update["long"],
            provenance_failures_recent=update["recent_failures"],
            explanation=self._explain(sensor, update, alerted, imputed, withheld), evidence=tuple(evidence))

    def _explain(self, sensor, update, alerted, imputed, withheld):
        p = self.policy
        parts = []
        if update["failed"]:
            detail = ", ".join(f"{q}={s} (event {e})" for q, s, e in update["failed"])
            parts.append(f"Layer 1 rejected {detail}; {update['recent_failures']} provenance failure(s) in the last "
                         f"{p.provenance_window} tick(s).")
        if update["station_alerted"]:
            parts.append("Signature valid but Layer 3 alerted on " + ", ".join(update["station_alerted"]) +
                         " (authentic but suspicious: possible physical spoofing or compromised node).")
        if update["network"]:
            parts.append("Network check alarm on " + ", ".join(update["network"]) + ": the whole network disagrees "
                         "with the independent reference stations; not counted against this sensor.")
        if not alerted:
            if update["category"] == "unscored":
                parts.append("Layer 3 did not score this tick (warm-up or incomplete history); no detector evidence.")
            elif not update["failed"]:
                parts.append("Provenance valid and no Layer 3 alert.")
        parts.append(f"Alerted ticks: {update['short']}/{p.short_window} (suspicious at {p.suspicious_alerts}), "
                     f"{update['long']}/{p.long_window} (quarantine at {p.quarantine_alerts}).")
        if update["gap"]:
            parts.append("Layer 1 reported a sequence gap before this reading (noted, not counted).")
        if update["stale"]:
            parts.append(f"{update['stale']} valid reading(s) arrived with a timestamp other than this tick; not used.")
        if sensor.state != update["previous"]:
            parts.append(f"State {update['previous']} -> {sensor.state}.")
        else:
            parts.append(f"State {sensor.state}.")
        if sensor.state == "quarantined" and sensor.cause == "provenance":
            parts.append("Provenance quarantine: an analyst must release this sensor.")
        if imputed:
            parts.append("Released neighbour-median estimate for " + ", ".join(imputed) + "; raw value kept.")
        if withheld:
            parts.append("Withheld " + ", ".join(withheld) + " (no trusted value and too few trusted neighbours with an unalerted reading).")
        return " ".join(parts)

    # ---------------------------------------------------------------- downstream release

    @staticmethod
    def released(decisions):
        """Downstream view: only raw values from trusted sensors or imputed estimates, never withheld ones."""
        return [{"sensor_id": d.sensor_id, "ts": d.ts, "quantity": e.quantity, "value": e.released_value,
                 "unit": e.unit, "source": e.release, "state": d.state}
                for d in decisions for e in d.evidence if e.release != "withheld"]
