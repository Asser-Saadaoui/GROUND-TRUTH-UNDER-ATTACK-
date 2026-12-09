"""Layer 4 on its two inputs (Layer 1 verdicts + Layer 3 score rows): trust, hysteresis, actions,
release/imputation and the hash-chained audit log."""
import itertools
import sqlite3
from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from core.contracts import SignedReading, VerifiedReading
from core.response.auditlog import AuditLog, release_mac
from core.response.trust import QUANTITIES, VARIABLES, ResponseEngine, TrustPolicy, alphas_from_selection

T0 = datetime(2024, 3, 1, 0, 5, tzinfo=timezone.utc)
CELL = "grid_y083_x113"
PEERS = ["grid_y068_x113", "grid_y083_x098", "grid_y083_x128", "grid_y098_x113"]
NEIGHBORS = {CELL: PEERS, **{p: [CELL] for p in PEERS}}
Q = {"T_z300m": ("K", 280.0), "RH": ("%", 60.0), "Precip": ("mm", 0.0)}
SIGNATURE = {"valid": True, "bad_signature": False, "replay": True, "gap": True, "chain_anomaly": True,
             "out_of_window": True, "unknown_sensor": None, "revoked_key": None}
_ids = itertools.count(1)


def at(t):
    return T0 + timedelta(minutes=5*t)


def verdict(sensor, quantity, value, t, status="valid", stamp=None):
    when = at(t if stamp is None else stamp)
    raw = SignedReading(schema_version="1.0", sensor_id=sensor, key_id="k", stream_id=quantity,
                        timestamp=when.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), sequence=0, quantity=quantity,
                        value=float(value), unit=Q[quantity][0], prev_hash=b"\0"*32, signature=b"\0"*64)
    return next(_ids), VerifiedReading(schema_version="1.0", reading=raw, status=status,
                                       signature_verified=SIGNATURE[status], checked_at=at(t))


def tick(t, status=None, temperature=None, peer_temperature=281.0, sensors=None):
    """All L1 verdicts of one tick: the centre station plus its four neighbours."""
    status = status or {}
    out = []
    for sensor in sensors or [CELL, *PEERS]:
        for q, (_, v) in Q.items():
            value = v
            if q == "T_z300m":
                value = temperature if sensor == CELL and temperature is not None else (peer_temperature if sensor != CELL else v)
            out.append(verdict(sensor, q, value, t, status.get(q, "valid") if sensor == CELL else "valid"))
    return out


def scores(t, alert=False, p=1.0, variable="temperature_c", site=CELL):
    return pd.DataFrame([{"time": pd.Timestamp(at(t)).tz_localize(None), "site_id": site, "variable": v,
                          "p_value": (1e-6 if alert else p) if v == variable else 1.0, "alert": alert and v == variable}
                         for v in VARIABLES])


def decide(engine, t, verdicts, rows):
    for event_id, v in verdicts:
        engine.on_verdict(event_id, v)
    return {d.sensor_id: d for d in engine.step(at(t), rows)}


def fresh(audit=None):
    return ResponseEngine(audit=audit, alphas={v: 1e-3 for v in VARIABLES}, neighbors=NEIGHBORS)


@pytest.fixture
def engine(tmp_path):
    log = AuditLog(tmp_path / "audit.sqlite3")
    yield ResponseEngine(audit=log, alphas={v: 1e-3 for v in VARIABLES}, neighbors=NEIGHBORS)
    log.close()


def test_nominal_tick_releases_raw_and_is_audited(engine):
    d = decide(engine, 0, tick(0), scores(0))[CELL]
    assert (d.state, d.category, d.actions, d.cause, d.trust_score) == ("trusted", "nominal", (), None, 1.0)
    assert [e.release for e in d.evidence] == ["raw"] * 3
    assert d.evidence[0].released_value == d.evidence[0].raw_value == 280.0
    assert d.evidence[0].event_id is not None
    ok, count, _ = engine.audit.verify()
    assert ok and count == 5                                  # centre + 4 neighbours decided
    assert engine.audit.verify()[0]


def test_single_bad_signature_flags_but_does_not_silence_the_sensor(engine):
    d = decide(engine, 0, tick(0, status={"T_z300m": "bad_signature"}, temperature=350.0), scores(0))[CELL]
    assert (d.state, d.category, d.cause) == ("trusted", "provenance_failure", None)
    assert set(d.actions) == {"flag", "notify", "impute"} and d.provenance_failures_recent == 1
    t = d.evidence[0]
    assert t.provenance_status == "bad_signature" and t.raw_value == 350.0          # raw always kept
    assert (t.release, t.released_value, t.imputation_neighbors) == ("imputed", 281.0, 4)   # forged value never released
    assert [e.release for e in d.evidence[1:]] == ["raw", "raw"]                      # genuine readings still flow
    (event,) = engine.audit.entries("provenance_event")
    assert event["payload"]["status"] == "bad_signature" and event["sensor_id"] == CELL


def test_repeated_failures_quarantine_and_need_an_analyst(engine):
    bad = {"T_z300m": "bad_signature", "RH": "bad_signature"}
    decide(engine, 0, tick(0, status=bad), scores(0))                       # 2 failures
    d = decide(engine, 1, tick(1, status={"Precip": "replay"}), scores(1))[CELL]   # 3rd within 2 ticks
    assert (d.state, d.cause, d.trust_score) == ("quarantined", "provenance", 0.0)
    assert {"quarantine", "notify"} <= set(d.actions) and "analyst must release" in d.explanation
    later = 2 + engine.policy.long_window + 10
    for t in range(2, later):                                                # long clean period: still quarantined
        d = decide(engine, t, tick(t), scores(t))[CELL]
    assert d.state == "quarantined" and all(e.release == "imputed" for e in d.evidence)
    with pytest.raises(ValueError):
        engine.release(CELL, "", "checked")
    assert engine.release(CELL, "analyst-1", "keys rotated, sensor inspected")
    d = decide(engine, later, tick(later), scores(later))[CELL]
    assert d.state == "trusted" and d.evidence[0].release == "raw"
    assert [e["payload"]["analyst"] for e in engine.audit.entries("analyst_release_applied")] == ["analyst-1"]


def test_provenance_failures_age_by_ticks_even_when_the_sensor_is_silent(engine):
    decide(engine, 0, tick(0, status={"T_z300m": "bad_signature", "RH": "bad_signature"}), scores(0))
    window = engine.policy.provenance_window
    for t in range(1, window + 1):                                          # CELL silent for the whole window
        decide(engine, t, [v for v in tick(t) if v[1].reading.sensor_id != CELL], scores(t, site=PEERS[0]))
    d = decide(engine, window + 1, tick(window + 1, status={"Precip": "bad_signature"}), scores(window + 1))[CELL]
    assert d.provenance_failures_recent == 1 and d.state != "quarantined"   # the old 2 failures expired
    d = decide(engine, 3 * window, tick(3 * window, status={"Precip": "bad_signature"}), scores(3 * window))[CELL]
    assert d.provenance_failures_recent == 1                                # skipped ticks age it too


def test_failure_together_with_an_alert_quarantines_at_once(engine):
    d = decide(engine, 0, tick(0, status={"RH": "bad_signature"}), scores(0, alert=True))[CELL]
    assert (d.state, d.cause) == ("quarantined", "provenance")


def test_dashboard_release_request_through_the_audit_log(engine):
    for t, q in enumerate(["T_z300m", "RH", "Precip"]):
        decide(engine, t, tick(t, status={q: "bad_signature"}), scores(t))
    assert engine.sensors[CELL].state == "quarantined"
    engine.release_key = "token"

    def request(sensor, reason, key="token"):
        ts = at(3).isoformat()
        engine.audit.append(ts, "analyst_release", {"analyst": "analyst-2", "reason": reason,
                                                    "mac": release_mac(key, sensor, "analyst-2", reason, ts)}, sensor_id=sensor)
    request(CELL, "forged", key="guess")                                    # someone with write access to the log
    request(PEERS[0], "duplicate")
    d = decide(engine, 3, tick(3), scores(3))[CELL]
    assert d.state == "quarantined"
    request(CELL, "verified on site")
    d = decide(engine, 4, tick(4), scores(4))[CELL]                        # step() applies pending releases
    assert d.state == "trusted"
    reasons = [e["payload"]["reason"] for e in engine.audit.entries("analyst_release_ignored")]
    assert reasons == ["release request not signed with the release token",
                       "sensor not quarantined or request incomplete"]   # forged; the peer was not quarantined
    assert engine.audit.verify()[0]


def test_alert_count_hysteresis_and_automatic_recovery(engine):
    p = engine.policy
    states = [decide(engine, t, tick(t), scores(t, alert=True))[CELL].state for t in range(p.quarantine_alerts)]
    assert states == ["trusted"] * (p.suspicious_alerts - 1) + ["suspicious"] * (p.quarantine_alerts - p.suspicious_alerts) + ["quarantined"]
    states, t = [], p.quarantine_alerts
    while len(states) < p.long_window + p.short_window:
        d = decide(engine, t, tick(t), scores(t))[CELL]
        states.append(d.state)
        t += 1
    first_suspicious, first_trusted = states.index("suspicious"), states.index("trusted")
    # The alerts leave the long window one per clean tick; the long count reaches quarantine_exit_alerts
    # after long_window - 1 - quarantine_exit_alerts clean ticks. Trusted needs a clean short window too.
    assert first_suspicious == p.long_window - 1 - p.quarantine_exit_alerts
    assert first_trusted == max(first_suspicious + 1, p.short_window - 1)
    assert d.cause is None and d.evidence[0].release == "raw"


def test_scattered_alerts_accumulate_but_a_short_burst_does_not_quarantine(engine):
    p = engine.policy
    assert 3 * p.quarantine_alerts <= p.long_window            # one alert every third tick fits the window
    states = [decide(engine, t, tick(t), scores(t, alert=t % 3 == 0))[CELL].state
              for t in range(3 * p.quarantine_alerts)]
    assert "quarantined" in states
    other = ResponseEngine()
    burst = range(5, 5 + p.suspicious_alerts)
    states = [decide(other, t, tick(t, sensors=[CELL]), scores(t, alert=t in burst))[CELL].state
              for t in range(5 + p.short_window)]
    assert "quarantined" not in states and "suspicious" in states


def test_no_flapping_while_suspicious(engine):
    p = engine.policy
    for t in range(p.suspicious_alerts):
        decide(engine, t, tick(t), scores(t, alert=True))
    states = [decide(engine, t, tick(t), scores(t))[CELL].state
              for t in range(p.suspicious_alerts, p.suspicious_alerts + p.short_window)]
    # Stays suspicious until the alerts have left the short window, then trusted.
    assert states[:-1] == ["suspicious"] * (len(states) - 1) and states[-1] == "trusted"


def test_unscored_ticks_do_not_age_the_alert_window(engine):
    p = engine.policy
    for t in range(p.suspicious_alerts):
        decide(engine, t, tick(t), scores(t, alert=True))
    for t in range(p.suspicious_alerts, p.long_window + 20):
        d = decide(engine, t, tick(t), scores(t).iloc[0:0])[CELL]
        assert d.category == "unscored"
    assert d.state == "suspicious" and d.alert_count_short == p.suspicious_alerts


def test_gap_is_noted_not_counted(engine):
    d = decide(engine, 0, tick(0, status={"RH": "gap"}), scores(0))[CELL]
    assert d.category == "nominal" and d.state == "trusted" and d.trust_score == 1.0
    assert "gap" in d.explanation


def test_imputation_uses_only_trusted_unalerted_neighbours_in_the_same_unit(engine):
    for peer in PEERS[:3]:
        engine.sensors[peer].state, engine.sensors[peer].cause = "quarantined", "provenance"
    d = decide(engine, 0, tick(0, status={"T_z300m": "replay"}), scores(0))[CELL]
    t = d.evidence[0]
    assert (t.release, t.imputation_neighbors) == ("withheld", 1)            # one trusted peer < min_neighbors
    assert [e.release for e in d.evidence[1:]] == ["raw", "raw"]
    assert "impute" not in d.actions
    engine = fresh()                                          # alerted peers are left out
    rows = pd.concat([scores(0, alert=True)] + [scores(0, alert=peer in PEERS[:3], site=peer) for peer in PEERS])
    t = decide(engine, 0, tick(0), rows)[CELL].evidence[0]
    assert (t.release, t.imputation_neighbors) == ("withheld", 1)         # three alerted peers left out
    other = fresh()
    rows = pd.concat([scores(0, alert=True)] + [scores(0, alert=peer == PEERS[0], site=peer) for peer in PEERS])
    t = decide(other, 0, tick(0), rows)[CELL].evidence[0]
    assert (t.release, t.imputation_neighbors, t.released_value) == ("imputed", 3, 281.0)
    engine = fresh()                                          # peers in another unit are left out
    engine.sensors[CELL].units["T_z300m"] = "K"
    verdicts = tick(0, status={"T_z300m": "replay"})
    out = []
    for event_id, v in verdicts:                                   # two peers report temperature in °C
        r = v.reading
        if r.sensor_id in PEERS[:2] and r.quantity == "T_z300m":
            v = v.model_copy(update={"reading": r.model_copy(update={"unit": "C", "value": 7.85})})
        out.append((event_id, v))
    t = decide(engine, 0, out, scores(0))[CELL].evidence[0]
    assert (t.release, t.released_value, t.unit, t.imputation_neighbors) == ("imputed", 281.0, "K", 2)


def network_rows(t, sensors, alarm=True, variable="temperature_c"):
    """Layer 3 rows of one tick in which the network check fired on ``variable`` (no station detector alert)."""
    return pd.DataFrame([{"time": pd.Timestamp(at(t)).tz_localize(None), "site_id": s, "variable": v, "p_value": 0.5,
                          "alert": alarm and v == variable, "station_alert": False, "network_alarm": alarm and v == variable}
                         for s in sensors for v in VARIABLES])


def test_network_alarm_withholds_the_variable_but_counts_against_no_station(engine):
    """A network-wide shift: no station is to blame and no neighbour is a usable reference."""
    p, sensors = engine.policy, [CELL, *PEERS]
    for t in range(p.quarantine_alerts + 2):
        for d in decide(engine, t, tick(t), network_rows(t, sensors)).values():
            assert d.state == "trusted" and d.alert_count_long == 0
            assert d.evidence[0].release == "withheld" and d.evidence[0].imputation_neighbors == 0
            assert [e.release for e in d.evidence[1:]] == ["raw", "raw"]
            assert "Network check alarm on temperature_c" in d.explanation
    t = p.quarantine_alerts + 2
    d = decide(engine, t, tick(t), network_rows(t, sensors, alarm=False))[CELL]
    assert d.evidence[0].release == "raw" and "Network check" not in d.explanation
    assert [(e["payload"]["variable"], e["payload"]["state"]) for e in engine.audit.entries("network_alarm")] == \
        [("temperature_c", "start"), ("temperature_c", "end")]
    engine = fresh()                                          # a station alert during the alarm still counts
    rows = network_rows(0, [CELL, *PEERS])
    rows.loc[(rows.site_id == CELL) & (rows.variable == "temperature_c"), "station_alert"] = True
    ds = decide(engine, 0, tick(0), rows)
    assert ds[CELL].alert_count_short == 1 and "Layer 3 alerted on temperature_c" in ds[CELL].explanation
    assert all(ds[peer].alert_count_short == 0 for peer in PEERS)


def test_verdicts_count_when_they_arrive_and_only_known_sensors_exist(engine, tmp_path):
    decide(engine, 0, tick(0), scores(0))
    old = verdict(CELL, "T_z300m", 280.0, 5, status="replay", stamp=0)
    d = decide(engine, 5, [old] + tick(5), scores(5))[CELL]
    assert d.category == "provenance_failure" and d.provenance_failures_recent == 1
    assert d.evidence[0].provenance_status == "valid" and d.evidence[0].release == "raw"   # tick's own reading was fine
    engine = fresh()                                          # forged records stamped far ahead
    decide(engine, 0, tick(0), scores(0))
    forged = [verdict(CELL, q, 0.0, 1, status=s, stamp=100_000)
              for q, s in (("T_z300m", "bad_signature"), ("RH", "out_of_window"), ("Precip", "bad_signature"))]
    d = decide(engine, 1, forged + tick(1), scores(1))[CELL]
    assert d.provenance_failures_recent == 3 and (d.state, d.cause) == ("quarantined", "provenance")
    assert engine.pending == []
    engine = fresh(audit=AuditLog(tmp_path / 'arrival.sqlite3'))
    engine.on_verdict(*verdict(CELL, "RH", 60, 1))
    engine.on_verdict(*verdict("intruder_1", "RH", 60, 0, status="unknown_sensor"))
    junk = VerifiedReading(schema_version="1.0", reading=None, status="malformed", signature_verified=None,
                           checked_at=T0, raw_message_sha256=b"\1"*32)
    engine.on_verdict(99, junk)
    engine.on_verdict(99, junk)
    assert engine.step(at(0), scores(0).iloc[0:0]) == []
    assert "intruder_1" not in engine.sensors
    (d,) = engine.step(at(1), scores(1).iloc[0:0])
    assert d.sensor_id == CELL and d.evidence[1].provenance_status == "valid"
    assert [e["payload"]["status"] for e in engine.audit.entries("provenance_event")] == ["unknown_sensor", "malformed"]


def test_redelivered_verdicts_are_ignored(engine):
    item = verdict(CELL, "T_z300m", 280.0, 0, status="bad_signature")
    engine.on_verdict(*item)
    engine.on_verdict(*item)
    assert len(engine.pending) == 1 and len(list(engine.audit.entries("provenance_event"))) == 1


def test_ticks_must_increase_and_policy_validation(engine):
    engine.step(at(1), scores(1))
    with pytest.raises(ValueError, match="increase"):
        engine.step(at(0), scores(0))
    with pytest.raises(ValueError):
        TrustPolicy(suspicious_alerts=0)
    with pytest.raises(ValueError):
        TrustPolicy(quarantine_alerts=TrustPolicy().long_window + 1)
    selected = {"T": {"alpha": 1e-4}, "RH": {"alpha": 1e-3}, "Precip": {"alpha": 1e-2}}
    assert alphas_from_selection(selected) == {"temperature_c": 1e-4, "relative_humidity_pct": 1e-3,
                                               "precip_mm_5min": 1e-2}


def test_quantities_match_the_data_configuration():
    from adapters.wegenernet_stations import quantities
    assert {v: q for q, (_, _, v) in quantities().items()} == QUANTITIES


def test_threshold_tool_replicates_the_state_machine():
    """evaluation/layer4_thresholds.py replays thousands of sequences with a vectorised copy of the anomaly
    rule; it must give the same states as ResponseEngine."""
    import numpy as np
    from evaluation.layer4_thresholds import counts, states
    rng = np.random.default_rng(3)
    T, S = 400, 3
    alerted = rng.random((T, S)) < 0.06
    alerted[100:180, 1] = rng.random(80) < 0.5                # an attack-like burst
    scored = rng.random((T, S)) > 0.05
    p = TrustPolicy(short_window=12, suspicious_alerts=3, long_window=36, quarantine_alerts=8, quarantine_exit_alerts=2)
    replica = states(counts(alerted, scored, p.short_window), counts(alerted, scored, p.long_window), p)
    code = {"trusted": 0, "suspicious": 1, "quarantined": 2}
    for s in range(S):
        engine = ResponseEngine(policy=p)
        for t in range(T):                                    # the station reports every tick, as in operation
            rows = scores(t, alert=bool(alerted[t, s])) if scored[t, s] else scores(t).iloc[0:0]
            d = decide(engine, t, tick(t, sensors=[CELL]), rows)[CELL]
            assert code[d.state] == replica[t, s], (s, t)


# ---------------------------------------------------------------- real Layer 1 (signer + verifier)

def test_real_layer1_tamper_and_replay(tmp_path, engine):
    """Production signer and verifier: an in-transit edit and a replay are caught by L1 and override L3."""
    from adapters.dataset import Measurement
    from attacks.scenario import DatasetExperiment
    (tmp_path / "l1").mkdir()
    session = DatasetExperiment(tmp_path / "l1", [CELL, *PEERS], "layer4-test", offline_memory=True)
    try:
        payloads = {}

        def sign_tick(t):
            out = []
            for sensor in (CELL, *PEERS):
                for q, (unit, v) in Q.items():
                    m = Measurement(sensor_id=sensor, observed_at=at(t), quantity=q, value=v + t, unit=unit,
                                    source_id="test", source_record_id=f"{sensor}:{q}:{t}")
                    event_id, event, payload = session.verify(m)
                    payloads[(sensor, q, t)] = payload
                    out.append((event_id, event))
            return out

        for t in range(2):
            d = decide(engine, t, sign_tick(t), scores(t))[CELL]
            assert d.state == "trusted" and d.evidence[0].provenance_status == "valid"
        # Tick 2: the centre's temperature value is altered in transit; the signature is left as signed ...
        from core.provenance.codec import decode_reading, encode_reading
        verdicts = sign_tick(2)
        original = decode_reading(payloads[(CELL, "T_z300m", 2)])
        tampered = encode_reading(original.model_copy(update={"value": original.value + 5.0}))
        event_id, event = session.verifier.verify(tampered, topic=f"sensors/raw/{CELL}")
        assert event.status == "bad_signature"
        d = decide(engine, 2, verdicts + [(event_id, event)], scores(2))[CELL]
        assert d.category == "provenance_failure" and d.state == "trusted"          # one failure: flag only
        assert d.evidence[0].release == "raw" and d.evidence[0].raw_value == 282.0  # the genuine reading flows
        # ... and at tick 3 an authentic tick-0 message is replayed.
        verdicts = sign_tick(3)
        event_id, event = session.verifier.verify(payloads[(CELL, "RH", 0)], topic=f"sensors/raw/{CELL}")
        assert event.status == "replay"
        d = decide(engine, 3, verdicts + [(event_id, event)], scores(3))[CELL]
        assert d.category == "provenance_failure" and "RH=replay" in d.explanation
        assert d.state == "trusted" and d.provenance_failures_recent == 2
        # A third failure within the provenance window (another replay) quarantines the sensor.
        event_id, event = session.verifier.verify(payloads[(CELL, "Precip", 0)], topic=f"sensors/raw/{CELL}")
        d = decide(engine, 4, sign_tick(4) + [(event_id, event)], scores(4))[CELL]
        assert (d.state, d.cause) == ("quarantined", "provenance")
        assert engine.audit.verify()[0]
    finally:
        session.close()


def test_a_compromised_station_cannot_get_its_neighbour_quarantined(tmp_path, engine):
    from adapters.dataset import Measurement
    from attacks.scenario import DatasetExperiment
    from core.provenance.codec import decode_reading, encode_reading
    (tmp_path / "l1").mkdir()
    session = DatasetExperiment(tmp_path / "l1", [CELL, *PEERS], "layer4-framing", offline_memory=True)
    attacker = PEERS[0]
    try:
        for t in range(4):
            verdicts, payloads = [], {}
            for sensor in (CELL, *PEERS):
                for q, (unit, v) in Q.items():
                    m = Measurement(sensor_id=sensor, observed_at=at(t), quantity=q, value=v + t, unit=unit,
                                    source_id="test", source_record_id=f"{sensor}:{q}:{t}")
                    event_id, event, payloads[(sensor, q)] = session.verify(m)
                    verdicts.append((event_id, event))
            if t:
                victim = decode_reading(payloads[(CELL, "T_z300m")])
                junk = encode_reading(victim.model_copy(update={"value": victim.value + 9.0}))
                event_id, event = session.verifier.verify(junk, topic=f"sensors/raw/{attacker}")
                assert event.status == "bad_signature" and "topic_identity_mismatch" in event.findings
                verdicts.append((event_id, event))
            out = decide(engine, t, verdicts, scores(t))
        assert out[CELL].state == "trusted" and out[CELL].provenance_failures_recent == 0
        assert (out[attacker].state, out[attacker].cause) == ("quarantined", "provenance")
        logged = list(engine.audit.entries("provenance_event"))
        assert {e["sensor_id"] for e in logged} == {attacker}
        assert {e["payload"]["claimed_sensor"] for e in logged} == {CELL}
    finally:
        session.close()


def test_transport_resends_are_audited_but_not_counted(tmp_path, engine):
    from adapters.dataset import Measurement
    from attacks.scenario import DatasetExperiment
    (tmp_path / "l1").mkdir()
    session = DatasetExperiment(tmp_path / "l1", [CELL, *PEERS], "layer4-resend", offline_memory=True)
    try:
        first = {}
        for t in range(4):
            verdicts = []
            for sensor in (CELL, *PEERS):
                for q, (unit, v) in Q.items():
                    m = Measurement(sensor_id=sensor, observed_at=at(t), quantity=q, value=v + t, unit=unit,
                                    source_id="test", source_record_id=f"{sensor}:{q}:{t}")
                    event_id, event, payload = session.verify(m)
                    first.setdefault((sensor, q), payload)
                    verdicts.append((event_id, event))
                    if sensor == CELL and q == "RH" and t:
                        resend = session.verifier.verify(payload, topic=f"sensors/raw/{CELL}")
                        assert resend[1].status == "replay" and "duplicate_of_accepted_record" in resend[1].findings
                        verdicts.append(resend)
            d = decide(engine, t, verdicts, scores(t))[CELL]
        assert d.state == "trusted" and d.provenance_failures_recent == 0 and d.category == "nominal"
        assert len([e for e in engine.audit.entries("provenance_event", sensor_id=CELL)]) == 3     # still audited
        old = session.verifier.verify(first[(CELL, "Precip")], topic=f"sensors/raw/{CELL}")
        assert old[1].status == "replay" and "duplicate_of_accepted_record" not in old[1].findings
        d = decide(engine, 4, [old], scores(4))[CELL]
        assert d.category == "provenance_failure" and d.provenance_failures_recent == 1
    finally:
        session.close()


# ---------------------------------------------------------------- audit log

def test_audit_log_is_append_only_and_tamper_evident(tmp_path):
    path = tmp_path / "audit.sqlite3"
    with AuditLog(path) as log:
        for i in range(3):
            log.append(T0, "trust_decision", {"i": i}, sensor_id=CELL)
        assert log.verify() == (True, 3, None)
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            log.db.execute("UPDATE audit_log SET payload = '{}' WHERE seq = 2")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            log.db.execute("DELETE FROM audit_log WHERE seq = 3")
    # An attacker with file access drops the trigger and rewrites an entry: the chain breaks.
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER audit_log_no_update")
    db.execute("""UPDATE audit_log SET payload = '{"i":99}' WHERE seq = 2""")
    db.commit()
    db.close()
    with AuditLog(path) as log:
        assert log.verify() == (False, 1, 2)


# ---------------------------------------------------------------------------------------------- restart safety


from core.response.auditlog import anchor_path, check_anchor, read_anchor, verify_rows  # noqa: E402
from core.response.state import EngineStore  # noqa: E402

ALPHAS = {"temperature_c": 1e-3, "relative_humidity_pct": 1e-3, "precip_mm_5min": 1e-3}


def _quarantine_by_provenance(engine):
    for t, q in enumerate(["T_z300m", "RH", "Precip"]):
        decide(engine, t, tick(t, status={q: "bad_signature"}), scores(t))
    assert (engine.sensors[CELL].state, engine.sensors[CELL].cause) == ("quarantined", "provenance")


def test_restart_keeps_a_provenance_quarantine_and_the_release_cursor(tmp_path):
    with AuditLog(tmp_path / "a.sqlite3") as log, EngineStore(tmp_path / "s.sqlite3") as store:
        engine = ResponseEngine(audit=log, alphas=ALPHAS, store=store)
        _quarantine_by_provenance(engine)
        log.append(at(3), "analyst_release", {"analyst": "a", "reason": "wrong sensor"}, sensor_id=PEERS[0])
        decide(engine, 3, tick(3), scores(3))                       # request read once -> ignored once
    with AuditLog(tmp_path / "a.sqlite3") as log, EngineStore(tmp_path / "s.sqlite3") as store:
        engine = ResponseEngine.restore(store, log, alphas=ALPHAS)   # "restart"
        assert engine.sensors[CELL].state == "quarantined" and engine.last_tick == at(3)
        d = decide(engine, 4, tick(4), scores(4))[CELL]
        assert (d.state, d.cause) == ("quarantined", "provenance")  # still needs an analyst
        assert len(list(log.entries("analyst_release_ignored"))) == 1
        (restored,) = log.entries("engine_restored")
        assert restored["payload"]["quarantined"] == [CELL]
        with pytest.raises(ValueError, match="increase"):
            engine.step(at(4), None)
        assert log.verify()[0]


def test_buffered_verdicts_survive_a_crash_and_redeliveries_stay_deduplicated(tmp_path):
    with AuditLog(tmp_path / "a.sqlite3") as log, EngineStore(tmp_path / "s.sqlite3") as store:
        engine = ResponseEngine(audit=log, alphas=ALPHAS, store=store)
        decide(engine, 0, tick(0), scores(0))
        consumed = tick(1)
        for event_id, v in consumed:
            engine.on_verdict(event_id, v)
        engine.step(at(1), scores(1))
        late = tick(2)
        for event_id, v in late:                                   # acknowledged by L1, then the process dies
            engine.on_verdict(event_id, v)
    with AuditLog(tmp_path / "a.sqlite3") as log, EngineStore(tmp_path / "s.sqlite3") as store:
        engine = ResponseEngine.restore(store, log, alphas=ALPHAS)
        assert len(engine.pending) == len(late)
        for event_id, v in consumed + late:                        # L1 redelivers everything
            engine.on_verdict(event_id, v)
        assert len(engine.pending) == len(late)
        d = {x.sensor_id: x for x in engine.step(at(2), scores(2))}[CELL]
        assert [e.release for e in d.evidence] == ["raw"] * 3
        assert store.pending() == []


def test_restore_refuses_an_audit_log_that_lost_the_saved_head(tmp_path):
    with AuditLog(tmp_path / "a.sqlite3") as log, EngineStore(tmp_path / "s.sqlite3") as store:
        decide(ResponseEngine(audit=log, alphas=ALPHAS, store=store), 0, tick(0), scores(0))
    with AuditLog(tmp_path / "other.sqlite3") as other, EngineStore(tmp_path / "s.sqlite3") as store:
        with pytest.raises(RuntimeError, match="saved head"):
            ResponseEngine.restore(store, other)


# ---------------------------------------------------------------------------------------------- anchor


def _log_with(path, n, key=None):
    with AuditLog(path, anchor_key=key) as log:
        for i in range(n):
            log.append(T0, "trust_decision", {"i": i}, sensor_id=CELL)


def _delete_newest(path, n):
    db = sqlite3.connect(path)
    db.execute("DROP TRIGGER audit_log_no_delete")
    db.execute("DELETE FROM audit_log WHERE seq > (SELECT MAX(seq) FROM audit_log) - ?", (n,))
    db.commit()
    db.close()


def test_anchor_detects_truncation_forged_heads_and_its_own_absence(tmp_path):
    path = tmp_path / "audit.sqlite3"
    _log_with(path, 6)
    assert read_anchor(anchor_path(path))["seq"] == 6
    _delete_newest(path, 2)
    with AuditLog(path) as log:
        assert log.verify() == (True, 4, None)                     # the chain alone cannot tell
        assert log.verify_anchor() == "truncated"
        log.append(T0, "trust_decision", {"i": "new"})             # re-growing the log does not hide it
        log.append(T0, "trust_decision", {"i": "new2"})
        assert log.verify_anchor() == "anchor_mismatch"
    path = tmp_path / "keyed.sqlite3"
    _log_with(path, 3, key="k1")
    with AuditLog(path, anchor_key="k1") as log:
        assert log.verify_anchor() == "ok"
    with AuditLog(path, anchor_key="other") as log:
        assert log.verify_anchor() == "anchor_mismatch"
    anchor_path(path).unlink()
    with AuditLog(path, anchor_key="k1") as log:
        assert log.verify_anchor() == "unanchored"
    assert check_anchor({"seq": 0, "hash": "0" * 64}, lambda s: None, 0) == "ok"


def test_incremental_verification_matches_a_full_pass(tmp_path):
    path = tmp_path / "audit.sqlite3"
    _log_with(path, 10)
    db = sqlite3.connect(path)
    rows = db.execute("SELECT seq, ts, kind, sensor_id, dedup_key, payload, prev_hash, hash FROM audit_log ORDER BY seq").fetchall()
    db.close()
    full = verify_rows(rows)
    ok, count, bad, seq, head = verify_rows(rows[:4])
    assert (ok, count, seq) == (True, 4, 4)
    rest = verify_rows(rows[4:], head, seq + 1)
    assert rest[0] and rest[3:] == full[3:] and count + rest[1] == full[1] == 10
    assert verify_rows(rows[5:], head, seq + 1)[:3] == (False, 0, 6)   # skipping entries is caught
