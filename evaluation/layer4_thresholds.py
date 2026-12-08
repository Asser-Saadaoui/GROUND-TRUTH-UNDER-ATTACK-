"""Layer 4 thresholds measured on the detector's own alerts (docs/layer4-thresholds.md).

The 2023 validation replays (13 two-week episodes, each scored once without and once with attacks;
the replays the detector's selection used) are turned into per-station alert sequences with the frozen
selected rule's station detector: as in Layer 4, the network check's alarms are not counted against
any station (they withhold the variable network-wide and are reported apart). Every candidate
alert-count rule is run over them with Layer 4's state machine:

- nominal replays: false "suspicious" and false "quarantined" entries per station-month, and the
  share of station-time not trusted (values imputed or withheld);
- attacked replays: per station-level attack event, the share of its attacked stations that Layer 4
  quarantines (or marks suspicious) while the attack runs, and the time this takes; quarantines of
  stations no station-level attack touched ("innocent"). Network-bias attacks move every station at
  once: Layer 4 answers them with the network alarm, not with quarantines, so they are reported below;
- network check: false alarms and hours withheld on the nominal replays, and per network-bias attack
  whether and how soon the variable was withheld.

The rule is chosen on validation only (``choose``). The 2024 test replays are then scored once with
it, as the result.

    python -m evaluation.layer4_thresholds     # -> reports/layer4-thresholds.csv, reports/layer4-thresholds.json
"""
from __future__ import annotations

import json
from dataclasses import asdict, replace
from itertools import product

import numpy as np
import pandas as pd

from core.response.trust import TrustPolicy
from core.utils import ROOT, write_json

TICKS_PER_MONTH = 288 * 30.4375
SHORT_WINDOWS = (36, 72)                    # 3 h, 6 h
SUSPICIOUS = (2, 3, 4, 6)
LONG_WINDOWS = (144, 288)                   # 12 h, 24 h
QUARANTINE = (4, 6, 8, 12, 18, 24)
FALSE_QUARANTINE_BUDGET = 0.1               # per station-month on nominal validation replays
FALSE_SUSPICIOUS_BUDGET = 1.0
TIE = 0.01                                  # quarantine shares closer than this count as equal


def candidates():
    for sw, sk, lw, qk in product(SHORT_WINDOWS, SUSPICIOUS, LONG_WINDOWS, QUARANTINE):
        if sk <= sw and qk <= lw and lw >= sw:
            yield TrustPolicy(short_window=sw, suspicious_alerts=sk, trusted_exit_alerts=0,
                              long_window=lw, quarantine_alerts=qk, quarantine_exit_alerts=qk // 3)


def counts(alerted, scored, window):
    """(T, S) number of alerted ticks among each station's last ``window`` scored ticks."""
    T, S = alerted.shape
    out = np.zeros((T, S), np.int16)
    rank = np.cumsum(scored, axis=0)
    for s in range(S):
        a = np.concatenate([[0], np.cumsum(alerted[scored[:, s], s])])
        r = rank[:, s]
        out[:, s] = a[r] - a[np.maximum(r - window, 0)]
    return out


def states(short, long, p):
    """(T, S) states (0 trusted, 1 suspicious, 2 quarantined): the anomaly part of
    ``ResponseEngine._update``, for all stations at once."""
    T, S = short.shape
    state = np.zeros(S, np.int8)
    out = np.empty((T, S), np.int8)
    for t in range(T):
        sh, lo = short[t], long[t]
        q = lo >= p.quarantine_alerts
        new = state.copy()
        new[q] = 2
        new[~q & (state == 2) & (lo <= p.quarantine_exit_alerts)] = 1
        new[~q & (state == 1) & (sh <= p.trusted_exit_alerts)] = 0
        new[~q & (state == 0) & (sh >= p.suspicious_alerts)] = 1
        state = new
        out[t] = state
    return out


def entries(st, level):
    """Number of times the state rises to at least ``level`` (per sequence, summed)."""
    above = st >= level
    return int((above[1:] & ~above[:-1]).sum() + above[0].sum())


def replay_alerts(split, cfg):
    """{episode: {"nominal"|"attacked": (alerted (T,S), scored (T,S)), "<replay>_network": (T,3) alarms,
    "events": [...]}} for the selected rule; alerted = its station detector on any variable."""
    from core.detection import decision
    from core.detection.common import REPORTS, SHORT, WORK, read_json, season_of
    from core.detection.data import episode_plan
    from core.detection.stages import load_tails, p_values_for, rolling_for
    selected = read_json(REPORTS / "selection.json")["selected"]
    names = sorted({selected[v]["model"] for v in SHORT} | {"unsupervised"})
    tails = load_tails()
    out = {}
    for b, _, _ in episode_plan(split, cfg):
        key = f"{split}-{b:02d}"
        with np.load(WORK / split / f"{key}.npz") as d:
            seasons = season_of(d["months"].astype(int))
            rolling = rolling_for(key, cfg, models=set(names))
            item = {"events": json.loads((WORK / split / f"{key}_events.json").read_text())}
            for replay in ("nominal", "attacked"):
                raw = {m: d[f"{replay}|{m}"] for m in names}
                pv = p_values_for(raw, tails, seasons, rolling=rolling)
                net = d[f"{replay}|network"]
                alert = np.zeros(d[f"{replay}|eligible"].shape, bool)
                scored = np.zeros_like(alert)
                network = np.zeros((len(net), 3), bool)
                for v in range(3):
                    pol = selected[SHORT[v]]
                    pvv = {k: a[..., v] for k, a in pv.items()}
                    alert[..., v] = decision.alerts(pol, pvv)          # station detector only (no network score)
                    scored[..., v] = np.isfinite(decision.combined_p(pol, pvv))
                    if pol.get("network_threshold") is not None:
                        network[:, v] = np.isfinite(net[:, v]) & (net[:, v] >= pol["network_threshold"])
                item[replay] = ((alert & scored).any(-1), scored.any(-1))   # Layer 4 gets scored points only
                item[f"{replay}_network"] = network
            out[key] = item
    return out


def evaluate(replays, policies, warm):
    """One row per policy: nominal false entries and attacked-event outcomes."""
    windows = sorted({p.short_window for p in policies} | {p.long_window for p in policies})
    cache = {(k, r): {w: counts(*replays[k][r], w) for w in windows} for k in replays for r in ("nominal", "attacked")}
    rows, per_family = [], []
    for p in policies:
        fs = fq = ticks = not_trusted = 0
        event_rows = []
        innocent_q = innocent_ticks = 0
        for key, item in replays.items():
            c = cache[(key, "nominal")]
            st = states(c[p.short_window], c[p.long_window], p)[warm:]
            fs += entries(st, 1)
            fq += entries(st, 2)
            ticks += st.size
            not_trusted += int((st > 0).sum())
            c = cache[(key, "attacked")]
            st = states(c[p.short_window], c[p.long_window], p)
            attacked = np.zeros(st.shape[1], bool)
            for e in item["events"]:
                if e.get("zero_impact") or e["family"] == "network_bias":
                    continue                    # network-wide: withheld by the network alarm, see network_report
                sites = np.asarray(e["sites"], int)
                attacked[sites] = True
                during = st[e["start"]:e["end"], sites]
                quarantined = (during == 2).any(0)
                suspicious = (during >= 1).any(0)
                first_q = np.argmax(during == 2, axis=0)
                event_rows.append({"family": e["family"], "stations": len(sites),
                                   "quarantined_share": float(quarantined.mean()),
                                   "suspicious_share": float(suspicious.mean()),
                                   "minutes_to_quarantine": (float(np.median(first_q[quarantined])) * 5
                                                             if quarantined.any() else None),
                                   "duration_minutes": e["duration_minutes"]})
            innocent = st[warm:, ~attacked]
            innocent_q += entries(innocent, 2)
            innocent_ticks += innocent.size
        ev = pd.DataFrame(event_rows)
        months = ticks / TICKS_PER_MONTH
        delays = ev.minutes_to_quarantine.dropna()
        rows.append({**{k: v for k, v in asdict(p).items() if k in (
                        "short_window", "suspicious_alerts", "long_window", "quarantine_alerts",
                        "quarantine_exit_alerts")},
                     "false_suspicious_per_station_month": fs / months,
                     "false_quarantines_per_station_month": fq / months,
                     "nominal_time_not_trusted": not_trusted / ticks,
                     "events": len(ev),
                     "events_quarantined_share": float(ev.quarantined_share.mean()),
                     "events_suspicious_share": float(ev.suspicious_share.mean()),
                     "median_minutes_to_quarantine": float(delays.median()) if len(delays) else None,
                     "innocent_quarantines_per_station_month": (innocent_q / (innocent_ticks / TICKS_PER_MONTH)
                                                                if innocent_ticks else None)})
        per_family.append(ev.assign(rule=rule_name(p)))
    return pd.DataFrame(rows), pd.concat(per_family, ignore_index=True)


def network_report(replays, warm):
    """The network check as Layer 4 applies it: false alarms on the nominal replays (each withholds the
    variable at every station while it lasts) and, per network-bias attack, how much of it was withheld."""
    days = sum(len(item["nominal_network"]) - warm for item in replays.values()) / 288
    nominal = {}
    for v in (0, 1):
        runs = steps = 0
        for item in replays.values():
            a = item["nominal_network"][warm:, v]
            runs += int(a[0]) + int((a[1:] & ~a[:-1]).sum())
            steps += int(a.sum())
        nominal[("T", "RH")[v]] = {"false_alarms": runs, "false_alarms_per_month": runs / days * 30.4375,
                                   "hours_withheld": steps / 12}
    attacks = []
    for item in replays.values():
        for e in item["events"]:
            if e["family"] != "network_bias" or e.get("zero_impact"):
                continue
            v = e["variables"][0]
            w = item["attacked_network"][e["start"]:e["end"], v]
            attacks.append({"variable": ("T", "RH")[v], "amplitude": e.get("amplitude"),
                            "hours": e["duration_minutes"] / 60, "withheld": bool(w.any()),
                            "share_of_attack_withheld": float(w.mean()),
                            "minutes_to_alarm": int(np.argmax(w)) * 5 if w.any() else None})
    return {"days": days, "nominal": nominal, "network_bias_attacks": attacks}


def rule_name(p):
    return f"{p.suspicious_alerts}/{p.short_window} | {p.quarantine_alerts}/{p.long_window}"


def choose(table):
    """Within the false-alarm budgets, the rule that quarantines the most of each attack; among
    rules within ``TIE`` of the best share, the fewest false quarantines, then the fastest."""
    ok = table[(table.false_quarantines_per_station_month <= FALSE_QUARANTINE_BUDGET)
               & (table.false_suspicious_per_station_month <= FALSE_SUSPICIOUS_BUDGET)]
    if ok.empty:
        raise RuntimeError("No candidate rule within the false-alarm budgets")
    best = ok.events_quarantined_share.max()
    near = ok[ok.events_quarantined_share >= best - TIE]
    return near.sort_values(["false_quarantines_per_station_month", "median_minutes_to_quarantine"]).iloc[0]


def main():
    from core.detection.common import load_config
    from core.detection.features import cfg_warmup
    cfg = load_config()
    warm = cfg_warmup(cfg)
    policies = list(candidates())
    print(f"validation replays, {len(policies)} candidate rules", flush=True)
    validation = replay_alerts("validation", cfg)
    table, _ = evaluate(validation, policies, warm)
    pick = choose(table)
    chosen = replace(TrustPolicy(), **{k: int(pick[k]) for k in (
        "short_window", "suspicious_alerts", "long_window", "quarantine_alerts", "quarantine_exit_alerts")})
    print("chosen:", rule_name(chosen), flush=True)
    test_replays = replay_alerts("test", cfg)
    test, test_families = evaluate(test_replays, [chosen], warm)
    table.insert(0, "rule", [rule_name(p) for p in policies])
    table.to_csv(ROOT / "reports" / "layer4-thresholds.csv", index=False)
    families = (test_families.groupby("family")
                .agg(events=("family", "size"), quarantined_share=("quarantined_share", "mean"),
                     suspicious_share=("suspicious_share", "mean"),
                     median_minutes_to_quarantine=("minutes_to_quarantine", "median")).reset_index())
    write_json(ROOT / "reports" / "layer4-thresholds.json", {
        "chosen_rule": rule_name(chosen), "policy": asdict(chosen),
        "selection": {"data": "2023 validation replays (nominal and attacked), station detector of the selected "
                              "detector rule (network alarms withhold network-wide and are not counted)",
                      "false_quarantine_budget_per_station_month": FALSE_QUARANTINE_BUDGET,
                      "false_suspicious_budget_per_station_month": FALSE_SUSPICIOUS_BUDGET,
                      "criterion": "largest mean share of attacked stations quarantined during the attack; "
                                   f"ties within {TIE}: fewest false quarantines, then fastest"},
        "validation": table[table.rule == rule_name(chosen)].iloc[0].to_dict(),
        "test_2024": test.iloc[0].to_dict(),
        "test_2024_by_family": families.to_dict(orient="records"),
        "network_check": {"validation": network_report(validation, warm),
                          "test_2024": network_report(test_replays, warm)}})
    print(test.T.to_string())


if __name__ == "__main__":
    main()
