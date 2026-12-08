"""Metrics: point, event, family and false-alarm scores.

Point level (one point = one station, one variable, one 5-min step):
- TP: alert on a value the attack actually changed; FP: alert on an unchanged value
- recall = TP / all changed eligible points (unscored points count as misses)
- precision = TP / (TP + FP); F1 from both. Precision depends on how many
  attacks we injected (synthetic prevalence), so it is not a deployment number.
- no point adjustment: one hit does not mark the whole event as found.

False alarms on NOMINAL replays (same weather, no attacks):
- false episode = start of a run of consecutive alerts on one stream
- rate = false episodes / (eligible stream-steps / 288), i.e. per stream-day

Event level: an event is detected if any of its changed points is alerted
during the event; delay = minutes from onset to the first such alert.
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import average_precision_score

STEPS_PER_DAY = 288


def ratio(a, b):
    return float(a / b) if b else None


def point_counts(alert, changed, eligible, scored):
    """All inputs (T, S) bool. Returns integer counts."""
    a = alert & eligible
    return {"tp": int((a & changed).sum()), "fp": int((a & ~changed).sum()),
            "positive": int((changed & eligible).sum()), "negative": int((~changed & eligible).sum()),
            "scored": int((scored & eligible).sum()), "eligible": int(eligible.sum())}


def false_episodes(alert, eligible):
    a = alert & eligible
    start = a.copy()
    start[1:] &= ~a[:-1]
    return {"false_episodes": int(start.sum()), "nominal_eligible": int(eligible.sum()),
            "false_points": int(a.sum())}


def summarize(c):
    out = dict(c)
    if "tp" in c:
        tp, fp, pos = c["tp"], c["fp"], c["positive"]
        out.update(precision=ratio(tp, tp + fp), recall=ratio(tp, pos),
                   f1=ratio(2 * tp, 2 * tp + fp + (pos - tp)), coverage=ratio(c["scored"], c["eligible"]))
    if "false_episodes" in c:
        out["false_episodes_per_stream_day"] = ratio(c["false_episodes"], c["nominal_eligible"] / STEPS_PER_DAY)
        out["false_alert_share_nominal"] = ratio(c["false_points"], c["nominal_eligible"])
    return out


def add(total, part):
    for k, v in part.items():
        total[k] = total.get(k, 0) + v
    return total


def event_rows(events, alert, changed, eligible, step_minutes=5):
    """alert/changed/eligible: (T, S, 3) bool. One row per event."""
    rows = []
    for e in events:
        a, b = e["start"], e["end"]
        ix = np.ix_(np.arange(a, b), e["sites"], e["variables"])
        ch = changed[ix] & eligible[ix]
        al = alert[ix] & eligible[ix]
        hit = al & ch
        n_changed = int(ch.sum())
        detected = bool(hit.any()) if n_changed else None
        first = np.flatnonzero(hit.any(axis=(1, 2)))
        rows.append({"id": e["id"], "family": e["family"], "variables": e["variables"],
                     "stations": len(e["sites"]), "duration_minutes": (b - a) * step_minutes,
                     "amplitude": e.get("amplitude"), "radius_m": e.get("radius_m", 0),
                     "changed_points": n_changed, "detected": detected,
                     "delay_minutes": int(first[0] * step_minutes) if len(first) else None,
                     "point_recall": ratio(int(hit.sum()), n_changed),
                     "alerted_stations": int((hit.any(axis=0)).sum()),
                     "affected_stations": int(ch.any(axis=0).sum())})
    return rows


def average_precision(score, labels):
    ok = np.isfinite(score)
    y = labels[ok]
    if not y.any() or y.all():
        return None
    return float(average_precision_score(y, score[ok]))
