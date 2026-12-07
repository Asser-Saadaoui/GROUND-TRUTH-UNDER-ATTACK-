"""The same 2024 test result under three scorings (pipeline5), from the saved test reports only.

Nothing is re-scored and the test stage is not re-run: this reads
reports/pipeline5/test_events.csv and test_by_variable.csv and writes
reports/pipeline5/test_metric_views.csv.

- strict point F1 (ours): every changed point is a positive; a point counts as found only if it
  is alerted itself.
- point-adjusted F1 (common in the time-series anomaly literature): if any point of an attack is
  alerted, every changed point of that attack counts as found. False positives are unchanged.
  This inflates recall (Kim et al., AAAI 2022), and is shown only for comparison.
- event level: share of attacks found at least once, plus the false-alarm rate measured on the
  nominal (attack-free) replay of the same blocks.

    python scripts/p5_metric_views.py
"""
from pathlib import Path

import pandas as pd

REPORTS = Path(__file__).resolve().parents[1] / "reports" / "pipeline5"
POLICIES = ["selected", "selected without network check", "best validation F1, any rule"]


def f1(p, r):
    return 2 * p * r / (p + r) if p + r else 0.0


def views(events, by_var, policy, subset):
    ev = events[(events.policy == policy) & events.detected.notna()]
    row = by_var[(by_var.policy == policy) & (by_var.variable == "all")].iloc[0]
    fp = row.fp                                     # false-positive points over all attacked blocks
    if subset == "without network bias":
        ev = ev[ev.family != "network_bias"]
    positive = ev.changed_points.sum()
    tp = (ev.point_recall * ev.changed_points).sum()
    tp_adj = ev.loc[ev.detected.astype(bool), "changed_points"].sum()
    p, r = tp / (tp + fp), tp / positive
    pa, ra = tp_adj / (tp_adj + fp), tp_adj / positive
    return {"policy": policy, "attacks": subset, "events": len(ev),
            "strict_precision": p, "strict_recall": r, "strict_f1": f1(p, r),
            "point_adjusted_precision": pa, "point_adjusted_recall": ra, "point_adjusted_f1": f1(pa, ra),
            "event_recall": ev.detected.astype(bool).mean(),
            "false_episodes_per_stream_day": row.false_episodes_per_stream_day}


def main():
    events = pd.read_csv(REPORTS / "test_events.csv")
    by_var = pd.read_csv(REPORTS / "test_by_variable.csv")
    rows = [views(events, by_var, pol, sub) for pol in POLICIES for sub in ("all", "without network bias")]
    out = pd.DataFrame(rows)
    out.to_csv(REPORTS / "test_metric_views.csv", index=False)
    print(out.round(3).to_string(index=False))


if __name__ == "__main__":
    main()
