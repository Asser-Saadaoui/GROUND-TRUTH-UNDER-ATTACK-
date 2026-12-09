"""Detector reports from saved results: live scorer memory/latency, and the test under three scorings.

    python scripts/detector_reports.py memory   # loads only LiveScorer in a fresh process: 300 snapshots fill
                                                # the 25-h buffer, 60 are scored -> reports/detection/live_memory.json
    python scripts/detector_reports.py views    # strict point F1 (ours), point-adjusted F1 (inflates recall,
                                                # Kim et al. AAAI 2022; comparison only) and event level, from
                                                # test_events.csv and test_by_variable.csv -> test_metric_views.csv
"""
import argparse
import resource
import time
from pathlib import Path

import numpy as np
import pandas as pd



def rss_mib():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024
    return float("nan")


def memory():
    start = rss_mib()
    from core.detection.common import REPORTS, WORK, load_config, save_json
    from core.detection.data import load_episode
    from core.detection.live import LiveScorer
    cfg = load_config()
    after_imports = rss_mib()
    scorer = LiveScorer.from_disk(cfg)
    after_load = rss_mib()
    ep = load_episode("validation", 5, cfg)
    scorer.recalibrate(ep.starts[0])          # rolling tails + network baseline (every 14 days)
    after_recalibration = rss_mib()
    latency = []
    for t in range(scorer.size + 60):
        tic = time.perf_counter()
        out = scorer.push(ep.starts[t], ep.values[t], ep.flags[t])
        if out is not None:
            latency.append((time.perf_counter() - tic) * 1000)
    report = {
        "rss_mib_python_start": round(start, 1),
        "rss_mib_after_imports": round(after_imports, 1),
        "rss_mib_after_loading_models_reference_tails": round(after_load, 1),
        "rss_mib_after_recalibration": round(after_recalibration, 1),
        "rss_mib_peak": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        "tails_kept_fraction": scorer.fraction,
        "tails_mib_static": round(scorer.tails.nbytes() / 2**20, 2),
        "tails_mib_rolling": round(scorer.rolling.nbytes() / 2**20, 2) if scorer.rolling is not None else 0.0,
        "model_files_mib": {p.name: round(p.stat().st_size / 2**20, 1) for p in sorted((WORK / "models").glob("*.joblib"))},
        "models_used_live": sorted(scorer.needed),
        "scored_snapshots": len(latency),
        "latency_ms_p50": float(np.percentile(latency, 50)),
        "latency_ms_p95": float(np.percentile(latency, 95)),
        "latency_ms_max": float(np.max(latency)),
        "note": "RSS = resident memory of this process (Linux VmRSS); peak from getrusage.",
    }
    save_json(REPORTS / "live_memory.json", report)
    print(report)


REPORTS = Path(__file__).resolve().parents[1] / "reports" / "detection"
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


def metric_views():
    events = pd.read_csv(REPORTS / "test_events.csv")
    by_var = pd.read_csv(REPORTS / "test_by_variable.csv")
    rows = [views(events, by_var, pol, sub) for pol in POLICIES for sub in ("all", "without network bias")]
    out = pd.DataFrame(rows)
    out.to_csv(REPORTS / "test_metric_views.csv", index=False)
    print(out.round(3).to_string(index=False))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report", choices=("memory", "views"))
    {"memory": memory, "views": metric_views}[parser.parse_args().report]()
