"""Memory and latency of the deployed live scorer, measured in a fresh process.

The test stage reports the peak memory of the process that ran every stage. Deployment
runs only `core.detection.live.LiveScorer`, so this script loads it alone, pushes 360
snapshots of a nominal validation episode (300 to fill the 25-h buffer, then 60 scored
ones) and writes reports/detection/live_memory.json.

    python scripts/detector_live_memory.py
"""
import resource
import time
from pathlib import Path

import numpy as np


def rss_mib():
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024
    return float("nan")


def main():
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


if __name__ == "__main__":
    main()
