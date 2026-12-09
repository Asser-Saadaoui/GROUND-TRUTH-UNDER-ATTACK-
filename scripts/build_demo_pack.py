"""Build the data pack the Docker demo needs (models, compact calibration, demo days of WegenerNet data).

    python -m scripts.build_demo_pack [--day 2024-03-05] [--days 3] [--out dist/demo-pack.tar.gz]

Publish the archive (e.g. as a GitHub release asset) and set DEMO_PACK_URL and DEMO_PACK_SHA256 in .env.
WegenerNet and GeoSphere Austria data are CC BY 4.0: keep the attribution file that goes into the pack.
"""
import argparse
import hashlib
import json
import tarfile
import tempfile
from pathlib import Path

import numpy as np

from core.detection.calibration import Tails
from core.detection.common import REPORTS, WORK, load_config, read_json
from core.detection.detector import block_start
from core.utils import ROOT, config

ATTRIBUTION = """Data in this pack
- WegenerNet Feldbach Region, Level 2 base data v8 (Wegener Center, University of Graz), CC BY 4.0.
- GeoSphere Austria TAWES 10-minute station data (klima-v2-10min), CC BY 4.0.
Models, calibration tails and score history were derived from these data by this project.
"""


def pack_files(day, days):
    """Repository-relative files the replay demo reads for ``days`` days starting at ``day``."""
    data_cfg = config("config/data.yaml")
    cache = Path(data_cfg["cache"])
    selected = read_json(REPORTS / "selection.json")["selected"]
    models = sorted({s["model"] for s in selected.values()} - {"unsupervised"})
    files = [cache / "manifest.json", cache / "selection.parquet",
             WORK.relative_to(ROOT) / "reference.joblib", WORK.relative_to(ROOT) / "network_baselines.json"]
    files += [WORK.relative_to(ROOT) / "models" / f"{m}_{v}.joblib" for m in models for v in ("T", "RH", "Precip")]
    first = np.datetime64(day, "D")
    files += [cache / f"{first - np.timedelta64(k, 'D')}.npz" for k in (2, 1)]          # detector prefill
    cfg = load_config()
    n_blocks = cfg["calibration"]["rolling_days"] // cfg["episode_days"]
    blocks = {block_start(first + np.timedelta64(k, "D"), cfg["episode_days"]) for k in range(-2, days)}
    for block in blocks:                                                                  # rolling tails
        files += [WORK.relative_to(ROOT) / "bank" / f"{block - np.timedelta64(cfg['episode_days'] * i, 'D')}.npz"
                  for i in range(1, n_blocks + 1)]
    raw = sorted(ROOT.glob(data_cfg["source_glob"]))
    for k in range(days):
        stamp = str(first + np.timedelta64(k, "D"))
        files += [p.relative_to(ROOT) for p in raw if p.name.endswith(f"{stamp}.nc")]
    files += [p.relative_to(ROOT) for p in sorted((ROOT / "data/external/geosphere").glob("*"))]
    missing = [str(f) for f in files if not (ROOT / f).is_file()]
    if missing:
        raise FileNotFoundError(f"missing for the pack: {missing}")
    return sorted(set(files))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--day", default="2024-03-05")
    parser.add_argument("--days", type=int, default=3)
    parser.add_argument("--out", type=Path, default=ROOT / "dist" / "demo-pack.tar.gz")
    args = parser.parse_args()
    files = pack_files(args.day, args.days)
    cfg = load_config()
    selected = read_json(REPORTS / "selection.json")["selected"]
    needed = {s["model"] for s in selected.values()} | {"unsupervised"}
    tails = Tails.load(WORK / "calibration" / "tails.npz", models=needed).compact(cfg["live"]["tail_fraction"])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td, tarfile.open(args.out, "w:gz") as tar:
        compact = Path(td) / "tails.npz"
        tails.save(compact)
        tar.add(compact, arcname=str((WORK / "calibration" / "tails.npz").relative_to(ROOT)))
        for f in files:
            tar.add(ROOT / f, arcname=str(f))
        info = Path(td) / "PACK.json"
        info.write_text(json.dumps({"day": args.day, "days": args.days, "files": [str(f) for f in files]}, indent=1))
        tar.add(info, arcname="data/PACK.json")
        notice = Path(td) / "ATTRIBUTION.txt"
        notice.write_text(ATTRIBUTION)
        tar.add(notice, arcname="data/ATTRIBUTION.txt")
    digest = hashlib.sha256(args.out.read_bytes()).hexdigest()
    print(json.dumps({"pack": str(args.out), "bytes": args.out.stat().st_size, "sha256": digest,
                      "files": len(files) + 3}, indent=2))


if __name__ == "__main__":
    main()
