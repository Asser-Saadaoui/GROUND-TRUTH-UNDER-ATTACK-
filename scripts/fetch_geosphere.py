"""Download the independent reference stations for the detector's network check.

GeoSphere Austria (the national weather service) runs its own TAWES stations next to
WegenerNet. Two of them stand inside the WegenerNet area (Feldbach, Bad Gleichenberg),
three within 30 km (Fürstenfeld, Gleisdorf, Bad Radkersburg). An attacker who controls
the WegenerNet feed cannot shift them, so they can reveal a bias applied to the whole
network, which no WegenerNet-internal reference can see.

Source: GeoSphere Austria Data Hub, dataset "klima-v2-10min" (10-minute station data,
open data, CC BY 4.0). Only station ids and dates are sent.

    python scripts/fetch_geosphere.py            # 2022-01 .. 2024-12, skips months already saved
    python scripts/fetch_geosphere.py --check    # print what is on disk

Output: data/external/geosphere/klima-v2-10min_<YYYY-MM>.csv.gz (one file per month).
"""
from __future__ import annotations

import argparse
import time
import urllib.request
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "external" / "geosphere"
URL = "https://dataset.api.hub.geosphere.at/v1/station/historical/klima-v2-10min"
STATIONS = {19205: "Feldbach", 19204: "Bad Gleichenberg", 16601: "Fürstenfeld",
            16501: "Gleisdorf", 20903: "Bad Radkersburg"}
PARAMETERS = ["tl", "rf", "rr", "tl_flag", "rf_flag", "rr_flag"]


def month_url(year, month):
    start = pd.Timestamp(year=year, month=month, day=1)
    end = start + pd.offsets.MonthEnd(0) + pd.Timedelta(hours=23, minutes=50)
    q = (f"?parameters={','.join(PARAMETERS)}&station_ids={','.join(map(str, STATIONS))}"
         f"&start={start:%Y-%m-%dT%H:%M}&end={end:%Y-%m-%dT%H:%M}&output_format=csv")
    return URL + q


def fetch(years=(2022, 2023, 2024), pause=2.0):
    OUT.mkdir(parents=True, exist_ok=True)
    for year in years:
        for month in range(1, 13):
            path = OUT / f"klima-v2-10min_{year}-{month:02d}.csv.gz"
            if path.exists():
                continue
            for attempt in range(4):
                try:
                    with urllib.request.urlopen(month_url(year, month), timeout=120) as r:
                        text = r.read().decode("utf-8")
                    break
                except Exception as exc:          # network hiccup or rate limit: wait and retry
                    print(f"{year}-{month:02d}: {exc}; retry in {10 * (attempt + 1)} s", flush=True)
                    time.sleep(10 * (attempt + 1))
            else:
                raise RuntimeError(f"could not download {year}-{month:02d}")
            tmp = path.with_suffix(".tmp")
            pd.read_csv(pd.io.common.StringIO(text)).to_csv(tmp, index=False, compression="gzip")
            tmp.rename(path)
            print(f"{year}-{month:02d}: saved {path.name}", flush=True)
            time.sleep(pause)


def check():
    files = sorted(OUT.glob("klima-v2-10min_*.csv.gz"))
    print(f"{len(files)} monthly files in {OUT}")
    if files:
        d = pd.concat(pd.read_csv(f) for f in files)
        print(d.groupby("station")[["tl", "rf", "rr"]].count())


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    check() if a.check else fetch()
