"""Configuration, paths and small shared helpers."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

import numpy as np
import yaml

from core.utils import ROOT, json_safe, write_json

VARIABLES = ("temperature_c", "relative_humidity_pct", "precip_mm_5min")
SHORT = ("T", "RH", "Precip")
UNITS = ("degC", "percent", "mm/5min")
SEASONS = ("DJF", "MAM", "JJA", "SON")

CONFIG_PATH = ROOT / "config" / "detection.yaml"
WORK = ROOT / "data" / "processed" / "detection"   # large arrays and models (gitignored)
REPORTS = ROOT / "reports" / "detection"            # small JSON / CSV / PNG results


def load_config(path=CONFIG_PATH) -> dict:
    return yaml.safe_load(Path(path).read_text())


def steps(cfg: dict, minutes: float) -> int:
    """Convert a duration in minutes to a number of 5-min steps."""
    return int(round(float(minutes) / cfg["step_minutes"]))


def season_of(months: np.ndarray) -> np.ndarray:
    """0=DJF, 1=MAM, 2=JJA, 3=SON."""
    return ((np.asarray(months) % 12) // 3).astype(np.int8)


def code_hash() -> str:
    """Hash of the pipeline code, the loader and the pipeline config."""
    h = hashlib.sha256()
    files = sorted((ROOT / "core" / "detection").glob("*.py")) + [ROOT / "adapters" / "wegenernet.py", CONFIG_PATH]
    for p in files:
        h.update(str(p.relative_to(ROOT)).encode())
        h.update(p.read_bytes())
    return h.hexdigest()


def file_hash(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 23), b""):
            h.update(block)
    return h.hexdigest()


def log(message: str):
    stamp = time.strftime("%H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    with open(REPORTS / "run_log.txt", "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")


def save_json(path, value):
    write_json(path, value)


def read_json(path):
    return json.loads(Path(path).read_text())


def set_threads(cfg):
    n = str(cfg.get("threads", 8))
    for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS"):
        os.environ.setdefault(key, n)


__all__ = ["VARIABLES", "SHORT", "UNITS", "SEASONS", "ROOT", "WORK", "REPORTS", "CONFIG_PATH",
           "load_config", "steps", "season_of", "code_hash", "file_hash", "log", "save_json",
           "read_json", "json_safe", "set_threads"]
