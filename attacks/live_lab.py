"""Attack lab: the attacks the console (``attack_lab.app``) can launch on a running ``scripts.attack_lab`` and the queue between them.

The console appends one JSON command per line to ``<audit log>.attacks.jsonl``; the runner owns the file
(it empties it when it starts), reads new lines at every 5-minute tick and writes what it did to the audit log
as ``attack_started`` / ``attack_ended`` entries. Those entries are the simulation's ground truth, labelled
as such: no layer reads them.

Labelled fault injection for evaluating our own detectors on simulated or replayed data only.
"""
from __future__ import annotations

import json
import os
import random
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# kind: (label, where it is applied, what it does / which layer should catch it)
ATTACKS = {
    "bias": ("Constant offset", "source",
             "Adds the magnitude to every reading before signing. The signature is valid: only Layer 3 can see it."),
    "drift": ("Slow drift", "source",
              "The offset grows from 0 to the magnitude over the duration, signed at the source (Layer 3)."),
    "spike": ("Spikes", "source", "Adds the magnitude every third interval, signed at the source (Layer 3)."),
    "freeze": ("Stuck value", "source",
               "Repeats the first attacked value; magnitude ignored. Signed at the source (Layer 3)."),
    "noise": ("Noise", "source", "Adds Gaussian noise with standard deviation = magnitude (Layer 3)."),
    "forge": ("Altered in transit", "transit",
              "Adds the magnitude to the signed record after signing: broken signature (Layer 1). The sensor then resends the genuine record."),
    "replay": ("Replay", "transit",
               "Re-sends an authentic record from an hour earlier at every interval (Layer 1)."),
}
# short name: (source quantity, label, unit, default magnitude)
VARIABLES = {"T": ("T_z300m", "Temperature", "K", 3.0),
             "RH": ("RH", "Humidity", "%", 15.0),
             "Precip": ("Precip", "Precipitation", "mm/5 min", 1.0)}
DURATIONS = (30, 60, 120, 240, 480)         # simulated minutes
MAX_MAGNITUDE = {"T": 30.0, "RH": 100.0, "Precip": 20.0}


def queue_path(db_path) -> Path:
    db_path = Path(db_path)
    return db_path.with_name(db_path.name + ".attacks.jsonl")


def make_command(form, stations):
    """Validate a console form into a queue command; raises ``ValueError`` with a readable message."""
    action = form.get("action", "launch")
    if action == "stop_all":
        return {"action": "stop_all"}
    if action == "stop":
        target = form.get("id", "")
        if not target or len(target) > 32:
            raise ValueError("Which attack should stop?")
        return {"action": "stop", "id": target}
    if action != "launch":
        raise ValueError("Unknown action.")
    kind, variable = form.get("attack", ""), form.get("variable", "")
    if kind not in ATTACKS:
        raise ValueError("Pick an attack.")
    if variable not in VARIABLES:
        raise ValueError("Pick a variable.")
    station = form.get("station", "")
    if station == "random":
        station = random.choice(sorted(stations))
    if station not in stations:
        raise ValueError("Unknown station.")
    try:
        magnitude = float(form.get("magnitude") or VARIABLES[variable][3])
        minutes = int(form.get("minutes") or 60)
    except ValueError:
        raise ValueError("Magnitude and duration must be numbers.") from None
    if not abs(magnitude) <= MAX_MAGNITUDE[variable]:
        raise ValueError(f"Magnitude must be within ±{MAX_MAGNITUDE[variable]:g} {VARIABLES[variable][2]}.")
    if minutes not in DURATIONS:
        raise ValueError("Pick a duration.")
    return {"action": "launch", "id": secrets.token_hex(3), "station": station, "attack": kind,
            "variable": variable, "magnitude": magnitude, "minutes": minutes,
            "requested_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}


def append_command(path, command):
    """One ``write`` on an O_APPEND file: a line is never interleaved with the runner's reads."""
    line = (json.dumps(command, separators=(",", ":")) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)          # no O_CREAT: only a running lab owns the queue
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def read_commands(path):
    try:
        text = Path(path).read_text()
    except FileNotFoundError:
        return []
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


class CommandQueue:
    """The runner's side: create (empty) the queue, then read the lines added since the last poll."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.write_bytes(b"")
        self.offset = 0

    def poll(self):
        with self.path.open("rb") as f:
            f.seek(self.offset)
            data = f.read()
        end = data.rfind(b"\n") + 1                      # leave a half-written last line for the next poll
        self.offset += end
        out = []
        for line in data[:end].splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def close(self):
        self.path.unlink(missing_ok=True)


@dataclass
class Attack:
    """One running attack on one station and quantity; ticks = remaining 5-minute intervals."""
    id: str
    station: str
    kind: str
    variable: str
    magnitude: float
    minutes: int
    ticks: int = 0
    elapsed: int = 0
    anchor: float | None = None
    old_payload: bytes | None = None
    rng: random.Random = field(default_factory=random.Random)

    @classmethod
    def from_command(cls, cmd):
        return cls(id=str(cmd["id"]), station=cmd["station"], kind=cmd["attack"], variable=cmd["variable"],
                   magnitude=float(cmd["magnitude"]), minutes=int(cmd["minutes"]), ticks=int(cmd["minutes"]) // 5,
                   rng=random.Random(str(cmd["id"])))

    @property
    def quantity(self):
        return VARIABLES[self.variable][0]

    @property
    def where(self):
        return ATTACKS[self.kind][1]

    def source_value(self, value):
        """The value the compromised sensor signs instead of ``value``."""
        if self.kind == "bias":
            return value + self.magnitude
        if self.kind == "drift":
            return value + self.magnitude * min(1.0, (self.elapsed + 1) / max(1, self.minutes // 5))
        if self.kind == "spike":
            return value + self.magnitude if self.elapsed % 3 == 0 else value
        if self.kind == "freeze":
            if self.anchor is None:
                self.anchor = value
            return self.anchor
        if self.kind == "noise":
            return value + self.rng.gauss(0.0, abs(self.magnitude))
        return value

    def describe(self):
        unit = VARIABLES[self.variable][2]
        size = "" if self.kind in ("freeze", "replay") else f" {self.magnitude:+g} {unit}"
        return f"{ATTACKS[self.kind][0]}{size} on {VARIABLES[self.variable][1].lower()} for {self.minutes} min"

    def payload(self):
        return {"id": self.id, "attack": self.kind, "variable": self.variable, "magnitude": self.magnitude,
                "minutes": self.minutes, "applied": self.where, "description": self.describe(),
                "label": "simulation ground truth (attack lab); not read by any layer"}
