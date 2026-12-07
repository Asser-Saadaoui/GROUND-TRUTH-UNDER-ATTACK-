"""Layer 4 engine state that survives a restart.

``ResponseEngine`` keeps per-sensor alert/failure windows, the tick clock, the analyst-release cursor and
the Layer 1 verdicts buffered for the next tick in memory. Losing them on a restart would silently end
provenance quarantines (which only an analyst may end), drop verdicts that ``ProvenancePipeline`` already
acknowledged, and re-read old release requests. ``EngineStore`` keeps them in a small SQLite file:

* ``inbox``: every buffered verdict, written by ``on_verdict`` **before it returns** (so before Layer 1
  acknowledges the event) and marked consumed in the same transaction that saves the snapshot after the
  tick. Consumed IDs are kept (without the verdict) up to ``keep_ids`` so a redelivery after a restart is
  still recognised as a duplicate.
* ``snapshot``: the engine state after the last completed tick, with the audit head at that moment so a
  restore can check the audit log was not rolled back underneath it.

The store is operational state, not evidence: the audit log stays the record of what was decided.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from core.contracts import VerifiedReading

_SCHEMA = """
CREATE TABLE IF NOT EXISTS inbox (event_id TEXT PRIMARY KEY, arrived INTEGER NOT NULL, verdict TEXT,
                                  consumed INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL);
"""


class EngineStore:
    def __init__(self, path, keep_ids=200_000):
        self.path = Path(path)
        self.keep_ids = keep_ids
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(_SCHEMA)
        self._arrived = self.db.execute("SELECT COALESCE(MAX(arrived), 0) FROM inbox").fetchone()[0]

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------------------------- inbox

    def add(self, event_id, verdict):
        """Persist one buffered verdict (idempotent on ``event_id``)."""
        self._arrived += 1
        self.db.execute("INSERT OR IGNORE INTO inbox VALUES (?, ?, ?, 0)",
                        (json.dumps(event_id), self._arrived, verdict.model_dump_json()))

    def pending(self):
        """Buffered ``(event_id, VerifiedReading)`` in arrival order."""
        return [(json.loads(e), VerifiedReading.model_validate_json(v)) for e, v in self.db.execute(
            "SELECT event_id, verdict FROM inbox WHERE consumed = 0 ORDER BY arrived")]

    def seen(self):
        """Every remembered event ID (buffered or consumed), oldest first."""
        return [json.loads(e) for (e,) in self.db.execute("SELECT event_id FROM inbox ORDER BY arrived")]

    # ------------------------------------------------------------------------------------- snapshot

    def commit_tick(self, consumed, state):
        """After a tick: mark the consumed verdicts and save the snapshot, atomically."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.executemany("UPDATE inbox SET consumed = 1, verdict = NULL WHERE event_id = ?",
                                [(json.dumps(e),) for e in consumed])
            self.db.execute("DELETE FROM inbox WHERE consumed = 1 AND arrived <= ?", (self._arrived - self.keep_ids,))
            self.db.execute("INSERT OR REPLACE INTO snapshot VALUES (1, ?)", (json.dumps(state, default=str),))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def save(self, state):
        self.commit_tick((), state)

    def snapshot(self):
        row = self.db.execute("SELECT state FROM snapshot WHERE id = 1").fetchone()
        return json.loads(row[0]) if row else None
