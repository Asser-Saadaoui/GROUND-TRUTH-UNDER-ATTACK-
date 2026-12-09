"""Layer 4 audit log: append-only SQLite table with its own SHA-256 hash chain.

Every entry stores ``hash = SHA256(prev_hash || canonical JSON of the entry)``; the first entry
chains from 64 zeros. SQLite triggers reject UPDATE and DELETE, so rewriting history through
this database requires dropping the triggers, and any edit made outside SQLite (or after dropping
them) is detected by :meth:`AuditLog.verify`, which recomputes the whole chain.

A chain is internally consistent even after its newest entries are deleted. To catch that, every
append also writes the chain head ``{seq, hash, mac}`` to an **anchor file** (default ``<db>.head``).
:func:`check_anchor` compares the log with it: a log shorter than the anchor, or with a different hash
at the anchored sequence, was truncated or rewritten. ``mac`` is an HMAC-SHA256 of the head under a key
kept outside the database (``CIS_AUDIT_ANCHOR_KEY``); without a key the anchor only protects against
someone who edits the database but not the anchor file. Keep the anchor (or a copy of it) on storage
the database writer cannot rewrite for stronger protection.

``dedup_key`` (unique, optional) makes at-least-once inputs idempotent: Layer 1's
``ProvenancePipeline`` may redeliver a verdict, and the second append is ignored.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

try:  # POSIX advisory lock so concurrent writers never move the anchor backwards
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

GENESIS = "0" * 64
ROW_COLUMNS = "seq, ts, kind, sensor_id, dedup_key, payload, prev_hash, hash"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    seq        INTEGER PRIMARY KEY,
    ts         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    sensor_id  TEXT,
    dedup_key  TEXT UNIQUE,
    payload    TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE INDEX IF NOT EXISTS audit_log_kind_sensor ON audit_log (kind, sensor_id, seq);
"""


def canonical(value) -> str:
    """Deterministic JSON (sorted keys, no whitespace, no NaN) used for hashing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str)


def entry_hash(prev_hash, seq, ts, kind, sensor_id, dedup_key, payload_json) -> str:
    body = canonical({"seq": seq, "ts": ts, "kind": kind, "sensor_id": sensor_id,
                      "dedup_key": dedup_key, "payload": payload_json})
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


def verify_rows(rows, start_prev=GENESIS, start_seq=1):
    """Recompute the chain over ``rows`` (tuples in ``ROW_COLUMNS`` order, ascending ``seq``).

    Start after a previously verified head with ``start_prev``/``start_seq`` to verify incrementally.
    Returns ``(ok, count, first_bad_seq, head_seq, head_hash)``; ``count`` counts verified rows only.
    """
    prev, expected, count = start_prev, start_seq, 0
    for seq, ts, kind, sensor, dedup, payload, prev_hash, digest in rows:
        if seq != expected or prev_hash != prev or entry_hash(prev, seq, ts, kind, sensor, dedup, payload) != digest:
            return False, count, seq, expected - 1, prev
        prev, expected, count = digest, seq + 1, count + 1
    return True, count, None, expected - 1, prev


# ---------------------------------------------------------------------------------------------- anchor


def anchor_path(db_path) -> Path:
    db_path = Path(db_path)
    return db_path.with_name(db_path.name + ".head")


def release_mac(key, sensor_id, analyst, reason, ts):
    """HMAC binding an analyst release request to the shared release token (``CIS_RELEASE_TOKEN``)."""
    key = key.encode() if isinstance(key, str) else key
    return hmac.new(key, canonical([sensor_id, analyst, reason, ts]).encode(), hashlib.sha256).hexdigest()


def anchor_mac(key, seq, digest):
    if not key:
        return None
    key = key.encode() if isinstance(key, str) else key
    return hmac.new(key, f"{seq}:{digest}".encode(), hashlib.sha256).hexdigest()


def read_anchor(path):
    """The anchor file as a dict, or ``None`` if it does not exist or is unreadable."""
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) and isinstance(data.get("seq"), int) else None
    except (OSError, ValueError):
        return None


def write_anchor(path, seq, digest, key=None):
    """Atomically advance the anchor to ``(seq, digest)``; never moves it backwards."""
    path = Path(path)
    with open(path.with_name(path.name + ".lock"), "a") as lock:
        if fcntl is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        current = read_anchor(path)
        if current is not None and current["seq"] >= seq:
            return
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(canonical({"seq": seq, "hash": digest, "mac": anchor_mac(key, seq, digest)}))
        os.replace(tmp, path)


def check_anchor(anchor, hash_at, chain_len, key=None):
    """Compare a verified chain with its anchor.

    ``hash_at(seq)`` returns the stored hash at ``seq`` (or ``None``); ``chain_len`` is the number of
    verified entries. Returns one of ``ok``, ``unanchored`` (no anchor file), ``anchor_mismatch``
    (MAC or hash disagrees: anchor or log forged) or ``truncated`` (log shorter than the anchor).
    """
    if anchor is None:
        return "unanchored"
    seq, digest = anchor["seq"], anchor.get("hash")
    if key and not hmac.compare_digest(str(anchor.get("mac") or ""), anchor_mac(key, seq, digest)):
        return "anchor_mismatch"
    if seq > chain_len:
        return "truncated"
    if seq > 0 and hash_at(seq) != digest:
        return "anchor_mismatch"
    return "ok"


# ---------------------------------------------------------------------------------------------- log


class AuditLog:
    """Append-only, hash-chained audit trail.

    Several processes may append (the Layer 4 engine and the dashboard's analyst releases): each append
    reads the chain head and inserts inside one ``BEGIN IMMEDIATE`` transaction, so the chain stays linear.
    ``anchor``: path of the head anchor file (default ``<db>.head``; ``False`` disables anchoring).
    ``anchor_key``: HMAC key for the anchor (default: ``CIS_AUDIT_ANCHOR_KEY``).
    """

    def __init__(self, path, anchor=None, anchor_key=None):
        self.path = Path(path)
        self.anchor = None if anchor is False else Path(anchor) if anchor else anchor_path(self.path)
        self.anchor_key = anchor_key if anchor_key is not None else (os.environ.get("CIS_AUDIT_ANCHOR_KEY") or None)
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(_SCHEMA)

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def head(self):
        row = self.db.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return (row[0], row[1]) if row else (0, GENESIS)

    def hash_at(self, seq):
        row = self.db.execute("SELECT hash FROM audit_log WHERE seq = ?", (seq,)).fetchone()
        return row[0] if row else None

    def append(self, ts, kind, payload, sensor_id=None, dedup_key=None):
        """Append one entry; returns its sequence number, or ``None`` if ``dedup_key`` was already logged."""
        payload_json = canonical(payload)
        ts = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if dedup_key is not None and self.db.execute(
                    "SELECT 1 FROM audit_log WHERE dedup_key = ?", (dedup_key,)).fetchone():
                self.db.execute("ROLLBACK")
                return None
            seq, prev = self.head()
            seq += 1
            digest = entry_hash(prev, seq, ts, kind, sensor_id, dedup_key, payload_json)
            self.db.execute("INSERT INTO audit_log VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (seq, ts, kind, sensor_id, dedup_key, payload_json, prev, digest))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        if self.anchor is not None:
            write_anchor(self.anchor, seq, digest, self.anchor_key)
        return seq

    def entries(self, kind=None, sensor_id=None, after=0):
        """Yield entries as dicts (payload decoded), in sequence order, with ``seq > after``."""
        query, args = f"SELECT {ROW_COLUMNS} FROM audit_log", []
        clauses = ["seq > ?"]
        args.append(after)
        for column, value in (("kind", kind), ("sensor_id", sensor_id)):
            if value is not None:
                clauses.append(f"{column} = ?")
                args.append(value)
        query += " WHERE " + " AND ".join(clauses)
        for row in self.db.execute(query + " ORDER BY seq", args):
            yield dict(zip(("seq", "ts", "kind", "sensor_id", "dedup_key", "payload", "prev_hash", "hash"),
                           (*row[:5], json.loads(row[5]), *row[6:])))

    def verify(self):
        """Recompute the chain. Returns ``(ok, count, first_bad_seq)``."""
        with closing(self.db.cursor()) as cur:
            ok, count, bad, _, _ = verify_rows(cur.execute(f"SELECT {ROW_COLUMNS} FROM audit_log ORDER BY seq"))
        return ok, count, bad

    def verify_anchor(self):
        """Chain check plus anchor check: ``ok``, ``broken``, ``truncated``, ``anchor_mismatch`` or ``unanchored``."""
        ok, count, _ = self.verify()
        if not ok:
            return "broken"
        if self.anchor is None:
            return "unanchored"
        return check_anchor(read_anchor(self.anchor), self.hash_at, count, self.anchor_key)
