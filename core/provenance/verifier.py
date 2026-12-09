"""L1b verification: authenticated sequence/chain changes and audit commit atomically."""
import hashlib
import json
import re
from typing import Callable
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.contracts import VerifiedReading
from core.provenance.codec import decode_reading, encode_reading, record_hash, signing_bytes
from core.provenance.keyregistry import KeyRegistry
from core.provenance.replay_protection import ReplayPolicy, require_utc, utc_now

RESEND_MEMORY = 128     # the signer outbox bound: no honest resend is older than this
TOPIC = re.compile(r'sensors/raw/([A-Za-z0-9][A-Za-z0-9_.:-]{0,63})')


def publisher_of(topic: str | None) -> str | None:
    match = TOPIC.fullmatch(topic) if isinstance(topic, str) else None
    return match.group(1) if match else None


class Verifier:
    def __init__(self, registry: KeyRegistry, *, policy: ReplayPolicy | None = None,
                 clock: Callable[[], datetime] = utc_now, max_pending: int = 10000):
        if type(max_pending) is not int or not 1 <= max_pending <= 1000000:
            raise ValueError('invalid pending audit bound')
        self.registry, self.policy, self.clock = registry, policy or ReplayPolicy(), clock
        self.max_pending = max_pending

    def verify(self, payload: bytes, *, topic: str | None = None) -> tuple[int, VerifiedReading]:
        return self._verify(payload, topic, recovery=False)

    def recover(self, payload: bytes) -> tuple[int, VerifiedReading]:
        """Operator path for archived or backlogged records: every check except maximum age."""
        return self._verify(payload, None, recovery=True)

    def _verify(self, payload, topic, *, recovery):
        if type(payload) is not bytes:
            raise TypeError('wire payload must be bytes')
        now = require_utc(self.clock())
        digest = hashlib.sha256(payload).digest()
        try:
            reading = decode_reading(payload)
        except ValueError:
            reading = None
        with self.registry.transaction() as db:
            if db.execute('SELECT COUNT(*) FROM events WHERE delivered=0').fetchone()[0] >= self.max_pending:
                raise BufferError('provenance outbox full; verification did not advance')
            status, signature, findings = 'malformed', None, ('invalid_cbor_envelope',)
            if reading is not None:
                identity = reading.identity[:3]
                key = db.execute('SELECT public,revoked FROM keys WHERE sensor=? AND key_id=?', identity[:2]).fetchone()
                head = db.execute('SELECT next_sequence,previous,timestamp FROM heads WHERE sensor=? AND key_id=? AND stream=?', identity).fetchone()
                if key is None:
                    status, findings = 'unknown_sensor', ('sensor_or_key_not_enrolled',)
                elif key[1]:
                    status, findings = 'revoked_key', ('key_revoked',)
                elif head is None:
                    status, findings = 'unknown_sensor', ('stream_not_enrolled',)
                else:
                    try:
                        Ed25519PublicKey.from_public_bytes(key[0]).verify(reading.signature, signing_bytes(reading))
                    except InvalidSignature:
                        status, signature, findings = 'bad_signature', False, ('ed25519_verification_failed',)
                    else:
                        signature = True
                        time_finding = self.policy.finding(reading.observed_at, now)
                        if recovery and time_finding == 'timestamp_too_old':
                            time_finding = None
                        if topic is not None and topic != f'sensors/raw/{reading.sensor_id}':
                            status, findings = 'chain_anomaly', ('topic_identity_mismatch',)
                        elif reading.sequence == head[0] - 1 and record_hash(reading) == head[1]:
                            status, findings = 'replay', ('sequence_already_consumed', 'duplicate_of_accepted_record')
                        elif reading.sequence < head[0]:
                            # an exact copy of a recently accepted record, still fresh, is a transport resend
                            resend = time_finding is None and db.execute(
                                'SELECT 1 FROM accepted WHERE sensor=? AND key_id=? AND stream=? AND sequence=? AND hash=?',
                                (*identity, reading.sequence, record_hash(reading))).fetchone()
                            status, findings = 'replay', (('sequence_already_consumed', 'duplicate_of_accepted_record')
                                                          if resend else ('sequence_already_consumed',))
                        elif time_finding:
                            status, findings = 'out_of_window', (time_finding,)
                        elif reading.sequence > head[0]:
                            status, findings = 'gap', ('missing_predecessors',)
                        elif reading.prev_hash != head[1]:
                            status, findings = 'chain_anomaly', ('previous_hash_mismatch',)
                        elif head[2] is not None and reading.timestamp < head[2]:
                            status, findings = 'out_of_window', ('timestamp_regression',)
                        elif reading.sequence == 2**63 - 1:
                            status, findings = 'chain_anomaly', ('sequence_exhausted',)
                        else:
                            status, findings = 'valid', ('operator_recovery',) if recovery else ()
                            db.execute('UPDATE heads SET next_sequence=?,previous=?,timestamp=? WHERE sensor=? AND key_id=? AND stream=?',
                                       (reading.sequence + 1, record_hash(reading), reading.timestamp, *identity))
                            db.execute('INSERT OR REPLACE INTO accepted VALUES (?,?,?,?,?)',
                                       (*identity, reading.sequence, record_hash(reading)))
                            db.execute('DELETE FROM accepted WHERE sensor=? AND key_id=? AND stream=? AND sequence<?',
                                       (*identity, reading.sequence - RESEND_MEMORY))
                # flagged even on a bad signature, so Layer 4 blames the publisher
                if topic is not None and topic != f'sensors/raw/{reading.sensor_id}' \
                        and 'topic_identity_mismatch' not in findings:
                    findings = (*findings, 'topic_identity_mismatch')
            verdict = VerifiedReading(schema_version='1.0', reading=reading, status=status,
                                      signature_verified=signature, checked_at=now,
                                      findings=findings, raw_message_sha256=digest,
                                      publisher_id=publisher_of(topic))
            event_id = db.execute('INSERT INTO events(verdict) VALUES (?)', (verdict.model_dump_json(),)).lastrowid
        return event_id, verdict

    def next_sequence(self, identity: tuple[str, str, str]) -> int:
        with self.registry.transaction() as db:
            head = db.execute('SELECT next_sequence FROM heads WHERE sensor=? AND key_id=? AND stream=?',
                              identity).fetchone()
        if head is None:
            raise ValueError('stream not enrolled')
        return head[0]

    def backlog(self, identity: tuple[str, str, str]) -> tuple[bytes, ...]:
        """Distinct payloads journaled as ``gap`` for a stream beyond its head, in sequence order."""
        with self.registry.transaction() as db:
            head = db.execute('SELECT next_sequence FROM heads WHERE sensor=? AND key_id=? AND stream=?',
                              identity).fetchone()
            rows = db.execute('SELECT verdict FROM events WHERE verdict LIKE ? ORDER BY id',
                              ('%"status":"gap"%',)).fetchall()
        if head is None:
            raise ValueError('stream not enrolled')
        found = {}
        for (text,) in rows:
            verdict = VerifiedReading.model_validate_json(text)
            reading = verdict.reading
            if verdict.status == 'gap' and reading.identity[:3] == identity and reading.sequence >= head[0]:
                payload = encode_reading(reading)
                if hashlib.sha256(payload).digest() == verdict.raw_message_sha256:
                    found.setdefault((reading.sequence, payload), None)
        return tuple(payload for _, payload in sorted(found))

    def drain_backlog(self, identity: tuple[str, str, str]) -> list[tuple[int, VerifiedReading]]:
        """Re-verify the stream's gap backlog in order; stops at the next hole."""
        results = []
        for payload in self.backlog(identity):
            results.append(self.recover(payload))
            if results[-1][1].status == 'gap':
                break
        return results

    def accept_loss(self, identity: tuple[str, str, str], *, operator: str,
                    reason: str) -> list[tuple[int, VerifiedReading]]:
        """Operator declares the records before the first backlogged one lost; logged in ``resyncs``."""
        if not operator or not reason:
            raise ValueError('operator and reason are required')
        backlog = self.backlog(identity)
        if not backlog:
            raise ValueError('no gap record beyond the head; nothing to skip to')
        first = decode_reading(backlog[0])
        with self.registry.transaction() as db:
            key = db.execute('SELECT public,revoked FROM keys WHERE sensor=? AND key_id=?', identity[:2]).fetchone()
            head = db.execute('SELECT next_sequence FROM heads WHERE sensor=? AND key_id=? AND stream=?',
                              identity).fetchone()
            if key is None or key[1] or head is None:
                raise ValueError('stream not enrolled or key revoked')
            if first.sequence <= head[0]:
                raise ValueError('no missing records before the backlog')
            try:
                Ed25519PublicKey.from_public_bytes(key[0]).verify(first.signature, signing_bytes(first))
            except InvalidSignature:
                raise ValueError('backlogged record fails its signature') from None
            db.execute('CREATE TABLE IF NOT EXISTS resyncs(id INTEGER PRIMARY KEY AUTOINCREMENT, sensor TEXT, '
                       'key_id TEXT, stream TEXT, skipped_from INTEGER, skipped_to INTEGER, at TEXT, detail TEXT)')
            db.execute('INSERT INTO resyncs(sensor,key_id,stream,skipped_from,skipped_to,at,detail) VALUES (?,?,?,?,?,?,?)',
                       (*identity, head[0], first.sequence, require_utc(self.clock()).isoformat(),
                        json.dumps({'operator': operator, 'reason': reason})))
            db.execute('UPDATE heads SET next_sequence=?,previous=? WHERE sensor=? AND key_id=? AND stream=?',
                       (first.sequence, first.prev_hash, *identity))
        return self.drain_backlog(identity)

    def pending(self, limit: int = 128) -> tuple[tuple[int, VerifiedReading], ...]:
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError('invalid batch limit')
        with self.registry.transaction() as db:
            rows = db.execute('SELECT id,verdict FROM events WHERE delivered=0 ORDER BY id LIMIT ?', (limit,)).fetchall()
        return tuple((event_id, VerifiedReading.model_validate_json(value)) for event_id, value in rows)

    def acknowledge(self, event_id: int) -> None:
        with self.registry.transaction() as db:
            db.execute('UPDATE events SET delivered=1 WHERE id=?', (event_id,))
