import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from core.contracts import (
    FeatureGroup, FeatureValue, FeatureWindow, Location, ProcessedReading,
    ReferenceObservation, SignedReading, VerifiedReading,
)


def rejected(build, case):
    try:
        build()
    except ValidationError:
        return
    pytest.fail(f"accepted {case!r}")


MALFORMED_SIGNED = [
    ("value", "25.5"), ("value", 25), ("value", True), ("value", float("nan")), ("value", float("inf")), ("value", []),
    ("sequence", -1), ("sequence", 2**63), ("sequence", True), ("sequence", "1"), ("sequence", 1.5),
    ("sequence", None),
    ("timestamp", "2026-10-19T12:00:00Z"), ("timestamp", "2026-10-19T12:00:00.000000"),
    ("timestamp", "2026-10-19T12:00:00.000000+00:00"), ("timestamp", "2026-02-30T12:00:00.000000Z"),
    ("timestamp", "2026-10-19T12:00:60.000000Z"), ("timestamp", 1234567890),
    ("sensor_id", ""), ("sensor_id", "../keys"), ("sensor_id", "x" * 65), ("unit", ""), ("unit", "C\n"),
    ("key_id", 1), ("schema_version", "2.0"), ("signature", bytes(63)), ("signature", "ff" * 63),
    ("signature", "AA" * 64), ("prev_hash", bytes(31)), ("prev_hash", bytearray(32)),
]


def test_signed_reading_rejects_malformed_or_missing_fields(reading_data):
    for field, value in MALFORMED_SIGNED:
        rejected(lambda: SignedReading(**{**reading_data, field: value}), (field, value))
    for field in reading_data:
        rejected(lambda: SignedReading(**{k: v for k, v in reading_data.items() if k != field}), f"without {field}")
    for name in ("attack_label", "is_attack", "unexpected"):
        rejected(lambda: SignedReading(**reading_data, **{name: True}), name)


def test_signed_reading_keeps_missing_values_extremes_and_unknown_units(reading_data):
    for field, value in (("value", None), ("value", -999.0), ("value", 1000000.0), ("sequence", 0),
                         ("sequence", 2**63 - 1), ("unit", "unknown-unit")):
        assert getattr(SignedReading(**{**reading_data, field: value}), field) == value


def test_json_roundtrips_preserve_bytes_timestamps_and_evidence(reading, window_data):
    encoded = reading.model_dump_json()
    assert json.loads(encoded)["signature"] == "00" * 64
    assert SignedReading.model_validate_json(encoded) == reading
    assert isinstance(reading.model_dump()["signature"], bytes)
    window = FeatureWindow(**window_data)
    restored = FeatureWindow.model_validate_json(window.model_dump_json())
    assert restored == window and restored.readings[0].provenance.reading.value == 25.5


def test_contracts_are_frozen(reading, verified, processed, window_data):
    window = FeatureWindow(**window_data)
    for instance, field, value in ((reading, "value", 100.0), (verified, "status", "bad_signature"),
                                   (processed, "normalized_value", 100.0), (window, "readings", ())):
        rejected(lambda: setattr(instance, field, value), (type(instance).__name__, field))
    assert isinstance(window.readings, tuple)


def test_only_valid_readings_with_a_value_reach_analysis(reading, reading_data):
    def event(status, verdict, item=reading):
        return VerifiedReading(schema_version="1.0", reading=item, status=status,
                               signature_verified=verdict, checked_at="2026-10-19T12:00:02Z")
    for status, verdict in (("valid", True), ("bad_signature", False), ("unknown_sensor", None), ("replay", True),
                            ("gap", True), ("out_of_window", True), ("chain_anomaly", True), ("revoked_key", None)):
        assert event(status, verdict).analysis_eligible == (status == "valid")
    for status, verdict in (("valid", False), ("valid", None), ("bad_signature", True), ("unknown_sensor", True),
                            ("replay", False), ("gap", None), ("revoked_key", True)):
        rejected(lambda: event(status, verdict), (status, verdict))
    assert not event("valid", True, SignedReading(**{**reading_data, "value": None})).analysis_eligible


def test_malformed_event_has_bounded_evidence():
    event = VerifiedReading(schema_version="1.0", reading=None, status="malformed",
                            signature_verified=None, checked_at="2026-10-19T12:00:02Z",
                            findings=("decode_error",), raw_message_sha256=bytes(32))
    assert not event.analysis_eligible
    assert VerifiedReading.model_validate_json(event.model_dump_json()) == event
    for changes in ({"raw_message_sha256": None}, {"signature_verified": False}, {"status": "valid"}):
        rejected(lambda: VerifiedReading.model_validate({**event.model_dump(), **changes}), changes)


def test_rejected_reading_is_kept_but_never_normalized(verified, reading):
    for data in ({"normalized_value": 2.0}, {"normalized_unit": "C"}):
        rejected(lambda: ProcessedReading(provenance=verified, **data), data)
    event = VerifiedReading(schema_version="1.0", reading=reading, status="bad_signature",
                            signature_verified=False, checked_at="2026-10-19T12:00:02Z")
    assert ProcessedReading(provenance=event).provenance.reading == reading
    rejected(lambda: ProcessedReading(provenance=event, normalized_value=25.5, normalized_unit="C"), "normalized")


def test_window_is_causal_and_timezone_explicit(window_data, processed):
    late = ProcessedReading(provenance=VerifiedReading.model_validate(
        {**processed.provenance.model_dump(), "checked_at": "2026-10-19T12:01:01Z"}))
    ref = dict(source_id="synthetic_reference", observed_at="2026-10-19T12:00:01Z",
               available_at="2026-10-19T12:00:02Z", quantity="temperature", value=24.0, unit="C")
    for changes in (
        {"start": "2026-10-19T12:01:00Z"},                                        # empty window
        {"end": "2026-10-19T12:00:00Z"},                                          # end before start
        {"as_of": "2026-10-19T12:00:59Z"},                                        # decided before the end
        {"end": "2026-10-19T12:00:01Z"}, {"start": "2026-10-19T12:00:02Z"},       # reading on the end / outside
        {"readings": (processed, processed)}, {"readings": (late,)},             # duplicate, verified too late
        {"reference_data": (ReferenceObservation(**{**ref, "observed_at": "2026-10-19T12:01:00Z"}),)},
        {"reference_data": (ReferenceObservation(**{**ref, "available_at": "2026-10-19T12:01:01Z"}),)},
        {"start": datetime(2026, 10, 19, 12)}, {"start": "2026-10-19T12:00:00"}, {"start": 1000},
        {"attack_label": "spike"},
    ):
        rejected(lambda: FeatureWindow(**{**window_data, **changes}), changes)
    assert FeatureWindow(**{**window_data, "start": "2026-10-19T12:00:01Z"}).readings
    window = FeatureWindow(**{**window_data, "start": "2026-10-19T13:00:00+01:00"})
    assert window.start == datetime(2026, 10, 19, 12, tzinfo=timezone.utc)


def test_feature_groups_show_absence_without_fake_features(window_data):
    window = FeatureWindow(**window_data)
    assert window.temporal_features.availability == "not_computed" and window.spatial_features.values == ()
    assert FeatureGroup(availability="unavailable", reason="no_geography").values == ()
    feature = FeatureValue(name="mean", value=2.0, unit="C")
    for data in ({"values": (feature,)}, {"availability": "available"}, {"availability": "unavailable"},
                 {"availability": "available", "values": (feature, feature)}):
        rejected(lambda: FeatureGroup(**data), data)
    assert FeatureGroup(availability="available", values=(feature,)).values == (feature,)


def test_invalid_locations_rejected():
    for coordinates in ({"latitude": 91.0, "longitude": 0.0}, {"latitude": 0.0, "longitude": -181.0},
                        {"latitude": float("nan"), "longitude": 0.0}, {"latitude": "36.0", "longitude": 10.0}):
        rejected(lambda: Location(**coordinates), coordinates)
