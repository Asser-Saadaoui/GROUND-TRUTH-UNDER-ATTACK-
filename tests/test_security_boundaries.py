"""Regression tests for evidence retention and analytical input boundaries."""
import json

import pytest
from pydantic import ValidationError

from core.contracts import FeatureValue, FeatureWindow, ProcessedReading, ReferenceObservation, SignedReading, VerifiedReading


def verdict(reading, status="valid", verified=True):
    return VerifiedReading(schema_version="1.0", reading=reading, status=status,
                           signature_verified=verified, checked_at="2026-10-19T12:00:02Z")


def test_evidence_is_kept_exactly_but_never_analysed_without_validation(window_data, reading, reading_data):
    huge = verdict(SignedReading(**{**reading_data, "value": 999999.0}))       # a valid signature is no range check
    assert huge.reading.value == 999999.0 and not ProcessedReading(provenance=huge).ready_for_analysis
    rejected = ProcessedReading(provenance=verdict(reading, "bad_signature", False))
    window = FeatureWindow(**{**window_data, "readings": (rejected,)})
    assert window.readings[0].provenance.status == "bad_signature" and not window.readings[0].ready_for_analysis
    malformed = VerifiedReading(schema_version="1.0", reading=None, status="malformed", signature_verified=None,
                                checked_at="2026-10-19T12:00:02Z", raw_message_sha256=bytes(32))
    with pytest.raises(ValidationError):
        FeatureWindow(**{**window_data, "readings": (ProcessedReading(provenance=malformed),)})
    raw = SignedReading(**{**reading_data, "value": 77.0, "unit": "F"})
    derived = ProcessedReading(provenance=verdict(raw), normalized_value=25.0, normalized_unit="C")
    assert derived.provenance.reading.model_dump_json() == raw.model_dump_json()


def test_trust_boundary_revalidates_copies_nested_json_and_feature_values(reading, verified, window_data):
    with pytest.raises(ValidationError):                                        # model_copy skips validation
        VerifiedReading.model_validate({**verified.model_dump(), "reading": reading.model_copy(update={"sequence": -1})})
    payload = FeatureWindow(**window_data).model_dump(mode="json")
    payload["readings"][0]["provenance"]["reading"]["attack_label"] = "spike"
    with pytest.raises(ValidationError):
        FeatureWindow.model_validate_json(json.dumps(payload))
    for value in (True, 3, "3.0", float("nan"), float("inf")):
        with pytest.raises(ValidationError):
            FeatureValue(name="mean", value=value)


def test_window_accepts_other_streams_and_available_references(window_data, reading_data, processed):
    other = ProcessedReading(provenance=verdict(SignedReading(**{**reading_data, "sensor_id": "sensor_02"})),
                             normalized_value=25.5, normalized_unit="C")
    reference = ReferenceObservation(source_id="synthetic_reference", observed_at="2026-10-19T11:00:00Z",
                                     available_at="2026-10-19T11:01:00Z", quantity="temperature", value=24.0, unit="C")
    window = FeatureWindow(**{**window_data, "readings": (processed, other)}, reference_data=(reference,))
    assert len(window.readings) == 2                                           # same sequence, different sensor
    assert FeatureWindow.model_validate_json(window.model_dump_json()) == window
