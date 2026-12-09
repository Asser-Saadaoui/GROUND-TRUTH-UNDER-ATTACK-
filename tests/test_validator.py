"""Layer 2 semantic validation: units, types, physical ranges, provenance eligibility."""
import pytest
from pydantic import ValidationError
from core.contracts import SignedReading, VerifiedReading
from core.processing.validator import normalize_temperature, validate_reading


def with_reading(verified, **changes):
    reading = SignedReading(**{**verified.reading.model_dump(), **changes})
    return VerifiedReading(**{**verified.model_dump(), 'reading': reading})


def test_units_convert_exactly(verified):
    result = validate_reading(verified)
    assert result.normalized_value == 25.5 and result.normalized_unit == 'C'
    assert result.provenance == verified and not result.quality_flags
    for unit, value, expected in (('F', 77.0, 25.0), ('K', 298.15, 25.0), ('°C', 0.0, 0.0), ('°F', 32.0, 0.0),
                                  ('K', 0.0, -273.15), ('F', -40.0, -40.0), ('F', -459.67, -273.15)):
        assert normalize_temperature(value, unit).value_c == pytest.approx(expected), (unit, value)


def test_bad_values_are_flagged_never_coerced_or_clipped():
    for value in (True, 25, '25', {}, []):
        assert normalize_temperature(value, 'C').value_c is None, value
    assert normalize_temperature('25', 'C').flags == ('invalid_numeric_type',)
    for value in (float('nan'), float('inf'), float('-inf')):
        assert normalize_temperature(value, 'C').flags == ('nonfinite_value',)
    for unit, value in (('K', -0.1), ('C', -300.0), ('F', -500.0)):
        assert normalize_temperature(value, unit).flags == ('below_absolute_zero',), (unit, value)
    assert normalize_temperature(25.0, 'C', 'humidity').flags == ('unsupported_quantity',)


def test_missing_value_and_unknown_unit_keep_the_signed_raw(verified):
    missing = validate_reading(with_reading(verified, value=None))
    assert missing.provenance.reading.value is None and missing.normalized_value is None
    assert 'missing_value' in missing.quality_flags
    unknown = validate_reading(with_reading(verified, unit='unknown'))
    assert unknown.normalized_value is None and 'unknown_unit' in unknown.quality_flags
    assert unknown.provenance.reading.unit == 'unknown'


def test_only_typed_valid_verdicts_are_normalized(verified):
    with pytest.raises(TypeError):
        validate_reading(verified.model_dump())
    forged = verified.model_copy(update={'reading': verified.reading.model_copy(update={'value': '25'})})
    with pytest.raises(ValidationError):
        validate_reading(forged)
    invalid = VerifiedReading(**{**verified.model_dump(), 'status': 'bad_signature', 'signature_verified': False})
    result = validate_reading(invalid)
    assert not result.ready_for_analysis
    assert result.normalized_value is None and result.quality_flags == ('provenance_ineligible',)


def test_station_values_outside_physical_range_are_flagged_and_kept(verified):
    assert validate_reading(with_reading(verified, value=1000.0)).normalized_value == 1000.0
    for quantity, unit, value, flagged in (('RH', '%', 100.0, False), ('RH', '%', 140.0, True),
                                           ('RH', '%', -1.0, True), ('Precip', 'mm', -0.1, True),
                                           ('Precip', 'mm', 17.0, False), ('T_z300m', 'K', 400.0, True),
                                           ('T_z300m', 'K', 280.0, False)):
        result = validate_reading(with_reading(verified, quantity=quantity, unit=unit, value=value))
        assert result.normalized_value == value
        assert ('outside_physical_range' in result.quality_flags) == flagged, (quantity, value)
