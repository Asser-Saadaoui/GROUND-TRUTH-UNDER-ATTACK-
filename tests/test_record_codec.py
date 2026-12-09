import cbor2
import pytest

from core.contracts import SignedReading
from core.provenance.codec import decode_reading, encode_reading, record_hash, signing_bytes


def test_wire_roundtrip_and_signature_scope(reading):
    assert decode_reading(encode_reading(reading)) == reading
    changed = SignedReading.model_validate({**reading.model_dump(), "signature": b"\xff" * 64})
    assert signing_bytes(changed) == signing_bytes(reading)       # the signature does not sign itself
    assert record_hash(changed) != record_hash(reading)           # but the chain covers it


def test_decoder_accepts_only_the_bounded_canonical_envelope(reading):
    for payload in (b"", b"\xff", b"\xa1", b"x" * 65537, b"\x9f\xff", b"\xa2\x61a\x01\x61a\x02",
                    b"\x81" * 20 + b"\x00", b"\xc0\x61x",
                    b"\xbb" + b"\xff" * 8,  # enormous declared map
                    b"\x5b" + b"\xff" * 8,  # enormous declared bytestring
                    b"\x9b" + b"\xff" * 8,  # arrays are outside the envelope subset
                    b"\xd8\x1c\xa0",        # shared-reference semantic tag
                    b"\xfb\x00"):            # truncated float
        with pytest.raises(ValueError):
            decode_reading(payload)
    with pytest.raises(ValueError, match="trailing"):
        decode_reading(encode_reading(reading) + b"\x00")
    reordered = cbor2.dumps(dict(reversed(list(reading.model_dump().items()))))
    assert reordered != encode_reading(reading)
    with pytest.raises(ValueError, match="canonical"):
        decode_reading(reordered)
    data = reading.model_dump()
    data["signature"] = data["signature"].hex()
    with pytest.raises(ValueError, match="byte strings"):
        decode_reading(cbor2.dumps(data, canonical=True))
