import pytest
from reverse_forge.binary_encodings import (
    decode_ascii, decode_bcd8421, decode_ebcdic, decode_even_parity,
    decode_excess3, decode_gray, decode_hamming74, decode_unicode,
    decode_weighted, encode_ascii, encode_bcd8421, encode_ebcdic,
    encode_even_parity, encode_excess3, encode_gray, encode_hamming74,
    encode_unicode, encode_weighted,
)

@pytest.mark.parametrize("value", ["0", "1234567890", "000001", "987654321"])
def test_bcd_round_trip(value):
    assert decode_bcd8421(encode_bcd8421(value), len(value)) == value

@pytest.mark.parametrize("scheme", ["2421", "5421"])
@pytest.mark.parametrize("value", ["0123456789", "00055", "9876543210"])
def test_weighted_code_round_trip(value, scheme):
    assert decode_weighted(encode_weighted(value, scheme), len(value), scheme) == value

@pytest.mark.parametrize("value", ["0", "1234567890", "0009"])
def test_excess3_round_trip(value):
    assert decode_excess3(encode_excess3(value), len(value)) == value

@pytest.mark.parametrize("value", range(256))
def test_gray_round_trip(value):
    assert decode_gray(encode_gray(value, 8), 8) == value

def test_ascii_ebcdic_and_unicode_round_trip():
    text = "MORROW-2026"
    assert decode_ascii(encode_ascii(text)) == text
    assert decode_ebcdic(encode_ebcdic(text)) == text
    unicode_text = "Morrow Δ"
    assert decode_unicode(encode_unicode(unicode_text, "utf-16le"), "utf-16le") == unicode_text

def test_even_parity_detects_corruption():
    encoded = bytearray(encode_even_parity(b"morrow"))
    assert decode_even_parity(encoded) == b"morrow"
    encoded[1] ^= 1
    with pytest.raises(ValueError, match="parity"):
        decode_even_parity(encoded)

def test_hamming74_round_trip_and_single_bit_correction():
    original = bytes([0x00, 0x53, 0xA7, 0xFF])
    encoded = bytearray(encode_hamming74(original))
    assert decode_hamming74(encoded) == original
    encoded[0] ^= 1 << 4
    assert decode_hamming74(encoded) == original

def test_invalid_weighted_code_is_rejected():
    with pytest.raises(ValueError):
        decode_weighted(bytes([0xFF]), 1, "5421")
