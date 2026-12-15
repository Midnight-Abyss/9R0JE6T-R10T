"""Strict encoders/decoders for Morrow's binary-code capability families."""
from __future__ import annotations

_BCD = {str(i): i for i in range(10)}
_2421 = {"0": 0b0000, "1": 0b0001, "2": 0b0010, "3": 0b0011, "4": 0b0100,
         "5": 0b1011, "6": 0b1100, "7": 0b1101, "8": 0b1110, "9": 0b1111}
_5421 = {"0": 0b0000, "1": 0b0001, "2": 0b0010, "3": 0b0011, "4": 0b0100,
         "5": 0b1000, "6": 0b1001, "7": 0b1010, "8": 0b1011, "9": 0b1100}


def _pack_nibbles(values: list[int]) -> bytes:
    if any(not 0 <= value <= 15 for value in values):
        raise ValueError("nibble out of range")
    if len(values) % 2:
        values = [*values, 0xF]
    return bytes((values[i] << 4) | values[i + 1] for i in range(0, len(values), 2))


def _unpack_nibbles(data: bytes, count: int) -> list[int]:
    if count < 0 or count > len(data) * 2:
        raise ValueError("invalid nibble count")
    values = [n for byte in data for n in (byte >> 4, byte & 0xF)]
    return values[:count]


def encode_bcd8421(digits: str) -> bytes:
    if not digits or any(ch not in _BCD for ch in digits):
        raise ValueError("8421 BCD accepts a non-empty decimal digit string")
    return _pack_nibbles([_BCD[ch] for ch in digits])


def decode_bcd8421(data: bytes, digit_count: int) -> str:
    values = _unpack_nibbles(data, digit_count)
    if any(value > 9 for value in values):
        raise ValueError("invalid 8421 BCD nibble")
    return "".join(str(value) for value in values)


def encode_weighted(digits: str, scheme: str = "2421") -> bytes:
    table = {"2421": _2421, "5421": _5421}.get(scheme)
    if table is None:
        raise ValueError("scheme must be 2421 or 5421")
    if not digits or any(ch not in table for ch in digits):
        raise ValueError("weighted code accepts a non-empty decimal digit string")
    return _pack_nibbles([table[ch] for ch in digits])


def decode_weighted(data: bytes, digit_count: int, scheme: str = "2421") -> str:
    table = {"2421": _2421, "5421": _5421}.get(scheme)
    if table is None:
        raise ValueError("scheme must be 2421 or 5421")
    inverse = {value: key for key, value in table.items()}
    values = _unpack_nibbles(data, digit_count)
    try:
        return "".join(inverse[value] for value in values)
    except KeyError as exc:
        raise ValueError(f"invalid {scheme} codeword: {exc.args[0]:04b}") from None


def encode_excess3(digits: str) -> bytes:
    if not digits or any(ch not in _BCD for ch in digits):
        raise ValueError("Excess-3 accepts a non-empty decimal digit string")
    return _pack_nibbles([int(ch) + 3 for ch in digits])


def decode_excess3(data: bytes, digit_count: int) -> str:
    values = _unpack_nibbles(data, digit_count)
    if any(value < 3 or value > 12 for value in values):
        raise ValueError("invalid Excess-3 codeword")
    return "".join(str(value - 3) for value in values)


def encode_gray(value: int, width_bits: int = 16) -> bytes:
    if value < 0 or width_bits <= 0 or value >= (1 << width_bits):
        raise ValueError("value does not fit requested unsigned Gray-code width")
    encoded = value ^ (value >> 1)
    return encoded.to_bytes((width_bits + 7) // 8, "big")


def decode_gray(data: bytes, width_bits: int = 16) -> int:
    if not data or width_bits <= 0 or len(data) != (width_bits + 7) // 8:
        raise ValueError("encoded length does not match Gray-code width")
    value = int.from_bytes(data, "big")
    if value >= (1 << width_bits):
        raise ValueError("non-zero unused high bits in Gray-code payload")
    decoded = value
    shift = 1
    while (value >> shift):
        decoded ^= value >> shift
        shift += 1
    return decoded


def encode_ascii(text: str) -> bytes:
    return text.encode("ascii", "strict")


def decode_ascii(data: bytes) -> str:
    return data.decode("ascii", "strict")


def encode_ebcdic(text: str, codec: str = "cp037") -> bytes:
    return text.encode(codec, "strict")


def decode_ebcdic(data: bytes, codec: str = "cp037") -> str:
    return data.decode(codec, "strict")


def encode_unicode(text: str, encoding: str = "utf-8") -> bytes:
    if encoding.lower().replace("_", "-") not in {"utf-8", "utf-16le", "utf-16be"}:
        raise ValueError("supported Unicode encodings: utf-8, utf-16le, utf-16be")
    return text.encode(encoding, "strict")


def decode_unicode(data: bytes, encoding: str = "utf-8") -> str:
    if encoding.lower().replace("_", "-") not in {"utf-8", "utf-16le", "utf-16be"}:
        raise ValueError("supported Unicode encodings: utf-8, utf-16le, utf-16be")
    return data.decode(encoding, "strict")


def encode_even_parity(data: bytes) -> bytes:
    """Store each source byte followed by its even-parity bit as a 0/1 byte."""
    out = bytearray()
    for value in data:
        out.extend((value, value.bit_count() & 1))
    return bytes(out)


def decode_even_parity(data: bytes) -> bytes:
    if len(data) % 2:
        raise ValueError("parity stream must contain data/parity byte pairs")
    out = bytearray()
    for index in range(0, len(data), 2):
        value, parity = data[index], data[index + 1]
        if parity not in (0, 1) or ((value.bit_count() + parity) & 1):
            raise ValueError(f"even-parity check failed at pair {index // 2}")
        out.append(value)
    return bytes(out)


def _hamming74_encode_nibble(nibble: int) -> int:
    d1, d2, d3, d4 = (nibble >> 3) & 1, (nibble >> 2) & 1, (nibble >> 1) & 1, nibble & 1
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p4 = d2 ^ d3 ^ d4
    bits = [0, p1, p2, d1, p4, d2, d3, d4]
    result = 0
    for position in range(1, 8):
        result |= bits[position] << (position - 1)
    return result


def encode_hamming74(data: bytes) -> bytes:
    """Encode each input nibble into one low-seven-bit Hamming(7,4) codeword."""
    return bytes(_hamming74_encode_nibble(n) for value in data for n in (value >> 4, value & 0xF))


def decode_hamming74(data: bytes, *, correct_single_bit: bool = True) -> bytes:
    if len(data) % 2 or any(value & 0x80 for value in data):
        raise ValueError("Hamming(7,4) stream must contain pairs of seven-bit codewords")
    nibbles = []
    for code in data:
        bits = [0] + [(code >> (position - 1)) & 1 for position in range(1, 8)]
        s1 = bits[1] ^ bits[3] ^ bits[5] ^ bits[7]
        s2 = bits[2] ^ bits[3] ^ bits[6] ^ bits[7]
        s4 = bits[4] ^ bits[5] ^ bits[6] ^ bits[7]
        syndrome = s1 | (s2 << 1) | (s4 << 2)
        if syndrome and not correct_single_bit:
            raise ValueError(f"Hamming syndrome {syndrome}")
        if syndrome:
            bits[syndrome] ^= 1
        nibbles.append((bits[3] << 3) | (bits[5] << 2) | (bits[6] << 1) | bits[7])
    return bytes((nibbles[i] << 4) | nibbles[i + 1] for i in range(0, len(nibbles), 2))


def encode_blob(data: bytes) -> bytes:
    """BLOB is opaque storage: preserve bytes exactly; no text or terminator assumptions."""
    return bytes(data)
