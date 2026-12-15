import struct
import pytest

from reverse_forge.domain_data_engine import BinaryDomainEngine as E, DomainFormatError


@pytest.mark.parametrize("value", range(10))
def test_bcd_ten_digit_vectors(value):
    assert E.decode_bcd(E.encode_bcd(value)) == value


@pytest.mark.parametrize("value", range(10))
def test_aiken_2421_ten_digit_vectors(value):
    assert E.decode_weighted(E.encode_weighted(value, "2421"), "2421") == value


@pytest.mark.parametrize("value", range(10))
def test_weighted_5421_ten_digit_vectors(value):
    assert E.decode_weighted(E.encode_weighted(value, "5421"), "5421") == value


@pytest.mark.parametrize("value", range(10))
def test_excess3_ten_digit_vectors(value):
    assert E.decode_excess3(E.encode_excess3(value)) == value


@pytest.mark.parametrize("value", range(10))
def test_gray_ten_integer_vectors(value):
    assert E.gray_decode(E.gray_encode(value)) == value


@pytest.mark.parametrize("value", range(16))
def test_hamming74_corrects_all_single_bit_errors(value):
    code = E.hamming74_encode(value)
    assert E.hamming74_decode(code) == (value, 0)
    for bit in range(7):
        decoded, syndrome = E.hamming74_decode(code ^ (1 << bit))
        assert decoded == value
        assert syndrome != 0


@pytest.mark.parametrize("text", ["A", "Morrow", "binary", "0123456789", "ASCII",
                                  "security", "ELF", "PE", "WASM", "firmware"])
def test_ascii_ten_text_vectors(text):
    assert E.decode_text(text.encode("ascii"), "ascii") == text


@pytest.mark.parametrize("value", range(10))
def test_even_parity_ten_byte_vectors(value):
    word = E.encode_even_parity(value * 25)
    assert E.check_even_parity(word)
    assert not E.check_even_parity(word ^ 1)


def _ihex(address, record_type, payload=b""):
    body = bytes([len(payload)]) + address.to_bytes(2, "big") + bytes([record_type]) + payload
    return ":" + (body + bytes([(-sum(body)) & 255])).hex().upper()


@pytest.mark.parametrize("value", range(10))
def test_intel_hex_ten_records(value):
    text = "\n".join([_ihex(value * 4, 0, bytes([value, 1, 2, 3])), _ihex(0, 1)])
    image = E.parse_intel_hex(text)
    assert image.data[value * 4] == value
    assert image.record_count == 2


def _srec(address, payload):
    body = bytes([len(address) + len(payload) + 1]) + address + payload
    return "S1" + (body + bytes([(~sum(body)) & 255])).hex().upper()


@pytest.mark.parametrize("value", range(10))
def test_srecord_ten_records(value):
    image = E.parse_srec(_srec(value.to_bytes(2, "big"), bytes([value, 0xAA])))
    assert image.data[value] == value
    assert image.data[value + 1] == 0xAA


def _uf2(block_no, total, address, payload, family=None):
    block = bytearray(512)
    flags = 0x2000 if family is not None else 0
    struct.pack_into("<7I", block, 0, 0x0A324655, 0x9E5D5157, flags,
                     address, len(payload), block_no, total)
    if family is not None:
        struct.pack_into("<I", block, 28, family)
    block[32:32 + len(payload)] = payload
    struct.pack_into("<I", block, 508, 0x0AB16F30)
    return bytes(block)


@pytest.mark.parametrize("value", range(10))
def test_uf2_ten_single_block_images(value):
    image = E.parse_uf2(_uf2(0, 1, value * 16, bytes([value, 1, 2]), 0xE48BFF56))
    assert image.data[value * 16] == value
    assert image.blocks == 1
    assert image.family_id == 0xE48BFF56


def _empty_dtb():
    structure = struct.pack(">I", 1) + b"\x00\x00\x00\x00" + struct.pack(">II", 2, 9)
    struct_offset = 56
    strings_offset = struct_offset + len(structure)
    total = strings_offset
    header = struct.pack(">10I", 0xD00DFEED, total, struct_offset, strings_offset,
                         40, 17, 16, 0, 0, len(structure))
    return header + b"\x00" * 16 + structure


@pytest.mark.parametrize("value", range(10))
def test_dtb_ten_structure_vectors(value):
    raw = _empty_dtb()
    assert E.parse_dtb_header(raw).version == 17
    assert E.validate_dtb_structure(raw)["tokens"] == 3


def test_ebcdic_cp037_decode():
    assert E.decode_text("MORROW".encode("cp037"), "ebcdic") == "MORROW"


def test_utf16_endian_decoding():
    assert E.decode_text("Morrow".encode("utf-16le"), "utf16le") == "Morrow"
    assert E.decode_text("Morrow".encode("utf-16be"), "utf16be") == "Morrow"


def test_invalid_bcd_is_rejected():
    with pytest.raises(DomainFormatError):
        E.decode_bcd("1010")


def test_bad_intel_hex_checksum_is_rejected():
    with pytest.raises(DomainFormatError):
        E.parse_intel_hex(":0100000001FF\n:00000001FF")


def test_intel_hex_requires_eof():
    with pytest.raises(DomainFormatError):
        E.parse_intel_hex(_ihex(0, 0, b"X"))


def test_bad_srecord_checksum_is_rejected():
    with pytest.raises(DomainFormatError):
        E.parse_srec("S10400000100")


def test_uf2_missing_block_is_rejected():
    with pytest.raises(DomainFormatError):
        E.parse_uf2(_uf2(0, 2, 0, b"x"))


def test_uf2_bad_trailing_magic_is_rejected():
    block = bytearray(_uf2(0, 1, 0, b"x"))
    block[508] = 0
    with pytest.raises(DomainFormatError):
        E.parse_uf2(bytes(block))


def test_dtb_truncated_header_is_rejected():
    with pytest.raises(DomainFormatError):
        E.parse_dtb_header(b"\xd0\x0d\xfe\xed")


def test_parity_rejects_out_of_width_value():
    with pytest.raises(DomainFormatError):
        E.check_even_parity(512)


@pytest.mark.parametrize("n", range(1, 11))
def test_relation_properties_ten_directed_cycles(n):
    pairs = [(i, (i + 1) % n) for i in range(n)]
    result = E.relation_properties(range(n), pairs)
    assert result["pair_count"] == n
    assert result["reflexive"] is (n == 1)
    assert result["transitive"] is (n == 1)


@pytest.mark.parametrize("n", range(1, 11))
def test_binary_tree_ten_right_chains(n):
    nodes = [{"value": i + 1, "left": None, "right": i + 1 if i + 1 < n else None} for i in range(n)]
    result = E.analyze_binary_tree(nodes)
    assert result["node_count"] == n
    assert result["height"] == n
    assert result["is_bst"] is True
    assert result["preorder"] == list(range(1, n + 1))


@pytest.mark.parametrize("spot", range(91, 101))
def test_binary_option_call_payoff_ten_spots(spot):
    result = E.binary_option_payoff(spot, 95, "CALL", 100, 20)
    assert result["in_the_money"] is (spot > 95)
    assert result["net_pnl"] == (80 if spot > 95 else -20)


@pytest.mark.parametrize("formula", ["NaCl", "MgO", "ZnS", "GaAs", "SiC",
                                     "AlN", "TiO2", "CaF2", "FeS", "Cu2O"])
def test_binary_compound_formula_ten_samples(formula):
    assert len(E.parse_binary_formula(formula)) == 2


@pytest.mark.parametrize("period", range(1, 11))
def test_binary_orbit_ten_valid_periods(period):
    result = E.validate_binary_orbit(float(period), 0.25)
    assert result["bound_orbit"] is True


def test_relation_rejects_unknown_elements():
    with pytest.raises(DomainFormatError):
        E.relation_properties([1, 2], [(1, 3)])


def test_binary_tree_rejects_multiple_parents():
    with pytest.raises(DomainFormatError):
        E.analyze_binary_tree([
            {"value": 2, "left": 1, "right": 2},
            {"value": 1, "left": None, "right": None},
            {"value": 3, "left": 1, "right": None},
        ])


def test_binary_tree_rejects_unreachable_node():
    with pytest.raises(DomainFormatError):
        E.analyze_binary_tree([
            {"value": 1, "left": None, "right": None},
            {"value": 2, "left": None, "right": None},
        ])


def test_binary_option_equality_is_not_in_the_money_by_default():
    result = E.binary_option_payoff(100, 100, "CALL", 100, 5)
    assert result["in_the_money"] is False
    assert result["net_pnl"] == -5


def test_binary_formula_rejects_ternary_formula():
    with pytest.raises(DomainFormatError):
        E.parse_binary_formula("CaTiO3")


def test_orbit_rejects_parabolic_or_unbound_eccentricity():
    with pytest.raises(DomainFormatError):
        E.validate_binary_orbit(1.0, 1.0)


def test_uf2_high_flash_address_is_not_mistaken_for_large_payload():
    image = E.parse_uf2(_uf2(0, 1, 0x08000000, b"firmware"))
    assert image.data[0x08000000] == ord("f")


def test_uf2_aggregate_payload_limit_is_enforced():
    block_a = _uf2(0, 2, 0x08000000, b"A" * 300)
    block_b = _uf2(1, 2, 0x08001000, b"B" * 300)
    with pytest.raises(DomainFormatError):
        E.parse_uf2(block_a + block_b, max_image_bytes=500)


@pytest.mark.parametrize("fmt", ["intel_hex", "srec", "uf2", "dtb"])
def test_correlation_engine_firmware_dispatch(tmp_path, fmt):
    from reverse_forge.correlation_engine import CorrelationEngine
    engine = CorrelationEngine.__new__(CorrelationEngine)
    if fmt == "intel_hex":
        raw = (_ihex(0, 0, b"AB") + "\n" + _ihex(0, 1)).encode("ascii")
        expected = "Intel HEX Firmware"
    elif fmt == "srec":
        raw = _srec(b"\x00\x00", b"AB").encode("ascii")
        expected = "Motorola S-Record Firmware"
    elif fmt == "uf2":
        raw = _uf2(0, 1, 0x08000000, b"AB")
        expected = "UF2 Firmware"
    else:
        raw = _empty_dtb()
        expected = "Flattened Device Tree (DTB/FIT)"
    target = tmp_path / (fmt + ".bin")
    target.write_bytes(raw)
    result = engine.analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == expected
    assert result["tool_radare2"]["status"] == "skipped"
    assert result["tool_ghidra"]["status"] == "skipped"
