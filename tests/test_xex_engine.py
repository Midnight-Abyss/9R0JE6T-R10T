import struct
import pytest

from reverse_forge.xex_engine import XEXAnalyzer as E, XEXFormatError


def make_xex(entry=0x82000000, optional=None):
    optional = optional or [(0x00010100, entry), (0x00010201, 0x82000000)]
    table_end = 24 + len(optional) * 8
    security_offset = 128
    data_offset = 256
    data = bytearray(512)
    data[:4] = b"XEX2"
    struct.pack_into(">5I", data, 4, 1, data_offset, 0, security_offset, len(optional))
    for index, pair in enumerate(optional):
        struct.pack_into(">II", data, 24 + index * 8, *pair)
    struct.pack_into(">II", data, security_offset, 32, 0x10000)
    return bytes(data)


@pytest.mark.parametrize("index", range(10))
def test_ten_xex2_header_vectors(index):
    report = E.analyze(make_xex(0x82000000 + index * 0x1000))
    assert report["format"] == "Xbox 360 XEX2"
    assert report["entry_point"] == 0x82000000 + index * 0x1000
    assert report["optional_header_count"] == 2
    assert report["execution_performed"] is False
    assert report["decryption_performed"] is False


def test_variable_optional_header_is_bounds_checked():
    optional = [(0x000002FF, 64)]
    raw = bytearray(make_xex(optional=optional))
    struct.pack_into(">I", raw, 64, 8)
    raw[68:72] = b"TEST"
    report = E.analyze(bytes(raw))
    assert report["optional_headers"][0]["storage"] == "variable_data"
    assert report["optional_headers"][0]["data_size"] == 8


def test_fixed_optional_header_is_bounds_checked():
    optional = [(0x00020104, 64)]
    raw = bytearray(make_xex(optional=optional))
    report = E.analyze(bytes(raw))
    assert report["optional_headers"][0]["storage"] == "fixed_data"
    assert report["optional_headers"][0]["data_size"] == 16


def test_invalid_variable_optional_header_offset_rejected():
    with pytest.raises(XEXFormatError):
        E.analyze(make_xex(optional=[(0x000002FF, 0xFFFFFFF0)]))


def test_invalid_fixed_optional_header_offset_rejected():
    with pytest.raises(XEXFormatError):
        E.analyze(make_xex(optional=[(0x00020104, 0xFFFFFFF0)]))


def test_optional_header_table_count_is_bounded():
    raw = bytearray(make_xex())
    struct.pack_into(">I", raw, 20, 5000)
    with pytest.raises(XEXFormatError):
        E.analyze(bytes(raw))


def test_security_info_size_is_bounded():
    raw = bytearray(make_xex())
    struct.pack_into(">I", raw, 128, 0xFFFFFFFF)
    with pytest.raises(XEXFormatError):
        E.analyze(bytes(raw))


def test_payload_offset_cannot_overlap_optional_table():
    raw = bytearray(make_xex())
    struct.pack_into(">I", raw, 8, 24)
    with pytest.raises(XEXFormatError):
        E.analyze(bytes(raw))


def test_xex_magic_required():
    with pytest.raises(XEXFormatError):
        E.analyze(b"not XEX")


def test_correlation_engine_routes_xex2(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    target = tmp_path / "sample.xex"
    target.write_bytes(make_xex())
    result = CorrelationEngine().analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == "Xbox 360 XEX2"
    assert result["structural_analysis"]["entry_point"] == 0x82000000
    assert result["tool_radare2"]["status"] == "skipped"
