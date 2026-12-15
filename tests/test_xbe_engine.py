import struct
import pytest

from reverse_forge.xbe_engine import XBEAnalyzer as E, XBEFormatError


def make_xbe(index=1):
    raw = bytearray(0x1010)
    base = 0x10000
    raw[:4] = b"XBEH"
    fields = {
        0x104:base,0x108:0x400,0x10C:0x2000,0x110:0x178,
        0x114:1700000000+index,0x118:base+0x178,0x11C:1,
        0x120:base+0x348,0x124:0,0x128:(base+0x1000)^E.XOR_EP_DEBUG,
        0x12C:0,0x130:0x1000,0x134:0x2000,0x138:0x1000,
        0x13C:base,0x140:0x2000,0x144:0,0x148:0,
        0x14C:0,0x150:0,0x154:0,0x158:0,0x15C:0,
        0x160:0,0x164:0,0x168:0,0x16C:0,0x170:0,0x174:0,
    }
    for offset,value in fields.items():
        struct.pack_into("<I",raw,offset,value)
    cert = 0x178
    struct.pack_into("<III",raw,cert,0x1D0,1700000000+index,0x1000+index)
    title = f"Morrow XBE {index}".encode("utf-16le")
    raw[cert+0x0C:cert+0x0C+len(title)] = title
    section = 0x348
    struct.pack_into("<9I",raw,section,4,base+0x1000,16,0x1000,16,base+0x380,0,0,0)
    raw[section+36:section+56] = bytes([index])*20
    raw[0x380:0x386] = b".text\x00"
    raw[0x1000:0x1010] = bytes([0x90+index])*16
    return bytes(raw)


@pytest.mark.parametrize("index", range(1, 11))
def test_ten_xbe_header_and_certificate_vectors(index):
    report = E.analyze(make_xbe(index))
    assert report["format"] == "Xbox XBE"
    assert report["certificate"]["title_id"] == 0x1000+index
    assert report["certificate"]["title_name"] == f"Morrow XBE {index}"
    assert report["section_count"] == 1
    assert report["sections"][0]["name"] == ".text"
    assert report["sections"][0]["executable"] is True
    assert report["entry_point_candidates"]["debug"] == 0x11000
    assert report["signature_verified"] is False
    assert report["execution_performed"] is False


def test_xbe_magic_required():
    with pytest.raises(XBEFormatError):
        E.analyze(b"not an XBE")


def test_xbe_header_region_must_fit_file():
    raw = bytearray(make_xbe())
    struct.pack_into("<I",raw,0x108,0xFFFFFFFF)
    with pytest.raises(XBEFormatError):
        E.analyze(bytes(raw))


def test_xbe_certificate_range_must_fit_file():
    raw = bytearray(make_xbe())
    struct.pack_into("<I",raw,0x118,0x10000+0x1000)
    with pytest.raises(XBEFormatError):
        E.analyze(bytes(raw))


def test_xbe_section_table_is_bounded():
    raw = bytearray(make_xbe())
    struct.pack_into("<I",raw,0x11C,0xFFFFFFFF)
    with pytest.raises(XBEFormatError):
        E.analyze(bytes(raw))


def test_xbe_section_raw_range_is_bounded():
    raw = bytearray(make_xbe())
    struct.pack_into("<I",raw,0x348+16,0xFFFFFFF0)
    with pytest.raises(XBEFormatError):
        E.analyze(bytes(raw))


def test_xbe_section_virtual_range_is_bounded():
    raw = bytearray(make_xbe())
    struct.pack_into("<I",raw,0x348+4,0xFFFFFFFF)
    with pytest.raises(XBEFormatError):
        E.analyze(bytes(raw))


def test_xbe_correlation_dispatch_is_static(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    target = tmp_path / "sample.xbe"
    target.write_bytes(make_xbe())
    result = CorrelationEngine().analyze_artifact(str(target),run_ghidra=False)
    assert result["detected_format"] == "Xbox XBE"
    assert result["structural_analysis"]["certificate"]["title_id"] == 0x1001
    assert result["tool_radare2"]["status"] == "skipped"
