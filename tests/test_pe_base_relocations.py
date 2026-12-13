import struct

import pytest
from unittest.mock import patch

from reverse_forge.pe_analyzer import PEAnalyzer


def _pe_fixture(is_64=True, relocation_entries=(0xA010, 0x0000), block_size=None):
    optional_size = 0xF0 if is_64 else 0xE0
    data = bytearray(0x800)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    machine = 0x8664 if is_64 else 0x014C
    struct.pack_into("<HHIIIHH", data, 0x84, machine, 2, 0, 0, 0, optional_size, 0x0022)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B if is_64 else 0x10B)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    if is_64:
        image_base = 0x140000000
        struct.pack_into("<Q", data, opt + 24, image_base)
        struct.pack_into("<I", data, opt + 108, 16)
        directory_offset = opt + 112
    else:
        image_base = 0x400000
        struct.pack_into("<I", data, opt + 28, image_base)
        struct.pack_into("<I", data, opt + 92, 16)
        directory_offset = opt + 96
    struct.pack_into("<HH", data, opt + 68, 3, 0x0140)
    struct.pack_into("<II", data, directory_offset + 5 * 8, 0x2000, 8 + 2 * len(relocation_entries))

    section_table = opt + optional_size
    data[section_table:section_table + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section_table + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section_table + 36, 0x60000020)
    reloc_section = section_table + 40
    data[reloc_section:reloc_section + 8] = b".reloc\0\0"
    struct.pack_into("<IIII", data, reloc_section + 8, 0x200, 0x2000, 0x200, 0x400)
    struct.pack_into("<I", data, reloc_section + 36, 0x42000040)

    if is_64:
        struct.pack_into("<Q", data, 0x210, image_base + 0x1234)
        target_type = 10
    else:
        struct.pack_into("<I", data, 0x210, image_base + 0x1234)
        target_type = 3
    data[0x400:0x408] = struct.pack("<II", 0x1000, block_size or (8 + 2 * len(relocation_entries)))
    for index, entry in enumerate(relocation_entries):
        struct.pack_into("<H", data, 0x408 + index * 2, entry)
    return bytes(data), image_base, target_type


def test_pe64_dir64_base_relocation_maps_target_and_original_value():
    data, image_base, _ = _pe_fixture(is_64=True)
    result = PEAnalyzer(data).analyze()
    relocations = result["base_relocations"]
    assert relocations["status"] == "parsed"
    assert relocations["summary"]["block_count"] == 1
    assert relocations["summary"]["entry_count"] == 1
    assert relocations["summary"]["absolute_padding_count"] == 1
    entry = relocations["entries"][0]
    assert entry["type_name"] == "DIR64"
    assert entry["target_rva"] == "0x1010"
    assert entry["preferred_base_target_va"] == hex(image_base + 0x1010)
    assert entry["width_bytes"] == 8
    assert entry["file_offset"] == "0x210"
    assert entry["original_value"] == hex(image_base + 0x1234)


def test_pe32_highlow_base_relocation_uses_32_bit_image_base_and_width():
    data, image_base, _ = _pe_fixture(is_64=False, relocation_entries=(0x3010, 0x0000))
    result = PEAnalyzer(data).analyze()
    assert result["image_base"] == hex(image_base)
    entry = result["base_relocations"]["entries"][0]
    assert entry["type_name"] == "HIGHLOW"
    assert entry["width_bytes"] == 4
    assert entry["original_value"] == hex(image_base + 0x1234)


def test_pe_base_relocation_malformed_block_is_reported_without_raising():
    data, _, _ = _pe_fixture(is_64=True, block_size=13)
    result = PEAnalyzer(data).analyze()
    assert result["base_relocations"]["status"] == "malformed"
    assert result["base_relocations"]["entries"] == []
    assert any("invalid_base_relocation_block_size" in item for item in result["warnings"])


def test_pe_base_relocation_budget_fails_closed():
    data, _, _ = _pe_fixture(is_64=True)
    with patch.object(PEAnalyzer, "MAX_BASE_RELOCATION_ENTRIES", 0):
        result = PEAnalyzer(data).analyze()
    assert result["base_relocations"]["status"] == "bounded_incomplete"
    assert result["base_relocations"]["entries"] == []
    assert result["base_relocations"]["reason"] == "base_relocation_entry_count_exceeds_budget"


def test_pe_without_relocation_directory_reports_not_present():
    data, _, _ = _pe_fixture(is_64=True)
    mutated = bytearray(data)
    opt = 0x98
    struct.pack_into("<II", mutated, opt + 112 + 5 * 8, 0, 0)
    result = PEAnalyzer(bytes(mutated)).analyze()
    assert result["base_relocations"]["status"] == "not_present"


def test_pe_arm64_machine_specific_relocation_is_not_misread_as_highadj():
    data, _, _ = _pe_fixture(is_64=True, relocation_entries=(0x4010, 0x0000))
    mutated = bytearray(data)
    struct.pack_into("<H", mutated, 0x84, 0xAA64)
    result = PEAnalyzer(bytes(mutated)).analyze()
    entry = result["base_relocations"]["entries"][0]
    assert entry["type_name"] == "ARM64_PAGEBASE_REL21"
    assert entry["width_bytes"] == 4
    assert entry["highadj_addend"] is None


def test_pe_armnt_mov32_relocation_uses_machine_specific_type_and_width():
    data, _, _ = _pe_fixture(is_64=False, relocation_entries=(0x5010, 0x0000))
    mutated = bytearray(data)
    struct.pack_into("<H", mutated, 0x84, 0x01C4)
    result = PEAnalyzer(bytes(mutated)).analyze()
    entry = result["base_relocations"]["entries"][0]
    assert entry["type_name"] == "ARM_MOV32"
    assert entry["width_bytes"] == 8
    assert entry["original_value"] is None


def test_pe_base_relocation_page_rva_must_be_page_aligned():
    data, _, _ = _pe_fixture(is_64=True)
    mutated = bytearray(data)
    struct.pack_into("<I", mutated, 0x400, 0x1001)
    result = PEAnalyzer(bytes(mutated)).analyze()
    assert result["base_relocations"]["status"] == "malformed"
    assert result["base_relocations"]["reason"] == (
        "base_relocation_page_rva_is_not_page_aligned"
    )


def test_pe_preferred_base_address_overflow_fails_closed():
    data, _, _ = _pe_fixture(is_64=True)
    mutated = bytearray(data)
    struct.pack_into("<Q", mutated, 0x98 + 24, 0xFFFFFFFFFFFFFFFF)
    result = PEAnalyzer(bytes(mutated)).analyze()
    assert result["base_relocations"]["status"] == "malformed"
    assert result["base_relocations"]["entries"] == []
    assert result["base_relocations"]["reason"] == (
        "base_relocation_target_address_overflows"
    )


def test_malformed_later_relocation_block_discards_earlier_entries():
    data, _, _ = _pe_fixture(is_64=True)
    mutated = bytearray(data)
    # Extend the directory by one block header; the zero-sized second block is malformed.
    struct.pack_into("<I", mutated, 0x98 + 112 + 5 * 8 + 4, 20)
    result = PEAnalyzer(bytes(mutated)).analyze()
    relocations = result["base_relocations"]
    assert relocations["status"] == "malformed"
    assert relocations["entries"] == []
    assert relocations["reason"] == "invalid_base_relocation_block_size"


def test_binary_intel_engine_exposes_pe_base_relocation_evidence():
    from reverse_forge.binary_intel_engine import BinaryIntelEngine

    data, _, _ = _pe_fixture(is_64=True)
    engine = BinaryIntelEngine(data, filepath="fixture.exe")
    assert engine.metadata["base_relocations"]["status"] == "parsed"
    assert engine.metadata["base_relocations"]["entries"][0]["type_name"] == "DIR64"



def test_pe_analyzer_propagates_cooperative_cancellation_into_relocation_tables():
    data, _, _ = _pe_fixture(is_64=True)
    calls = 0

    class Cancelled(Exception):
        pass

    def cancel_check():
        nonlocal calls
        calls += 1
        if calls >= 25:
            raise Cancelled("PE relocation parsing cancelled")

    with pytest.raises(Cancelled, match="PE relocation parsing cancelled"):
        PEAnalyzer(data, cancel_check=cancel_check).analyze()
    assert calls == 25


def test_pe_parser_uses_bounded_range_reader_for_metadata_and_section_entropy():
    data, _, _ = _pe_fixture(is_64=True)
    reads = []

    def read_range(offset, length):
        reads.append((offset, length))
        return data[offset:offset + length]

    ranged = PEAnalyzer(data, read_range=read_range).analyze()
    baseline = PEAnalyzer(data).analyze()
    assert ranged == baseline
    assert reads
    assert all(offset >= 0 and length >= 0 and offset + length <= len(data) for offset, length in reads)
    assert max(length for _, length in reads) <= 64 * 1024


def test_pe_parser_rejects_short_range_reader_results():
    data, _, _ = _pe_fixture(is_64=True)
    with pytest.raises(ValueError, match="range_reader_returned_incorrect_length"):
        PEAnalyzer(data, read_range=lambda offset, length: b"").analyze()
