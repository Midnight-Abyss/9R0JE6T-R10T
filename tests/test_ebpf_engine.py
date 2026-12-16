import struct
import pytest

from reverse_forge.ebpf_engine import EBPFAnalyzer as E, EBPFFormatError
from reverse_forge.elf_analyzer import ELFAnalyzer


def insn(opcode, regs=0, offset=0, immediate=0):
    return struct.pack("<BBhi", opcode, regs, offset, immediate)


def make_ebpf_elf():
    program = insn(0xB7, immediate=1) + insn(0x95)
    shstr = b"\x00.text\x00.shstrtab\x00"
    header = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + bytes(7)
    header += struct.pack("<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, 104, 0,
                          64, 56, 0, 64, 3, 2)
    null_section = bytes(64)
    text_section = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0, 64, len(program),
                                0, 0, 8, 8)
    strings_section = struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, 80, len(shstr),
                                  0, 0, 1, 0)
    padding = bytes(104 - (64 + len(program) + len(shstr)))
    return header + program + shstr + padding + null_section + text_section + strings_section


@pytest.mark.parametrize("value", range(10))
def test_ten_simple_programs_decode(value):
    code = insn(0xB7, immediate=value) + insn(0x95)
    result = E.decode_program(code)
    assert result["instruction_count"] == 2
    assert result["exit_count"] == 1
    assert result["op_histogram"]["MOV"] == 1


def test_helper_call_is_reported_without_execution():
    result = E.decode_program(insn(0x85, immediate=1) + insn(0x95))
    assert result["helper_calls"] == [
        {"instruction": 0, "helper_id": 1, "helper_name": "map_lookup_elem"}
    ]
    assert result["analysis_mode"] == "static_decode_only"


def test_branch_target_is_resolved():
    result = E.decode_program(insn(0x05, offset=1) + insn(0xB7) + insn(0x95))
    assert result["branch_count"] == 1
    assert result["warnings"] == []


def test_out_of_range_branch_is_reported():
    result = E.decode_program(insn(0x05, offset=10))
    assert any("branch target out of bounds" in item for item in result["warnings"])


def test_ld_imm64_pair_is_combined():
    code = insn(0x18, regs=1, immediate=0x1234) + insn(0, immediate=0x2)
    result = E.decode_program(code)
    assert result["instruction_count"] == 1
    assert result["instructions"][0]["immediate"] == 0x200001234


def test_truncated_ld_imm64_rejected():
    with pytest.raises(EBPFFormatError):
        E.decode_program(insn(0x18, immediate=1))


def test_instruction_length_must_be_multiple_of_eight():
    with pytest.raises(EBPFFormatError):
        E.decode_program(b"\x00" * 9)


def test_invalid_register_index_is_reported():
    result = E.decode_program(insn(0xB7, regs=11))
    assert any("register index" in item for item in result["warnings"])


def test_elf_analyzer_recognizes_em_bpf():
    report = ELFAnalyzer(make_ebpf_elf()).analyze()
    assert report["is_elf"] is True
    assert report["architecture"] == "eBPF"


def test_ebpf_elf_sections_are_decoded():
    result = E.analyze_elf(make_ebpf_elf())
    assert result["architecture"] == "eBPF"
    assert len(result["executable_sections"]) == 1
    assert result["executable_sections"][0]["analysis"]["exit_count"] == 1
    assert result["execution_performed"] is False


def test_correlation_dispatch_recognizes_ebpf_elf(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    engine = CorrelationEngine.__new__(CorrelationEngine)
    raw = make_ebpf_elf()
    assert engine.identify_format(raw) == "eBPF ELF"
    target = tmp_path / "sample-ebpf.o"
    target.write_bytes(raw)
    result = engine.analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == "eBPF ELF"
    assert result["structural_analysis"]["architecture"] == "eBPF"
    assert result["tool_radare2"]["status"] == "skipped"


def test_big_endian_instruction_decoding():
    code = struct.pack(">BBhi", 0xB7, 0, 0, 7) + struct.pack(">BBhi", 0x95, 0, 0, 0)
    result = E.decode_program(code, byteorder="big")
    assert result["endianness"] == "big"
    assert result["op_histogram"]["MOV"] == 1
    assert result["exit_count"] == 1


def test_bpf_to_bpf_call_is_distinguished_from_helper_call():
    code = insn(0x85, regs=0x10, immediate=1) + insn(0x95) + insn(0x95)
    result = E.decode_program(code)
    assert result["helper_calls"] == []
    assert result["bpf_calls"] == [{"instruction": 0, "target": 2, "relative_immediate": 1}]
    assert result["instructions"][0]["call_kind"] == "bpf_to_bpf"


def test_kfunc_call_is_reported_as_btf_id():
    result = E.decode_program(insn(0x85, regs=0x20, immediate=123) + insn(0x95))
    assert result["kfunc_calls"] == [{"instruction": 0, "btf_id": 123}]
    assert result["instructions"][0]["call_kind"] == "kfunc"


def test_frame_pointer_stack_access_bounds_are_checked():
    valid = E.decode_program(insn(0x79, regs=0xA0, offset=-8) + insn(0x95))
    assert valid["stack_accesses"][0]["in_bounds"] is True
    invalid = E.decode_program(insn(0x79, regs=0xA0, offset=0) + insn(0x95))
    assert invalid["stack_accesses"][0]["in_bounds"] is False
    assert any("frame-pointer stack access outside" in warning for warning in invalid["warnings"])


def test_atomic_stack_access_is_classified():
    result = E.decode_program(insn(0xDB, regs=0x1A, offset=-8, immediate=0xE0) + insn(0x95))
    access = result["stack_accesses"][0]
    assert access["kind"] == "atomic"
    assert result["instructions"][0]["atomic_operation"] == "XCHG"


def test_branch_into_ld_imm64_continuation_is_reported():
    code = (
        insn(0x05, offset=1)
        + insn(0x18, regs=1, immediate=1)
        + insn(0, immediate=2)
        + insn(0x95)
    )
    result = E.decode_program(code)
    assert any("branch target lands on LD_IMM64 continuation" in warning for warning in result["warnings"])


def test_btf_string_offsets_use_actual_nul_terminators():
    strings = bytes([0]) + b"int" + bytes([0]) + b"prog" + bytes([0])
    assert E._btf_string(strings, 0) == ""
    assert E._btf_string(strings, 1) == "int"
    assert E._btf_string(strings, 5) == "prog"
    assert E._btf_string(strings, len(strings)) == ""


def test_btf_header_and_type_records_are_parsed():
    strings = bytes([0]) + b"int" + bytes([0])
    header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, 16, 16, len(strings))
    int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", (32 << 16) | 1)
    result = E.parse_btf(header + int_type + strings)
    assert result["type_count"] == 1
    assert result["kind_counts"] == {"INT": 1}
    assert result["named_types"][0]["name"] == "int"


def test_btf_rejects_invalid_magic_and_ranges():
    with pytest.raises(EBPFFormatError, match="invalid BTF magic"):
        E.parse_btf(b"\\x00" * 24)
    header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, 0x1000, 0, 0)
    with pytest.raises(EBPFFormatError, match="range exceeds"):
        E.parse_btf(header)


def test_btf_ext_core_relocation_records_are_parsed():
    strings = bytes([0]) + b"prog" + bytes([0]) + b"field" + bytes([0])
    header = struct.pack("<HBBIIIIIII", 0xEB9F, 1, 0, 32, 0, 0, 0, 0, 0, 28)
    records = (
        struct.pack("<I", 16)
        + struct.pack("<II", 1, 1)
        + struct.pack("<IIII", 8, 1, 6, 0)
    )
    result = E.parse_btf_ext(header + records, strings)
    assert result["record_count"] == 1
    assert result["core_relocations"] == [{
        "section": "prog",
        "instruction_offset": 8,
        "type_id": 1,
        "access_string": "field",
        "kind": "FIELD_BYTE_OFFSET",
    }]


def test_analysis_reports_btf_and_map_feature_flags_without_execution():
    result = E.analyze_elf(make_ebpf_elf())
    assert result["features"]["has_btf"] is False
    assert result["features"]["has_maps_section"] is False
    assert result["execution_performed"] is False
