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
