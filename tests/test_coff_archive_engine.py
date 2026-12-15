import struct
import pytest

from reverse_forge.coff_archive_engine import COFFArchiveEngine as E, ContainerFormatError


def make_coff(section_count=1, machine=0x8664):
    section_end = 20 + section_count * 40
    payload = b"\x90\xc3\x00\x00"
    header = struct.pack("<HHIIIHH", machine, section_count, 0, 0, 0, 0, 0)
    sections = bytearray()
    for i in range(section_count):
        name = f".s{i}".encode().ljust(8, b"\x00")
        raw_offset = section_end + i * len(payload)
        sections.extend(name)
        sections.extend(struct.pack("<IIIIIIHHI", 0, 0, len(payload), raw_offset,
                                    0, 0, 0, 0, 0x60000020))
    return header + bytes(sections) + payload * section_count


def make_ar_member(name, payload):
    name_field = (name + "/").encode().ljust(16, b" ")
    header = (name_field + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6)
              + b"100644".ljust(8) + str(len(payload)).encode().ljust(10) + b"`\n")
    assert len(header) == 60
    return header + payload + (b"\n" if len(payload) & 1 else b"")


def make_archive(count):
    return b"!<arch>\n" + b"".join(
        make_ar_member(f"obj{i}.o", make_coff()) for i in range(count)
    )


@pytest.mark.parametrize("count", range(1, 11))
def test_coff_ten_section_count_variants(count):
    report = E.parse_coff(make_coff(count))
    assert report.architecture == "x86_64"
    assert report.section_count == count
    assert len(report.sections) == count


@pytest.mark.parametrize("count", range(1, 11))
def test_archive_ten_member_count_variants(count):
    report = E.parse_archive(make_archive(count))
    assert report.member_count == count
    assert report.coff_member_count == count
    assert all(member.kind == "coff" for member in report.members)


@pytest.mark.parametrize("machine,architecture", [
    (0x014C, "x86"), (0x8664, "x86_64"), (0x01C0, "ARM"),
    (0x01C4, "ARMv7"), (0xAA64, "AArch64"), (0x5032, "RISC-V32"),
    (0x5064, "RISC-V64"),
])
def test_machine_architecture_mapping(machine, architecture):
    assert E.parse_coff(make_coff(machine=machine)).architecture == architecture


def test_truncated_coff_header_rejected():
    with pytest.raises(ContainerFormatError):
        E.parse_coff(b"MZ")


def test_invalid_coff_section_table_rejected():
    with pytest.raises(ContainerFormatError):
        E.parse_coff(struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0, 0) + b"\x00" * 40)


def test_archive_bad_magic_rejected():
    with pytest.raises(ContainerFormatError):
        E.parse_archive(b"not an archive")


def test_archive_truncated_header_rejected():
    with pytest.raises(ContainerFormatError):
        E.parse_archive(b"!<arch>\nshort")


def test_thin_archive_not_expanded_implicitly():
    with pytest.raises(ContainerFormatError):
        E.parse_archive(b"!<thin>\n")


def test_archive_bad_member_trailer_rejected():
    raw = bytearray(make_archive(1))
    raw[8 + 58] = 0
    with pytest.raises(ContainerFormatError):
        E.parse_archive(bytes(raw))


def test_correlation_engine_recognizes_coff_and_ar():
    from reverse_forge.correlation_engine import CorrelationEngine
    engine = CorrelationEngine.__new__(CorrelationEngine)
    assert engine.identify_format(make_coff()) == "COFF Object"
    assert engine.identify_format(make_archive(1)) == "AR Static Archive (.a/.lib)"


@pytest.mark.parametrize("kind", ["coff", "archive"])
def test_correlation_engine_uses_static_container_dispatch(tmp_path, kind):
    from reverse_forge.correlation_engine import CorrelationEngine
    engine = CorrelationEngine.__new__(CorrelationEngine)
    target = tmp_path / ("sample.obj" if kind == "coff" else "sample.a")
    target.write_bytes(make_coff() if kind == "coff" else make_archive(1))
    result = engine.analyze_artifact(str(target), run_ghidra=False)
    expected = "COFF Object" if kind == "coff" else "AR Static Archive (.a/.lib)"
    assert result["detected_format"] == expected
    assert result["tool_radare2"]["status"] == "skipped"
    assert result["tool_ghidra"]["status"] == "skipped"
    assert result["tool_capstone"]["status"] == "skipped"


def test_com_is_only_identified_with_explicit_filename_hint():
    from reverse_forge.correlation_engine import CorrelationEngine
    engine = CorrelationEngine()
    raw = b"\xb8\x00\x4c\xb0\x01\xcd\x21"
    assert engine.identify_format(raw) == "Unknown"
    assert engine.identify_format(raw, filename="sample.com") == "DOS COM Candidate"


def test_com_candidate_analysis_never_executes(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    target = tmp_path / "sample.com"
    target.write_bytes(b"\xb8\x00\x4c\xb0\x01\xcd\x21")
    result = CorrelationEngine().analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == "DOS COM Candidate"
    assert result["structural_analysis"]["load_address"] == 0x100
    assert result["structural_analysis"]["confidence"] == "low"
    assert result["structural_analysis"]["execution_performed"] is False
