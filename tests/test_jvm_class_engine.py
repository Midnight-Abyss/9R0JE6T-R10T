import struct
import pytest

from reverse_forge.jvm_class_engine import JVMClassAnalyzer as E, JVMClassFormatError


def utf8(value):
    raw = value.encode("utf-8")
    return b"\x01" + struct.pack(">H", len(raw)) + raw


def make_class(index=1, major=52):
    name = f"MorrowSample{index}"
    cp = [
        utf8(name), b"\x07" + struct.pack(">H", 1),
        utf8("java/lang/Object"), b"\x07" + struct.pack(">H", 3),
        utf8("<init>"), utf8("()V"), utf8("Code"),
        utf8("compute"), utf8("()I"), utf8("SourceFile"),
        utf8(name + ".java"),
    ]
    header = b"\xCA\xFE\xBA\xBE" + struct.pack(">HHH", 0, major, len(cp) + 1)
    body = b"".join(cp)
    body += struct.pack(">HHHH", 0x0021, 2, 4, 0)  # flags, this, super, interfaces
    body += struct.pack(">H", 0)  # fields
    body += struct.pack(">H", 2)  # methods
    for access, name_index, descriptor_index, code in [
        (0x0001, 5, 6, b"\xB1"),
        (0x0009, 8, 9, b"\x04\xAC"),
    ]:
        code_attr = struct.pack(">HHI", 1, 1, len(code)) + code + struct.pack(">HH", 0, 0)
        body += struct.pack(">HHHH", access, name_index, descriptor_index, 1)
        body += struct.pack(">HI", 7, len(code_attr)) + code_attr
    body += struct.pack(">H", 1)  # class attributes
    body += struct.pack(">HIH", 10, 2, 11)  # SourceFile
    return header + body


@pytest.mark.parametrize("index", range(1, 11))
def test_ten_jvm_classfiles_parse(index):
    report = E.analyze_bytes(make_class(index))
    assert report["class_name"] == f"MorrowSample{index}"
    assert report["super_class"] == "java/lang/Object"
    assert report["method_count"] == 2
    assert report["bytecode_bytes"] == 3
    assert report["source_files"] == [f"MorrowSample{index}.java"]
    assert report["execution_performed"] is False


@pytest.mark.parametrize("major", [52, 55, 61, 65])
def test_multiple_jvm_class_versions(major):
    report = E.analyze_bytes(make_class(1, major))
    assert report["class_version"]["major"] == major


def test_classfile_magic_required():
    with pytest.raises(JVMClassFormatError):
        E.analyze_bytes(b"not a class")


def test_truncated_classfile_rejected():
    with pytest.raises(JVMClassFormatError):
        E.analyze_bytes(make_class()[:-5])


def test_invalid_constant_pool_reference_rejected():
    raw = bytearray(make_class())
    # this_class index is after magic/version/constant pool; corrupt its low byte.
    cp_end = 10
    cursor = cp_end
    for _ in range(11):
        tag = raw[cursor]
        if tag == 1:
            length = int.from_bytes(raw[cursor+1:cursor+3], "big")
            cursor += 3 + length
        elif tag == 7:
            cursor += 3
    raw[cursor+2:cursor+4] = b"\xff\xff"
    with pytest.raises(JVMClassFormatError):
        E.analyze_bytes(bytes(raw))


def test_correlation_engine_routes_jvm_classfile(tmp_path):
    from reverse_forge.correlation_engine import CorrelationEngine
    target = tmp_path / "MorrowSample.class"
    target.write_bytes(make_class(3))
    result = CorrelationEngine().analyze_artifact(str(target), run_ghidra=False)
    assert result["detected_format"] == "JVM Class"
    assert result["structural_analysis"]["class_name"] == "MorrowSample3"
    assert result["tool_radare2"]["status"] == "skipped"
