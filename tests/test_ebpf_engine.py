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


def make_ebpf_elf_with_license(section_name, payload):
    program = insn(0xB7, immediate=1) + insn(0x95)
    names = [".text", section_name, ".shstrtab"]
    shstr = b"\x00"
    offsets = {}
    for name in names:
        offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    text_offset = 64
    license_offset = text_offset + len(program)
    shstr_offset = license_offset + len(payload)
    shoff = shstr_offset + len(shstr)
    padding = bytes((-shoff) % 8)
    shoff += len(padding)
    header = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + bytes(7)
    header += struct.pack("<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, shoff, 0,
                          64, 56, 0, 64, 4, 3)
    null_section = bytes(64)
    text_section = struct.pack("<IIQQQQIIQQ", offsets[".text"], 1, 6, 0,
                               text_offset, len(program), 0, 0, 8, 8)
    license_section = struct.pack("<IIQQQQIIQQ", offsets[section_name], 1, 3, 0,
                                  license_offset, len(payload), 0, 0, 1, 0)
    strings_section = struct.pack("<IIQQQQIIQQ", offsets[".shstrtab"], 3, 0, 0,
                                  shstr_offset, len(shstr), 0, 0, 1, 0)
    return (header + program + payload + shstr + padding
            + null_section + text_section + license_section + strings_section)


@pytest.mark.parametrize("section_name", ["license", ".license"])
def test_ebpf_elf_license_section_is_decoded(section_name):
    result = E.analyze_elf(make_ebpf_elf_with_license(section_name, b"Dual MIT/GPL\x00"))
    assert result["bpf_license"] == "Dual MIT/GPL"
    assert result["features"]["has_license_section"] is True
    assert any(item["name"] == section_name for item in result["metadata_sections"])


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
    int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    result = E.parse_btf(header + int_type + strings)
    assert result["type_count"] == 1
    assert result["kind_counts"] == {"INT": 1}
    assert result["named_types"][0]["name"] == "int"
    assert result["type_graph"]["node_count"] == 1
    assert result["type_graph"]["nodes"][0]["details"]["int_encoding"] == {
        "encoding": 1, "bit_offset": 0, "bit_size": 32,
    }


def _make_btf(types, strings):
    return (
        struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(strings))
        + types + strings
    )


def test_btf_type_graph_resolves_recursive_struct_pointer_and_array_edges():
    strings = bytes([0]) + b"node" + bytes([0]) + b"next" + bytes([0])
    int_type = struct.pack("<III", 0, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    struct_type = (
        struct.pack("<III", 1, (4 << 24) | 1, 8)
        + struct.pack("<III", 6, 3, 0)
    )
    pointer_type = struct.pack("<III", 0, 2 << 24, 2)
    array_type = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 3, 1, 4)
    result = E.parse_btf(_make_btf(int_type + struct_type + pointer_type + array_type, strings))
    graph = result["type_graph"]

    assert graph["node_count"] == 4
    assert graph["edge_count"] == 4
    assert graph["truncated"] is False
    assert graph["nodes"][1]["details"]["members"] == [{
        "name": "next", "name_offset": 6, "type_id": 3,
        "bit_offset": 0, "bitfield_size": 0,
    }]
    assert graph["nodes"][2]["references"] == [{"role": "pointee_type", "type_id": 2}]
    assert graph["nodes"][3]["details"]["array"] == {
        "element_type_id": 3, "index_type_id": 1, "element_count": 4,
    }
    assert any(edge["source_type_id"] == 2 and edge["target_type_id"] == 3 for edge in graph["edges"])
    assert any(edge["source_type_id"] == 3 and edge["target_type_id"] == 2 for edge in graph["edges"])


def test_btf_rejects_dangling_type_references():
    pointer_type = struct.pack("<III", 0, 2 << 24, 2)
    with pytest.raises(EBPFFormatError, match="type reference 2 exceeds type count 1"):
        E.parse_btf(_make_btf(pointer_type, bytes([0])))


def test_btf_struct_bitfield_offsets_are_decoded():
    strings = bytes([0]) + b"bits" + bytes([0]) + b"flag" + bytes([0])
    int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    struct_info = (4 << 24) | (1 << 31) | 1
    struct_type = (
        struct.pack("<III", 1, struct_info, 4)
        + struct.pack("<III", 6, 1, (3 << 24) | 1)
    )
    result = E.parse_btf(_make_btf(int_type + struct_type, strings))
    member = result["type_graph"]["nodes"][1]["details"]["members"][0]
    assert member["name"] == "flag"
    assert member["type_id"] == 1
    assert member["bit_offset"] == 1
    assert member["bitfield_size"] == 3


def test_btf_vlen_uses_all_24_bits():
    parameter_count = 65_536
    parameters = bytes(parameter_count * 8)
    info = (13 << 24) | parameter_count
    function_proto = struct.pack("<III", 0, info, 0) + parameters
    result = E.parse_btf(_make_btf(function_proto, bytes([0])))
    node = result["type_graph"]["nodes"][0]
    assert node["vlen"] == parameter_count
    assert len(node["details"]["parameters"]) == E.MAX_BTF_GRAPH_ITEMS
    assert node["details"]["parameters_truncated"] is True
    assert result["type_graph"]["truncated"] is True
    assert result["type_graph"]["edge_count"] == parameter_count + 1


def test_btf_enum64_values_are_signed_and_bounded():
    signed_enum = struct.pack("<III", 0, (19 << 24) | (1 << 31) | 1, 8)
    signed_enum += struct.pack("<III", 0, 0xFFFFFFFF, 0xFFFFFFFF)
    signed_result = E.parse_btf(_make_btf(signed_enum, bytes([0])))
    assert signed_result["type_graph"]["nodes"][0]["details"]["values"][0]["value"] == -1

    value_count = E.MAX_BTF_GRAPH_ITEMS + 1
    values = struct.pack("<III", 0, 7, 0) * value_count
    large_enum = struct.pack("<III", 0, (19 << 24) | value_count, 8) + values
    bounded_result = E.parse_btf(_make_btf(large_enum, bytes([0])))
    details = bounded_result["type_graph"]["nodes"][0]["details"]
    assert details["value_count"] == value_count
    assert len(details["values"]) == E.MAX_BTF_GRAPH_ITEMS
    assert details["values_truncated"] is True
    assert bounded_result["type_graph"]["truncated"] is True


def test_btf_rejects_unknown_full_width_kind_values():
    unknown_kind = struct.pack("<III", 0, 33 << 24, 0)
    with pytest.raises(EBPFFormatError, match="unknown BTF type kind 33"):
        E.parse_btf(_make_btf(unknown_kind, bytes([0])))


def test_btf_location_metadata_kinds_are_parsed_and_linked():
    strings = bytearray(bytes([0]))
    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset

    loc_param_name = add_name("loc_param")
    loc_proto_name = add_name("loc_proto")
    function_name = add_name("function")
    prototype_name = add_name("prototype")
    section_name = add_name(".text")

    loc_param = (
        struct.pack("<III", loc_param_name, (20 << 24) | 2, 8)
        + struct.pack("<III", 2, 0x11, 0x22)
    )
    loc_proto = struct.pack("<III", loc_proto_name, (21 << 24) | 1, 0) + struct.pack("<I", 1)
    function = struct.pack("<III", function_name, (12 << 24) | 1, 4)
    prototype = struct.pack("<III", prototype_name, 13 << 24, 0)
    locsec = (
        struct.pack("<III", section_name, (22 << 24) | 1, 0)
        + struct.pack("<III", 3, 2, 16)
    )

    result = E.parse_btf(_make_btf(loc_param + loc_proto + function + prototype + locsec, bytes(strings)))
    graph = result["type_graph"]
    assert graph["node_count"] == 5
    assert graph["edge_count"] == 5
    assert graph["nodes"][0]["details"] == {
        "flags": 2, "flag_names": ["CONST"], "unknown_flag_bits": 0,
        "values": [0x11, 0x22], "value_count": 2,
    }
    assert graph["nodes"][1]["details"]["location_param_type_ids"] == [1]
    assert graph["nodes"][4]["details"]["locations"] == [{
        "function_type_id": 3, "location_proto_type_id": 2, "offset": 16,
    }]
    assert any(edge["source_type_id"] == 5 and edge["target_kind"] == "FUNC" for edge in graph["edges"])
    assert any(edge["source_type_id"] == 5 and edge["target_kind"] == "LOC_PROTO" for edge in graph["edges"])


def test_btf_location_metadata_rejects_dangling_references():
    loc_proto = struct.pack("<III", 0, (21 << 24) | 1, 0) + struct.pack("<I", 9)
    with pytest.raises(EBPFFormatError, match="type reference 9 exceeds type count 1"):
        E.parse_btf(_make_btf(loc_proto, bytes([0])))


def test_btf_alias_and_qualifier_chains_resolve_and_report_cycles():
    strings = bytearray(bytes([0]))
    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset

    int_name = add_name("int")
    alias_name = add_name("alias")
    const_name = add_name("const_alias")
    tag_name = add_name("tagged")
    volatile_name = add_name("cycle_a")
    restrict_name = add_name("cycle_b")
    int_type = struct.pack("<III", int_name, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    typedef = struct.pack("<III", alias_name, 8 << 24, 1)
    const = struct.pack("<III", const_name, 10 << 24, 2)
    type_tag = struct.pack("<III", tag_name, 18 << 24, 3)
    volatile = struct.pack("<III", volatile_name, 9 << 24, 6)
    restrict = struct.pack("<III", restrict_name, 11 << 24, 5)

    result = E.parse_btf(_make_btf(int_type + typedef + const + type_tag + volatile + restrict, bytes(strings)))
    nodes = result["type_graph"]["nodes"]
    assert nodes[1]["canonical_type"] == {"status": "resolved", "type_id": 1, "kind": "INT"}
    assert nodes[2]["canonical_type"] == {"status": "resolved", "type_id": 1, "kind": "INT"}
    assert nodes[3]["canonical_type"] == {"status": "resolved", "type_id": 1, "kind": "INT"}
    assert nodes[4]["canonical_type"]["status"] == "cycle"
    assert nodes[5]["canonical_type"]["status"] == "cycle"


def test_btf_location_metadata_respects_big_endian_encoding():
    strings = bytes([0]) + b"loc" + bytes([0])
    location_param = struct.pack(">III", 1, (20 << 24) | 1, 4) + struct.pack(">II", 2, 0x1234)
    header = struct.pack(">HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(location_param), len(location_param), len(strings))
    result = E.parse_btf(header + location_param + strings, byteorder="big")
    assert result["type_graph"]["nodes"][0]["details"]["flags"] == 2
    assert result["type_graph"]["nodes"][0]["details"]["flag_names"] == ["CONST"]
    assert result["type_graph"]["nodes"][0]["details"]["values"] == [0x1234]


def test_btf_map_definitions_decode_hash_map_type_key_value_and_bounds():
    strings = bytearray(bytes([0]))
    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset

    int_name = add_name("__u32")
    map_name = add_name("map_def")
    type_name = add_name("type")
    max_entries_name = add_name("max_entries")
    key_name = add_name("key")
    value_name = add_name("value")
    variable_name = add_name("my_map")
    datasec_name = add_name(".maps")

    int_type = struct.pack("<III", int_name, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    map_type_array = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 1, 1, 1)
    map_type_ptr = struct.pack("<III", 0, 2 << 24, 2)
    max_entries_array = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 1, 1, 1024)
    max_entries_ptr = struct.pack("<III", 0, 2 << 24, 4)
    key_ptr = struct.pack("<III", 0, 2 << 24, 1)
    value_ptr = struct.pack("<III", 0, 2 << 24, 1)
    map_struct = struct.pack("<III", map_name, (4 << 24) | 4, 32)
    map_struct += struct.pack("<III", type_name, 3, 0)
    map_struct += struct.pack("<III", max_entries_name, 5, 64)
    map_struct += struct.pack("<III", key_name, 6, 128)
    map_struct += struct.pack("<III", value_name, 7, 192)
    map_var = struct.pack("<III", variable_name, 14 << 24, 8) + struct.pack("<I", 1)
    maps_datasec = struct.pack("<III", datasec_name, (15 << 24) | 1, 32) + struct.pack("<III", 9, 0, 32)

    btf = E.parse_btf(_make_btf(
        int_type + map_type_array + map_type_ptr + max_entries_array + max_entries_ptr
        + key_ptr + value_ptr + map_struct + map_var + maps_datasec,
        bytes(strings),
    ))
    result = E._extract_btf_map_definitions(btf, bytes(32))
    assert result["status"] == "complete"
    assert result["map_count"] == 1
    map_record = result["maps"][0]
    assert map_record["name"] == "my_map"
    assert map_record["map_type"] == {"id": 1, "name": "HASH"}
    assert map_record["max_entries"] == 1024
    assert map_record["key_type"] == {"type_id": 1, "kind": "INT", "name": "__u32", "status": "resolved", "size_bytes": 4}
    assert map_record["key_size"] == 4
    assert map_record["value_type"] == {"type_id": 1, "kind": "INT", "name": "__u32", "status": "resolved", "size_bytes": 4}
    assert map_record["value_size"] == 4
    assert map_record["section_bounds_valid"] is True

    truncated = E._extract_btf_map_definitions(btf, bytes(16))
    assert truncated["status"] == "partial"
    assert truncated["maps"][0]["section_bounds_valid"] is False
    assert any("differs from ELF .maps size" in item for item in truncated["diagnostics"])


def test_btf_map_in_map_definition_exposes_inner_map_candidate():
    strings = bytearray(bytes([0]))
    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset

    int_name = add_name("__u32")
    inner_name = add_name("inner_map")
    inner_value_name = add_name("value")
    array_map_name = add_name("outer_map")
    type_name = add_name("type")
    max_entries_name = add_name("max_entries")
    key_name = add_name("key")
    value_name = add_name("value")
    values_name = add_name("values")
    variable_name = add_name("outer")
    datasec_name = add_name(".maps")

    int_type = struct.pack("<III", int_name, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    map_type_array = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 1, 1, 12)
    map_type_ptr = struct.pack("<III", 0, 2 << 24, 2)
    max_entries_array = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 1, 1, 1)
    max_entries_ptr = struct.pack("<III", 0, 2 << 24, 4)
    key_ptr = struct.pack("<III", 0, 2 << 24, 1)
    value_ptr = struct.pack("<III", 0, 2 << 24, 1)
    inner_struct = (
        struct.pack("<III", inner_name, (4 << 24) | 1, 4)
        + struct.pack("<III", inner_value_name, 1, 0)
    )
    inner_ptr = struct.pack("<III", 0, 2 << 24, 8)
    inner_array = struct.pack("<III", 0, 3 << 24, 0) + struct.pack("<III", 9, 1, 1)
    outer_struct = struct.pack("<III", array_map_name, (4 << 24) | 5, 40)
    outer_struct += struct.pack("<III", type_name, 3, 0)
    outer_struct += struct.pack("<III", max_entries_name, 5, 64)
    outer_struct += struct.pack("<III", key_name, 6, 128)
    outer_struct += struct.pack("<III", value_name, 7, 192)
    outer_struct += struct.pack("<III", values_name, 10, 256)
    outer_var = struct.pack("<III", variable_name, 14 << 24, 11) + struct.pack("<I", 1)
    maps_datasec = struct.pack("<III", datasec_name, (15 << 24) | 1, 40) + struct.pack("<III", 12, 0, 40)

    btf = E.parse_btf(_make_btf(
        int_type + map_type_array + map_type_ptr + max_entries_array + max_entries_ptr
        + key_ptr + value_ptr + inner_struct + inner_ptr + inner_array
        + outer_struct + outer_var + maps_datasec,
        bytes(strings),
    ))
    result = E._extract_btf_map_definitions(btf, bytes(40))
    assert result["status"] == "complete"
    map_record = result["maps"][0]
    assert map_record["map_type"] == {"id": 12, "name": "ARRAY_OF_MAPS"}
    assert map_record["inner_map_candidates"] == [{
        "field": "values",
        "type_id": 8,
        "type": {"type_id": 8, "kind": "STRUCT", "name": "inner_map", "status": "resolved", "size_bytes": 4},
    }]


def test_core_relocations_resolve_fields_types_and_enum_values_by_name():
    def build_btf(target=False):
        strings = bytearray(bytes([0]))
        def add_name(value):
            offset = len(strings)
            strings.extend(value.encode("ascii") + bytes([0]))
            return offset

        int32_name = add_name("s32")
        int64_name = add_name("s64")
        struct_name = add_name("task_struct___v2" if target else "task_struct")
        pid_name = add_name("pid")
        state_name = add_name("state")
        absent_name = add_name("absent")
        enum_name = add_name("color___target" if target else "color")
        red_name = add_name("RED")
        green_name = add_name("GREEN")
        blue_name = add_name("BLUE")

        int32 = struct.pack("<III", int32_name, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
        int64 = struct.pack("<III", int64_name, 1 << 24, 8) + struct.pack("<I", (1 << 24) | 64)
        if target:
            members = struct.pack("<III", state_name, 2, 0) + struct.pack("<III", pid_name, 1, 64)
            struct_type = struct.pack("<III", struct_name, (4 << 24) | 2, 12) + members
            enum_values = struct.pack("<II", green_name, 20) + struct.pack("<II", red_name, 10)
            enum_type = struct.pack("<III", enum_name, (1 << 31) | ((6 << 24) | 2), 4) + enum_values
        else:
            members = (
                struct.pack("<III", pid_name, 1, 0)
                + struct.pack("<III", state_name, 2, 64)
                + struct.pack("<III", absent_name, 1, 128)
            )
            struct_type = struct.pack("<III", struct_name, (4 << 24) | 3, 20) + members
            enum_values = (
                struct.pack("<II", red_name, 1)
                + struct.pack("<II", green_name, 2)
                + struct.pack("<II", blue_name, 3)
            )
            enum_type = struct.pack("<III", enum_name, (1 << 31) | ((6 << 24) | 3), 4) + enum_values
        return E.parse_btf(_make_btf(int32 + int64 + struct_type + enum_type, bytes(strings)))

    local_btf = build_btf(False)
    target_btf = build_btf(True)
    relocations = [
        {"section": ".text", "instruction_offset": 0, "type_id": 3, "access_string": "0:0", "kind": "FIELD_BYTE_OFFSET"},
        {"section": ".text", "instruction_offset": 8, "type_id": 3, "access_string": "0:0", "kind": "FIELD_BYTE_SIZE"},
        {"section": ".text", "instruction_offset": 16, "type_id": 3, "access_string": "0:0", "kind": "FIELD_SIGNED"},
        {"section": ".text", "instruction_offset": 24, "type_id": 3, "access_string": "0:2", "kind": "FIELD_EXISTS"},
        {"section": ".text", "instruction_offset": 32, "type_id": 3, "access_string": "0", "kind": "TYPE_ID_LOCAL"},
        {"section": ".text", "instruction_offset": 40, "type_id": 3, "access_string": "0", "kind": "TYPE_ID_TARGET"},
        {"section": ".text", "instruction_offset": 48, "type_id": 3, "access_string": "0", "kind": "TYPE_EXISTS"},
        {"section": ".text", "instruction_offset": 56, "type_id": 3, "access_string": "0", "kind": "TYPE_SIZE"},
        {"section": ".text", "instruction_offset": 64, "type_id": 1, "access_string": "0", "kind": "TYPE_MATCHES"},
        {"section": ".text", "instruction_offset": 72, "type_id": 3, "access_string": "0", "kind": "TYPE_MATCHES"},
        {"section": ".text", "instruction_offset": 80, "type_id": 4, "access_string": "2", "kind": "ENUMVAL_EXISTS"},
        {"section": ".text", "instruction_offset": 88, "type_id": 4, "access_string": "0", "kind": "ENUMVAL_VALUE"},
    ]

    result = E.resolve_core_relocations(local_btf, target_btf, relocations, pointer_size=8)
    assert result["status"] == "complete"
    assert result["resolved_count"] == len(relocations)
    values = [item["value"] for item in result["relocations"]]
    assert values == [8, 4, True, False, 3, 3, True, 12, True, False, False, 10]


def test_core_enum_value_access_string_uses_single_component_index():
    # clang/libbpf encode enum relocations as "<enumerator index>" with no
    # leading zero component; a multi-component string must stay invalid
    # rather than being silently reinterpreted.
    strings = bytearray(bytes([0]))

    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset

    enum_name = add_name("sample_enum")
    red_name = add_name("SAMPLE_RED")
    green_name = add_name("SAMPLE_GREEN")
    local_enum = struct.pack("<III", enum_name, (6 << 24) | 2, 4) + \
        struct.pack("<II", red_name, 1) + struct.pack("<II", green_name, 2)
    target_enum = struct.pack("<III", enum_name, (6 << 24) | 2, 4) + \
        struct.pack("<II", red_name, 9) + struct.pack("<II", green_name, 8)
    local_btf = E.parse_btf(_make_btf(local_enum, bytes(strings)))
    target_btf = E.parse_btf(_make_btf(target_enum, bytes(strings)))
    result = E.resolve_core_relocations(local_btf, target_btf, [
        {"type_id": 1, "access_string": "1", "kind": "ENUMVAL_EXISTS"},
        {"type_id": 1, "access_string": "1", "kind": "ENUMVAL_VALUE"},
    ])
    assert [item["value"] for item in result["relocations"]] == [True, 8]
    legacy = E.resolve_core_relocations(local_btf, target_btf, [
        {"type_id": 1, "access_string": "0:1", "kind": "ENUMVAL_EXISTS"},
    ])
    assert legacy["relocations"][0]["reason"] == "invalid_enum_access_string"


def test_core_bitfield_relocations_use_target_storage_layout_and_endianness():
    def build_bitfield_btf():
        strings = bytearray(bytes([0]))
        def add_name(value):
            offset = len(strings)
            strings.extend(value.encode("ascii") + bytes([0]))
            return offset
        int_name = add_name("u32")
        struct_name = add_name("flags_struct")
        field_name = add_name("flags")
        int_type = struct.pack("<III", int_name, 1 << 24, 4) + struct.pack("<I", 32)
        member = struct.pack("<III", field_name, 1, (3 << 24) | 13)
        struct_type = struct.pack("<III", struct_name, (1 << 31) | ((4 << 24) | 1), 4) + member
        return E.parse_btf(_make_btf(int_type + struct_type, bytes(strings)))

    local_btf = build_bitfield_btf()
    target_btf = build_bitfield_btf()
    relos = [
        {"type_id": 2, "access_string": "0:0", "kind": "FIELD_BYTE_OFFSET"},
        {"type_id": 2, "access_string": "0:0", "kind": "FIELD_BYTE_SIZE"},
        {"type_id": 2, "access_string": "0:0", "kind": "FIELD_LSHIFT_U64"},
        {"type_id": 2, "access_string": "0:0", "kind": "FIELD_RSHIFT_U64"},
    ]
    little = E.resolve_core_relocations(local_btf, target_btf, relos, target_byteorder="little")
    assert [item["value"] for item in little["relocations"]] == [0, 4, 48, 61]
    big = E.resolve_core_relocations(local_btf, target_btf, relos, target_byteorder="big")
    assert [item["value"] for item in big["relocations"]] == [0, 4, 45, 61]
    unspecified = E.resolve_core_relocations(local_btf, target_btf, relos)
    assert unspecified["relocations"][2]["status"] == "unresolved"
    assert unspecified["relocations"][2]["reason"] == "target_byteorder_required_for_left_shift"


def test_core_type_exists_and_matches_do_not_collapse_ambiguous_targets_to_false():
    def build_int(name, duplicate=False):
        strings = bytearray(bytes([0]))
        def add_name(value):
            offset = len(strings)
            strings.extend(value.encode("ascii") + bytes([0]))
            return offset
        name_offset = add_name(name)
        record = struct.pack("<III", name_offset, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
        types = record + (record if duplicate else b"")
        return E.parse_btf(_make_btf(types, bytes(strings)))

    local_btf = build_int("u32")
    ambiguous_target = build_int("u32", duplicate=True)
    relocations = [
        {"type_id": 1, "access_string": "0", "kind": "TYPE_EXISTS"},
        {"type_id": 1, "access_string": "0", "kind": "TYPE_MATCHES"},
    ]
    result = E.resolve_core_relocations(local_btf, ambiguous_target, relocations)
    assert result["status"] == "partial"
    assert result["unresolved_count"] == 2
    assert [item["reason"] for item in result["relocations"]] == [
        "ambiguous_target_type", "ambiguous_target_type",
    ]
    assert all(item["status"] == "unresolved" for item in result["relocations"])


def test_core_type_resolution_fails_closed_when_target_type_nodes_are_truncated():
    strings = bytes([0]) + b"u32" + bytes([0])
    int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    local_btf = E.parse_btf(_make_btf(int_type, strings))
    target_btf = E.parse_btf(_make_btf(int_type, strings))
    target_btf["type_count"] = 2
    target_btf["type_graph"]["node_count"] = 2
    target_btf["type_graph"]["nodes_emitted"] = 1
    target_btf["type_graph"]["truncated"] = True

    result = E.resolve_core_relocations(local_btf, target_btf, [
        {"type_id": 1, "access_string": "0", "kind": "TYPE_EXISTS"},
        {"type_id": 1, "access_string": "0", "kind": "TYPE_MATCHES"},
    ])
    assert result["status"] == "partial"
    assert result["unresolved_count"] == 2
    assert all(item["reason"] == "target_type_graph_truncated" for item in result["relocations"])


def test_core_type_exists_and_matches_return_false_only_for_definitive_absence():
    def build_int(name):
        strings = bytes([0]) + name.encode("ascii") + bytes([0])
        int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
        return E.parse_btf(_make_btf(int_type, strings))

    local_btf = build_int("u32")
    target_btf = build_int("s32")
    result = E.resolve_core_relocations(local_btf, target_btf, [
        {"type_id": 1, "access_string": "0", "kind": "TYPE_EXISTS"},
        {"type_id": 1, "access_string": "0", "kind": "TYPE_MATCHES"},
    ])
    assert result["status"] == "complete"
    assert result["resolved_count"] == 2
    assert [item["value"] for item in result["relocations"]] == [False, False]
    assert result["unresolved_count"] == 0


def test_core_anonymous_type_match_stays_unresolved_when_another_candidate_is_incomplete():
    strings = bytearray(bytes([0]))
    def add_name(value):
        offset = len(strings)
        strings.extend(value.encode("ascii") + bytes([0]))
        return offset
    int_name = add_name("u32")
    member_name = add_name("field")
    int_type = struct.pack("<III", int_name, 1 << 24, 4) + struct.pack("<I", (1 << 24) | 32)
    local_struct = struct.pack("<III", 0, (4 << 24) | 1, 4) + struct.pack("<III", member_name, 1, 0)
    local_btf = E.parse_btf(_make_btf(int_type + local_struct, bytes(strings)))

    target_struct_a = struct.pack("<III", 0, (4 << 24) | 1, 4) + struct.pack("<III", member_name, 1, 0)
    target_struct_b = struct.pack("<III", 0, (4 << 24) | 1, 4) + struct.pack("<III", member_name, 1, 0)
    target_btf = E.parse_btf(_make_btf(int_type + target_struct_a + target_struct_b, bytes(strings)))
    target_btf["type_graph"]["nodes"][2]["details"]["members_truncated"] = True
    target_btf["type_graph"]["truncated"] = True
    target_btf["type_graph"]["details_truncated"] = True

    result = E.resolve_core_relocations(local_btf, target_btf, [
        {"type_id": 2, "access_string": "0", "kind": "TYPE_ID_TARGET"},
        {"type_id": 2, "access_string": "0", "kind": "TYPE_EXISTS"},
    ])
    assert result["status"] == "partial"
    assert result["unresolved_count"] == 2
    assert [item["reason"] for item in result["relocations"]] == [
        "anonymous_target_type_match_incomplete",
        "anonymous_target_type_match_incomplete",
    ]


def test_core_resolution_requires_target_btf_and_explicit_pointer_size():
    strings = bytes([0]) + b"int" + bytes([0])
    int_type = struct.pack("<III", 1, 1 << 24, 4) + struct.pack("<I", 32)
    pointer_type = struct.pack("<III", 0, 2 << 24, 1)
    local_btf = E.parse_btf(_make_btf(int_type + pointer_type, strings))
    missing = E.resolve_core_relocations(local_btf, None, [
        {"type_id": 2, "access_string": "0", "kind": "TYPE_SIZE"},
    ])
    assert missing["status"] == "target_btf_not_supplied"
    assert missing["unresolved_count"] == 1

    without_size = E.resolve_core_relocations(local_btf, local_btf, [
        {"type_id": 2, "access_string": "0", "kind": "TYPE_SIZE"},
    ])
    assert without_size["relocations"][0]["status"] == "unresolved"
    assert without_size["relocations"][0]["reason"] == "target_pointer_size_required"
    with_size = E.resolve_core_relocations(local_btf, local_btf, [
        {"type_id": 2, "access_string": "0", "kind": "TYPE_SIZE"},
    ], pointer_size=8)
    assert with_size["relocations"][0]["value"] == 8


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
