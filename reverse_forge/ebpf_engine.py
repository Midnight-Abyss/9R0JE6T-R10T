"""Static eBPF instruction, BTF and CO-RE metadata analysis.

This module never loads, verifies in-kernel, attaches, or executes BPF programs.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import struct
from typing import Dict, List


class EBPFFormatError(ValueError):
    pass


@dataclass(frozen=True)
class EBPFInstruction:
    index: int
    opcode: int
    operation_class: str
    operation: str
    dst_reg: int
    src_reg: int
    offset: int
    immediate: int
    branch_target: int | None
    source_mode: str | None = None
    memory_mode: str | None = None
    width_bytes: int | None = None
    call_kind: str | None = None
    pseudo_source: str | None = None
    atomic_operation: str | None = None


class EBPFAnalyzer:
    CLASS_NAMES = {0: "LD", 1: "LDX", 2: "ST", 3: "STX", 4: "ALU", 5: "JMP", 6: "JMP32", 7: "ALU64"}
    ALU_OPS = {
        0x00: "ADD", 0x10: "SUB", 0x20: "MUL", 0x30: "DIV", 0x40: "OR",
        0x50: "AND", 0x60: "LSH", 0x70: "RSH", 0x80: "NEG", 0x90: "MOD",
        0xA0: "XOR", 0xB0: "MOV", 0xC0: "ARSH", 0xD0: "END",
    }
    JMP_OPS = {
        0x00: "JA", 0x10: "JEQ", 0x20: "JGT", 0x30: "JGE", 0x40: "JSET",
        0x50: "JNE", 0x60: "JSGT", 0x70: "JSGE", 0x80: "CALL", 0x90: "EXIT",
        0xA0: "JLT", 0xB0: "JLE", 0xC0: "JSLT", 0xD0: "JSLE",
    }
    HELPERS = {
        1: "map_lookup_elem", 2: "map_update_elem", 3: "map_delete_elem",
        4: "probe_read", 5: "ktime_get_ns", 6: "trace_printk", 7: "get_prandom_u32",
        8: "get_smp_processor_id", 12: "tail_call", 14: "get_current_pid_tgid",
        25: "perf_event_output", 113: "probe_read_kernel", 130: "ringbuf_reserve",
        131: "ringbuf_submit", 132: "ringbuf_discard",
    }
    WIDTHS = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}
    MEMORY_MODES = {0x20: "ABS", 0x40: "IND", 0x60: "MEM", 0x80: "MEMSX", 0xC0: "ATOMIC"}
    PSEUDO_SOURCES = {
        0: "immediate", 1: "map_fd", 2: "map_value", 3: "btf_id",
        4: "function", 5: "map_index", 6: "map_index_value",
    }
    ATOMIC_OPS = {
        0x00: "ADD", 0x40: "OR", 0x50: "AND", 0xA0: "XOR",
        0xE0: "XCHG", 0xF0: "CMPXCHG",
    }
    BTF_KINDS = {
        1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION",
        6: "ENUM", 7: "FWD", 8: "TYPEDEF", 9: "VOLATILE",
        10: "CONST", 11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO",
        14: "VAR", 15: "DATASEC", 16: "FLOAT", 17: "DECL_TAG",
        18: "TYPE_TAG", 19: "ENUM64", 20: "LOC_PARAM",
        21: "LOC_PROTO", 22: "LOCSEC",
    }
    CORE_RELO_KINDS = {
        0: "FIELD_BYTE_OFFSET", 1: "FIELD_BYTE_SIZE", 2: "FIELD_EXISTS",
        3: "FIELD_SIGNED", 4: "FIELD_LSHIFT_U64", 5: "FIELD_RSHIFT_U64",
        6: "TYPE_ID_LOCAL", 7: "TYPE_ID_TARGET", 8: "TYPE_EXISTS",
        9: "TYPE_SIZE", 10: "ENUMVAL_EXISTS", 11: "ENUMVAL_VALUE",
        12: "TYPE_MATCHES", 13: "ENUMVAL64_EXISTS", 14: "ENUMVAL64_VALUE",
    }
    MAX_BTF_BYTES = 64 * 1024 * 1024
    MAX_BTF_TYPES = 1_000_000
    MAX_BTF_EXT_RECORDS = 1_000_000
    MAX_BTF_GRAPH_NODES = 50_000
    MAX_BTF_GRAPH_ITEMS = 50_000
    MAX_BTF_GRAPH_EDGES = 200_000

    @staticmethod
    def _endian_prefix(byteorder: str) -> str:
        if byteorder == "little":
            return "<"
        if byteorder == "big":
            return ">"
        raise ValueError("byteorder must be 'little' or 'big'")

    @staticmethod
    def _btf_string(strings: bytes, offset: int) -> str:
        if offset < 0 or offset >= len(strings):
            return ""
        end = strings.find(b"\x00", offset)
        if end < 0:
            return ""
        return strings[offset:end].decode("utf-8", errors="replace")

    @classmethod
    def decode_program(cls, code: bytes, max_instructions: int = 1_000_000, byteorder: str = "little") -> Dict:
        if not isinstance(code, (bytes, bytearray, memoryview)):
            raise TypeError("eBPF code must be bytes-like")
        code = bytes(code)
        if len(code) % 8:
            raise EBPFFormatError("eBPF instruction section length is not divisible by 8")
        if not isinstance(max_instructions, int) or isinstance(max_instructions, bool) or max_instructions <= 0:
            raise ValueError("max_instructions must be a positive integer")
        count = len(code) // 8
        if count > max_instructions:
            raise EBPFFormatError("eBPF instruction budget exceeded")
        prefix = cls._endian_prefix(byteorder)
        decoded: List[EBPFInstruction] = []
        warnings: List[str] = []
        helper_calls, bpf_calls, kfunc_calls, stack_accesses = [], [], [], []
        histogram = Counter()
        branch_count = exit_count = 0
        continuation_slots = set()
        index = 0

        while index < count:
            off = index * 8
            opcode, regs, jump_off, imm = struct.unpack_from(prefix + "BBhi", code, off)
            dst, src = regs & 0x0F, (regs >> 4) & 0x0F
            cls_id = opcode & 0x07
            class_name = cls.CLASS_NAMES[cls_id]
            operation_code = opcode & 0xF0
            mode = opcode & 0xE0
            size_code = opcode & 0x18
            source_bit = opcode & 0x08
            width = cls.WIDTHS.get(size_code)
            source_mode = None
            memory_mode = cls.MEMORY_MODES.get(mode)
            call_kind = None
            pseudo_source = None
            atomic_operation = None
            branch_target = None

            if opcode == 0x18:  # BPF_LD | BPF_DW | BPF_IMM
                if index + 1 >= count:
                    raise EBPFFormatError("truncated LD_IMM64 instruction pair")
                next_opcode, next_regs, next_off, high_imm = struct.unpack_from(prefix + "BBhi", code, off + 8)
                if next_opcode != 0 or next_regs != 0 or next_off != 0:
                    warnings.append(f"LD_IMM64 continuation at instruction slot {index + 1} is non-canonical")
                value = ((high_imm & 0xFFFFFFFF) << 32) | (imm & 0xFFFFFFFF)
                pseudo_source = cls.PSEUDO_SOURCES.get(src, f"unknown_pseudo_source_{src}")
                decoded.append(EBPFInstruction(
                    index, opcode, "LD", "LD_IMM64", dst, src, jump_off, value, None,
                    source_mode="pseudo" if src else "immediate",
                    memory_mode=None, width_bytes=8, pseudo_source=pseudo_source,
                ))
                histogram["LD_IMM64"] += 1
                continuation_slots.add(index + 1)
                index += 2
                continue

            if cls_id in (4, 7):
                operation = cls.ALU_OPS.get(operation_code, f"ALU_0x{operation_code:02x}")
                source_mode = "register" if source_bit else "immediate"
                if operation == "END":
                    source_mode = "big_endian" if source_bit else "little_endian"
            elif cls_id in (5, 6):
                operation = cls.JMP_OPS.get(operation_code, f"JMP_0x{operation_code:02x}")
                source_mode = "register" if source_bit else "immediate"
            elif cls_id == 0:
                if mode == 0x20:
                    operation = "LD_ABS"
                elif mode == 0x40:
                    operation = "LD_IND"
                else:
                    operation = f"LD_0x{opcode:02x}"
            elif cls_id == 1:
                operation = "LDX_MEMSX" if mode == 0x80 else "LDX_MEM" if mode == 0x60 else f"LDX_0x{opcode:02x}"
            elif cls_id == 2:
                operation = "ST_MEM" if mode == 0x60 else f"ST_0x{opcode:02x}"
            else:
                operation = "STX_ATOMIC" if mode == 0xC0 else "STX_MEM" if mode == 0x60 else f"STX_0x{opcode:02x}"

            if dst > 10 or src > 10:
                warnings.append(f"register index outside r0-r10 at instruction slot {index}")

            if cls_id in (5, 6) and operation not in {"CALL", "EXIT"}:
                branch_target = index + 1 + jump_off
                branch_count += 1
                if branch_target < 0 or branch_target >= count:
                    warnings.append(f"branch target out of bounds at instruction slot {index}: {branch_target}")

            if operation == "CALL":
                if src == 0:
                    call_kind = "helper"
                    helper_calls.append({
                        "instruction": index, "helper_id": imm,
                        "helper_name": cls.HELPERS.get(imm, "unknown_helper"),
                    })
                elif src == 1:
                    call_kind = "bpf_to_bpf"
                    target = index + 1 + imm
                    bpf_calls.append({"instruction": index, "target": target, "relative_immediate": imm})
                    if target < 0 or target >= count:
                        warnings.append(f"BPF-to-BPF call target out of bounds at instruction slot {index}: {target}")
                elif src == 2:
                    call_kind = "kfunc"
                    kfunc_calls.append({"instruction": index, "btf_id": imm})
                else:
                    call_kind = f"unknown_pseudo_call_{src}"
                    warnings.append(f"unknown BPF call source register {src} at instruction slot {index}")

            if operation == "EXIT":
                exit_count += 1

            if cls_id in (1, 2, 3) and mode in (0x60, 0x80, 0xC0):
                access_kind = "read" if cls_id == 1 else "write"
                base_reg = src if cls_id == 1 else dst
                if mode == 0xC0:
                    atomic_operation = cls.ATOMIC_OPS.get(imm & 0xF0, f"UNKNOWN_ATOMIC_0x{imm & 0xF0:02x}")
                    access_kind = "atomic"
                if base_reg == 10 and width is not None:
                    end_offset = jump_off + width
                    in_bounds = jump_off >= -512 and end_offset <= 0
                    access = {
                        "instruction": index, "kind": access_kind, "offset": jump_off,
                        "width_bytes": width, "end_offset": end_offset, "in_bounds": in_bounds,
                    }
                    stack_accesses.append(access)
                    if not in_bounds:
                        warnings.append(
                            f"frame-pointer stack access outside [-512,0] at instruction slot {index}: "
                            f"offset={jump_off}, width={width}"
                        )

            histogram[operation] += 1
            decoded.append(EBPFInstruction(
                index, opcode, class_name, operation, dst, src, jump_off, imm, branch_target,
                source_mode=source_mode, memory_mode=memory_mode, width_bytes=width,
                call_kind=call_kind, pseudo_source=pseudo_source, atomic_operation=atomic_operation,
            ))
            index += 1

        for item in decoded:
            if item.branch_target is not None and item.branch_target in continuation_slots:
                warnings.append(f"branch target lands on LD_IMM64 continuation at instruction slot {item.branch_target}")

        # Build a bounded control-flow edge list over actual instruction starts.
        starts = [item.index for item in decoded]
        next_start = {starts[i]: starts[i + 1] for i in range(len(starts) - 1)}
        edges = []
        for item in decoded:
            nxt = next_start.get(item.index)
            if item.operation == "EXIT":
                continue
            if item.operation in cls.JMP_OPS.values() and item.operation not in {"CALL", "EXIT"}:
                if item.branch_target is not None and 0 <= item.branch_target < count and item.branch_target not in continuation_slots:
                    edges.append({"from": item.index, "to": item.branch_target, "kind": "branch"})
                if item.operation != "JA" and nxt is not None:
                    edges.append({"from": item.index, "to": nxt, "kind": "fallthrough"})
            else:
                if nxt is not None:
                    edges.append({"from": item.index, "to": nxt, "kind": "fallthrough"})
            if item.call_kind == "bpf_to_bpf":
                target = item.index + 1 + item.immediate
                if 0 <= target < count and target not in continuation_slots:
                    edges.append({"from": item.index, "to": target, "kind": "call"})

        reachable = set()
        adjacency = {}
        for edge in edges:
            adjacency.setdefault(edge["from"], []).append(edge["to"])
        if starts:
            pending = [starts[0]]
            while pending:
                current = pending.pop()
                if current in reachable:
                    continue
                reachable.add(current)
                pending.extend(adjacency.get(current, []))
        unreachable = [slot for slot in starts if slot not in reachable]

        return {
            "instruction_count": len(decoded),
            "instruction_slots": count,
            "op_histogram": dict(sorted(histogram.items())),
            "branch_count": branch_count,
            "exit_count": exit_count,
            "helper_calls": helper_calls,
            "bpf_calls": bpf_calls,
            "kfunc_calls": kfunc_calls,
            "stack_accesses": stack_accesses,
            "control_flow_edges": edges[:4096],
            "unreachable_instruction_slots": unreachable[:4096],
            "warnings": warnings,
            "instructions": [instruction.__dict__ for instruction in decoded[:256]],
            "endianness": byteorder,
            "analysis_mode": "static_decode_only",
            "execution_performed": False,
        }

    @classmethod
    def _parse_btf(cls, data: bytes, byteorder: str = "little") -> tuple[Dict, bytes]:
        if len(data) < 24 or len(data) > cls.MAX_BTF_BYTES:
            raise EBPFFormatError("BTF section size is outside supported bounds")
        prefix = cls._endian_prefix(byteorder)
        magic, version, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(
            prefix + "HBBIIIII", data, 0
        )
        if magic != 0xEB9F:
            raise EBPFFormatError("invalid BTF magic")
        if version != 1:
            raise EBPFFormatError(f"unsupported BTF version: {version}")
        if hdr_len < 24 or hdr_len > len(data):
            raise EBPFFormatError("invalid BTF header length")
        type_start, type_end = hdr_len + type_off, hdr_len + type_off + type_len
        str_start, str_end = hdr_len + str_off, hdr_len + str_off + str_len
        if type_start < hdr_len or type_end > len(data) or str_start < hdr_len or str_end > len(data):
            raise EBPFFormatError("BTF type/string range exceeds section bounds")
        strings = data[str_start:str_end]
        counts = Counter()
        named_types = []
        graph_nodes = []
        all_references = []
        graph_details_truncated = False
        cursor = type_start
        type_id = 1
        linkage_names = {0: "static", 1: "global", 2: "extern"}
        location_flag_names = {1: "SIGNED", 2: "CONST", 4: "ADDR", 8: "REG", 16: "DEREF", 32: "OFFSET"}

        while cursor < type_end:
            if type_id > cls.MAX_BTF_TYPES or cursor + 12 > type_end:
                raise EBPFFormatError("BTF type count/record exceeds supported bounds")
            name_off, info, size_or_type = struct.unpack_from(prefix + "III", data, cursor)
            kind = (info >> 24) & 0x7F
            vlen = info & 0x00FFFFFF
            kind_flag = bool(info & 0x80000000)
            extra_sizes = {
                1: 4, 2: 0, 3: 12, 4: vlen * 12, 5: vlen * 12,
                6: vlen * 8, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
                12: 0, 13: vlen * 8, 14: 4, 15: vlen * 12,
                16: 0, 17: 4, 18: 0, 19: vlen * 12,
                20: 4 + vlen * 4, 21: vlen * 4, 22: vlen * 12,
            }
            if kind not in extra_sizes:
                raise EBPFFormatError(f"unknown BTF type kind {kind} at type id {type_id}")
            extra_size = extra_sizes[kind]
            record_end = cursor + 12 + extra_size
            if record_end > type_end:
                raise EBPFFormatError(f"truncated BTF {cls.BTF_KINDS[kind]} record at type id {type_id}")

            kind_name = cls.BTF_KINDS[kind]
            counts[kind_name] += 1
            name = cls._btf_string(strings, name_off)
            if name and len(named_types) < 512:
                named_types.append({
                    "id": type_id, "name": name, "kind": kind_name,
                    "size_or_type": size_or_type, "vlen": vlen, "kind_flag": kind_flag,
                })

            details = {}
            references = []
            emit_node = type_id <= cls.MAX_BTF_GRAPH_NODES

            def add_reference(role: str, referenced_type_id: int) -> None:
                if len(all_references) >= cls.MAX_BTF_GRAPH_EDGES:
                    raise EBPFFormatError("BTF type reference budget exceeded")
                if emit_node:
                    references.append({"role": role, "type_id": referenced_type_id})
                all_references.append(referenced_type_id)

            extra_cursor = cursor + 12
            if kind == 1:  # INT
                encoding_word = struct.unpack_from(prefix + "I", data, extra_cursor)[0]
                encoding = (encoding_word >> 24) & 0x0F
                bit_offset = (encoding_word >> 16) & 0xFF
                bit_size = encoding_word & 0xFF
                if size_or_type and bit_offset + bit_size > size_or_type * 8:
                    raise EBPFFormatError(f"BTF INT encoding exceeds type size at type id {type_id}")
                details["int_encoding"] = {
                    "encoding": encoding, "bit_offset": bit_offset, "bit_size": bit_size,
                }
            elif kind == 2:  # PTR
                add_reference("pointee_type", size_or_type)
            elif kind == 7:  # FWD
                if emit_node:
                    details["forward_declaration_kind"] = "union" if kind_flag else "struct"
            elif kind == 3:  # ARRAY
                element_type, index_type, element_count = struct.unpack_from(prefix + "III", data, extra_cursor)
                if emit_node:
                    details["array"] = {
                        "element_type_id": element_type, "index_type_id": index_type,
                        "element_count": element_count,
                    }
                add_reference("element_type", element_type)
                add_reference("index_type", index_type)
            elif kind in (4, 5):  # STRUCT / UNION
                members = []
                for member_index in range(vlen):
                    member_name_off, member_type, raw_offset = struct.unpack_from(
                        prefix + "III", data, extra_cursor + member_index * 12
                    )
                    bit_offset = raw_offset & 0xFFFFFF if kind_flag else raw_offset
                    bitfield_size = (raw_offset >> 24) & 0xFF if kind_flag else 0
                    if size_or_type and (
                        bit_offset > size_or_type * 8
                        or (bitfield_size and bitfield_size > size_or_type * 8 - bit_offset)
                    ):
                        raise EBPFFormatError(
                            f"BTF {kind_name} member bit range exceeds type size at type id {type_id}"
                        )
                    if emit_node and member_index < cls.MAX_BTF_GRAPH_ITEMS:
                        members.append({
                            "name": cls._btf_string(strings, member_name_off),
                            "name_offset": member_name_off,
                            "type_id": member_type,
                            "bit_offset": bit_offset,
                            "bitfield_size": bitfield_size,
                        })
                    add_reference(f"member[{member_index}]", member_type)
                if emit_node:
                    details["members"] = members
                    details["member_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["members_truncated"] = True
                        graph_details_truncated = True
            elif kind == 6:  # ENUM
                values = []
                for value_index in range(min(vlen, cls.MAX_BTF_GRAPH_ITEMS) if emit_node else 0):
                    value_name_off, raw_value = struct.unpack_from(
                        prefix + "II", data, extra_cursor + value_index * 8
                    )
                    value = raw_value - (1 << 32) if kind_flag and raw_value & 0x80000000 else raw_value
                    if emit_node and value_index < cls.MAX_BTF_GRAPH_ITEMS:
                        values.append({
                            "name": cls._btf_string(strings, value_name_off),
                            "name_offset": value_name_off, "value": value,
                        })
                if emit_node:
                    details["values"] = values
                    details["value_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["values_truncated"] = True
                        graph_details_truncated = True
            elif kind in (8, 9, 10, 11):  # TYPEDEF / VOLATILE / CONST / RESTRICT
                add_reference("qualified_type", size_or_type)
            elif kind == 12:  # FUNC
                if emit_node:
                    details["linkage"] = linkage_names.get(vlen, f"unknown_{vlen}")
                add_reference("prototype_type", size_or_type)
            elif kind == 13:  # FUNC_PROTO
                add_reference("return_type", size_or_type)
                parameters = []
                for parameter_index in range(vlen):
                    parameter_name_off, parameter_type = struct.unpack_from(
                        prefix + "II", data, extra_cursor + parameter_index * 8
                    )
                    if emit_node and parameter_index < cls.MAX_BTF_GRAPH_ITEMS:
                        parameters.append({
                            "name": cls._btf_string(strings, parameter_name_off),
                            "name_offset": parameter_name_off, "type_id": parameter_type,
                        })
                    add_reference(f"parameter[{parameter_index}]", parameter_type)
                if emit_node:
                    details["parameters"] = parameters
                    details["parameter_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["parameters_truncated"] = True
                        graph_details_truncated = True
            elif kind == 14:  # VAR
                variable_linkage = struct.unpack_from(prefix + "I", data, extra_cursor)[0]
                if emit_node:
                    details["linkage"] = linkage_names.get(variable_linkage, f"unknown_{variable_linkage}")
                add_reference("variable_type", size_or_type)
            elif kind == 15:  # DATASEC
                variables = []
                for variable_index in range(vlen):
                    variable_type, variable_offset, variable_size = struct.unpack_from(
                        prefix + "III", data, extra_cursor + variable_index * 12
                    )
                    if size_or_type and (
                        variable_offset > size_or_type or variable_size > size_or_type - variable_offset
                    ):
                        raise EBPFFormatError(f"BTF DATASEC entry exceeds section size at type id {type_id}")
                    if emit_node and variable_index < cls.MAX_BTF_GRAPH_ITEMS:
                        variables.append({
                            "type_id": variable_type, "offset": variable_offset, "size": variable_size,
                        })
                    add_reference(f"variable[{variable_index}]", variable_type)
                if emit_node:
                    details["variables"] = variables
                    details["variable_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["variables_truncated"] = True
                        graph_details_truncated = True
            elif kind == 17:  # DECL_TAG
                if emit_node:
                    details["component_index"] = struct.unpack_from(prefix + "i", data, extra_cursor)[0]
                add_reference("tagged_type", size_or_type)
            elif kind == 18:  # TYPE_TAG
                add_reference("tagged_type", size_or_type)
            elif kind == 19:  # ENUM64
                values = []
                for value_index in range(min(vlen, cls.MAX_BTF_GRAPH_ITEMS) if emit_node else 0):
                    value_name_off, value_lo, value_hi = struct.unpack_from(
                        prefix + "III", data, extra_cursor + value_index * 12
                    )
                    raw_value = (value_hi << 32) | value_lo
                    value = raw_value - (1 << 64) if kind_flag and raw_value & (1 << 63) else raw_value
                    if emit_node and value_index < cls.MAX_BTF_GRAPH_ITEMS:
                        values.append({
                            "name": cls._btf_string(strings, value_name_off),
                            "name_offset": value_name_off, "value": value,
                        })
                if emit_node:
                    details["values"] = values
                    details["value_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["values_truncated"] = True
                        graph_details_truncated = True

            elif kind == 20:  # LOC_PARAM
                location_flags = struct.unpack_from(prefix + "I", data, extra_cursor)[0]
                values = []
                for value_index in range(min(vlen, cls.MAX_BTF_GRAPH_ITEMS) if emit_node else 0):
                    values.append(struct.unpack_from(prefix + "I", data, extra_cursor + 4 + value_index * 4)[0])
                if emit_node:
                    details["flags"] = location_flags
                    details["flag_names"] = [name for bit, name in location_flag_names.items() if location_flags & bit]
                    details["unknown_flag_bits"] = location_flags & ~sum(location_flag_names)
                    details["values"] = values
                    details["value_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["values_truncated"] = True
                        graph_details_truncated = True
            elif kind == 21:  # LOC_PROTO
                location_param_ids = []
                for parameter_index in range(vlen):
                    parameter_type = struct.unpack_from(prefix + "I", data, extra_cursor + parameter_index * 4)[0]
                    if emit_node and parameter_index < cls.MAX_BTF_GRAPH_ITEMS:
                        location_param_ids.append(parameter_type)
                    add_reference(f"location_param[{parameter_index}]", parameter_type)
                if emit_node:
                    details["location_param_type_ids"] = location_param_ids
                    details["location_param_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["location_params_truncated"] = True
                        graph_details_truncated = True
            elif kind == 22:  # LOCSEC
                locations = []
                for location_index in range(vlen):
                    function_type, location_proto_type, offset = struct.unpack_from(
                        prefix + "III", data, extra_cursor + location_index * 12
                    )
                    if emit_node and location_index < cls.MAX_BTF_GRAPH_ITEMS:
                        locations.append({
                            "function_type_id": function_type,
                            "location_proto_type_id": location_proto_type,
                            "offset": offset,
                        })
                    add_reference(f"function[{location_index}]", function_type)
                    add_reference(f"location_proto[{location_index}]", location_proto_type)
                if emit_node:
                    details["locations"] = locations
                    details["location_count"] = vlen
                    if vlen > cls.MAX_BTF_GRAPH_ITEMS:
                        details["locations_truncated"] = True
                        graph_details_truncated = True

            if emit_node:
                graph_nodes.append({
                    "id": type_id, "name": name, "name_offset": name_off,
                    "kind": kind_name, "size_or_type": size_or_type,
                    "vlen": vlen, "kind_flag": kind_flag,
                    "details": details, "references": references,
                })
            cursor = record_end
            type_id += 1

        if cursor != type_end:
            raise EBPFFormatError("BTF type section has trailing bytes")
        type_count = type_id - 1
        for referenced_type_id in all_references:
            if referenced_type_id > type_count:
                raise EBPFFormatError(
                    f"BTF type reference {referenced_type_id} exceeds type count {type_count}"
                )

        alias_kinds = {"TYPEDEF", "VOLATILE", "CONST", "RESTRICT", "TYPE_TAG"}
        for node in graph_nodes:
            if node["kind"] not in alias_kinds:
                node["canonical_type"] = {
                    "status": "self", "type_id": node["id"], "kind": node["kind"],
                }
                continue
            current_id = node["id"]
            visited = set()
            resolution = None
            while True:
                if current_id in visited:
                    resolution = {"status": "cycle", "type_id": current_id, "kind": None}
                    break
                visited.add(current_id)
                current_node = graph_nodes[current_id - 1] if 0 < current_id <= len(graph_nodes) else None
                if current_node is None:
                    resolution = {"status": "target_not_emitted", "type_id": current_id, "kind": None}
                    break
                if current_node["kind"] not in alias_kinds:
                    resolution = {"status": "resolved", "type_id": current_id, "kind": current_node["kind"]}
                    break
                next_reference = next(
                    (item for item in current_node["references"] if item["role"] in ("qualified_type", "tagged_type")),
                    None,
                )
                if next_reference is None:
                    resolution = {"status": "missing_reference", "type_id": current_id, "kind": None}
                    break
                next_id = next_reference["type_id"]
                if next_id == 0:
                    resolution = {"status": "void", "type_id": 0, "kind": "VOID"}
                    break
                current_id = next_id
            node["canonical_type"] = resolution

        emitted_edges = []
        for node in graph_nodes:
            for reference in node["references"]:
                target_id = reference["type_id"]
                target = graph_nodes[target_id - 1] if 0 < target_id <= len(graph_nodes) else None
                emitted_edges.append({
                    "source_type_id": node["id"],
                    "role": reference["role"],
                    "target_type_id": target_id,
                    "target_name": target["name"] if target else None,
                    "target_kind": target["kind"] if target else ("VOID" if target_id == 0 else None),
                    "target_node_emitted": target is not None or target_id == 0,
                })

        summary = {
            "version": version, "flags": flags, "header_length": hdr_len,
            "type_count": type_count, "kind_counts": dict(sorted(counts.items())),
            "string_table_size": len(strings), "named_types": named_types,
            "type_graph": {
                "node_count": type_count,
                "edge_count": len(all_references),
                "nodes_emitted": len(graph_nodes),
                "edges_emitted": len(emitted_edges),
                "truncated": len(graph_nodes) != type_count or graph_details_truncated,
                "details_truncated": graph_details_truncated,
                "nodes": graph_nodes,
                "edges": emitted_edges,
            },
        }
        return summary, strings

    @classmethod
    def parse_btf(cls, data: bytes, byteorder: str = "little") -> Dict:
        summary, _ = cls._parse_btf(data, byteorder)
        return summary

    @classmethod
    def parse_btf_ext(cls, data: bytes, strings: bytes = b"", byteorder: str = "little") -> Dict:
        if len(data) < 24 or len(data) > cls.MAX_BTF_BYTES:
            raise EBPFFormatError("BTF.ext section size is outside supported bounds")
        prefix = cls._endian_prefix(byteorder)
        magic, version, flags, hdr_len = struct.unpack_from(prefix + "HBBI", data, 0)
        if magic != 0xEB9F:
            raise EBPFFormatError("invalid BTF.ext magic")
        if version != 1:
            raise EBPFFormatError(f"unsupported BTF.ext version: {version}")
        if hdr_len < 24 or hdr_len > len(data):
            raise EBPFFormatError("invalid BTF.ext header length")
        offsets = []
        if hdr_len >= 32:
            func_off, func_len, line_off, line_len, core_off, core_len = struct.unpack_from(prefix + "IIIIII", data, 8)
            offsets = [("func_info", func_off, func_len, 8), ("line_info", line_off, line_len, 16), ("core_relo", core_off, core_len, 16)]
        else:
            func_off, func_len, line_off, line_len = struct.unpack_from(prefix + "IIII", data, 8)
            offsets = [("func_info", func_off, func_len, 8), ("line_info", line_off, line_len, 16)]
        parsed = {"func_info": [], "line_info": [], "core_relocations": []}
        total_records = 0
        for section_kind, relative_offset, section_length, minimum_record_size in offsets:
            if section_length == 0:
                continue
            start = hdr_len + relative_offset
            end = start + section_length
            if start < hdr_len or end > len(data) or start + 4 > end:
                raise EBPFFormatError(f"BTF.ext {section_kind} range exceeds section bounds")
            record_size = struct.unpack_from(prefix + "I", data, start)[0]
            if record_size < minimum_record_size or record_size > 256:
                raise EBPFFormatError(f"invalid BTF.ext {section_kind} record size")
            cursor = start + 4
            while cursor < end:
                if cursor + 8 > end:
                    raise EBPFFormatError(f"truncated BTF.ext {section_kind} section header")
                section_name_off, num_info = struct.unpack_from(prefix + "II", data, cursor)
                cursor += 8
                total_records += num_info
                if total_records > cls.MAX_BTF_EXT_RECORDS:
                    raise EBPFFormatError("BTF.ext record budget exceeded")
                byte_count = num_info * record_size
                if cursor + byte_count > end:
                    raise EBPFFormatError(f"BTF.ext {section_kind} records exceed section bounds")
                section_name = cls._btf_string(strings, section_name_off)
                for _ in range(num_info):
                    record = data[cursor:cursor + record_size]
                    values = struct.unpack_from(prefix + ("IIII" if section_kind == "core_relo" else "II" if section_kind == "func_info" else "IIII"), record, 0)
                    if section_kind == "func_info":
                        parsed["func_info"].append({"section": section_name, "instruction_offset": values[0], "type_id": values[1]})
                    elif section_kind == "line_info":
                        parsed["line_info"].append({
                            "section": section_name, "instruction_offset": values[0],
                            "file_name": cls._btf_string(strings, values[1]),
                            "line_text": cls._btf_string(strings, values[2]),
                            "line_column": values[3],
                        })
                    else:
                        parsed["core_relocations"].append({
                            "section": section_name, "instruction_offset": values[0],
                            "type_id": values[1], "access_string": cls._btf_string(strings, values[2]),
                            "kind": cls.CORE_RELO_KINDS.get(values[3], f"UNKNOWN_{values[3]}"),
                        })
                    cursor += record_size
            if cursor != end:
                raise EBPFFormatError(f"BTF.ext {section_kind} section has trailing bytes")
        parsed.update({"version": version, "flags": flags, "header_length": hdr_len, "record_count": total_records})
        return parsed

    @classmethod
    def analyze_elf(cls, data: bytes, max_instructions: int = 1_000_000) -> Dict:
        from reverse_forge.elf_analyzer import ELFAnalyzer

        report = ELFAnalyzer(data).analyze()
        if not report.get("is_elf"):
            raise EBPFFormatError("input is not a valid ELF image")
        if report.get("architecture") not in {"eBPF", "Unknown (0x00F7)"}:
            raise EBPFFormatError("ELF machine is not EM_BPF")
        byteorder = "big" if report.get("endianness") == "Big-Endian" else "little"
        executable_sections = []
        metadata_sections = []
        section_blobs = {}
        for section in report.get("sections", []):
            name = section.get("name", "")
            size = int(section.get("raw_size", 0))
            raw_offset = section.get("raw_offset", 0)
            offset = int(raw_offset, 16) if isinstance(raw_offset, str) else int(raw_offset)
            if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
                raise EBPFFormatError(f"ELF section exceeds file bounds: {name}")
            if name in {".BTF", ".BTF.ext", ".maps", ".license", ".rodata", ".data", ".bss"} and size:
                blob = data[offset:offset + size]
                if name in {".BTF", ".BTF.ext"} and size > cls.MAX_BTF_BYTES:
                    raise EBPFFormatError(f"{name} exceeds BTF size budget")
                section_blobs[name] = blob
                metadata_sections.append({"name": name, "size": size, "sha256": hashlib.sha256(blob).hexdigest()})
            if section.get("executable") and size:
                executable_sections.append({
                    "name": name,
                    "analysis": cls.decode_program(data[offset:offset + size], max_instructions, byteorder),
                })

        btf = None
        btf_ext = None
        btf_strings = b""
        if ".BTF" in section_blobs:
            btf, btf_strings = cls._parse_btf(section_blobs[".BTF"], byteorder)
        if ".BTF.ext" in section_blobs:
            btf_ext = cls.parse_btf_ext(section_blobs[".BTF.ext"], btf_strings, byteorder)
        license_blob = section_blobs.get(".license", b"")
        bpf_license = license_blob.split(b"\x00", 1)[0].decode("utf-8", errors="replace") if license_blob else None
        features = {
            "has_btf": btf is not None,
            "has_btf_ext": btf_ext is not None,
            "has_core_relocations": bool(btf_ext and btf_ext.get("core_relocations")),
            "has_maps_section": ".maps" in section_blobs,
            "has_license_section": bool(bpf_license),
            "has_rodata": ".rodata" in section_blobs,
            "has_data": ".data" in section_blobs,
            "has_bss": ".bss" in section_blobs,
        }
        return {
            "format": "eBPF ELF",
            "architecture": "eBPF",
            "endianness": byteorder,
            "elf": report,
            "executable_sections": executable_sections,
            "metadata_sections": metadata_sections,
            "bpf_license": bpf_license,
            "features": features,
            "btf": btf,
            "btf_ext": btf_ext,
            "execution_performed": False,
            "analysis_mode": "static_elf_instruction_btf_core_relocation_analysis",
        }
