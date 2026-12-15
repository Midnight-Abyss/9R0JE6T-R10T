"""Static eBPF instruction decoding; never loads or executes BPF programs."""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass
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


class EBPFAnalyzer:
    CLASS_NAMES = {0:"LD",1:"LDX",2:"ST",3:"STX",4:"ALU",5:"JMP",6:"JMP32",7:"ALU64"}
    ALU_OPS = {0x00:"ADD",0x10:"SUB",0x20:"MUL",0x30:"DIV",0x40:"OR",
               0x50:"AND",0x60:"LSH",0x70:"RSH",0x80:"NEG",0x90:"MOD",
               0xA0:"XOR",0xB0:"MOV",0xC0:"ARSH",0xD0:"END"}
    JMP_OPS = {0x00:"JA",0x10:"JEQ",0x20:"JGT",0x30:"JGE",0x40:"JSET",
               0x50:"JNE",0x60:"JSGT",0x70:"JSGE",0x80:"CALL",0x90:"EXIT",
               0xA0:"JLT",0xB0:"JLE",0xC0:"JSLT",0xD0:"JSLE"}
    HELPERS = {1:"map_lookup_elem",2:"map_update_elem",3:"map_delete_elem",
               4:"probe_read",5:"ktime_get_ns",6:"trace_printk",7:"get_prandom_u32",
               8:"get_smp_processor_id",12:"tail_call",14:"get_current_pid_tgid",
               25:"perf_event_output",113:"probe_read_kernel",130:"ringbuf_reserve",
               131:"ringbuf_submit",132:"ringbuf_discard"}

    @classmethod
    def decode_program(cls, code: bytes, max_instructions: int = 1_000_000) -> Dict:
        if len(code) % 8:
            raise EBPFFormatError("eBPF instruction section length is not divisible by 8")
        count = len(code) // 8
        if count > max_instructions:
            raise EBPFFormatError("eBPF instruction budget exceeded")
        decoded: List[EBPFInstruction] = []
        warnings: List[str] = []
        helper_calls = []
        histogram = Counter()
        branch_count = 0
        exit_count = 0
        index = 0
        while index < count:
            off = index * 8
            opcode, regs, jump_off, imm = struct.unpack_from("<BBhi", code, off)
            dst, src = regs & 0x0F, regs >> 4
            cls_id = opcode & 0x07
            class_name = cls.CLASS_NAMES[cls_id]
            operation_code = opcode & 0xF0
            if opcode == 0x18:
                if index + 1 >= count:
                    raise EBPFFormatError("truncated LD_IMM64 instruction pair")
                next_opcode, next_regs, next_off, high_imm = struct.unpack_from("<BBhi", code, off + 8)
                if next_opcode != 0 or next_regs != 0 or next_off != 0:
                    warnings.append(f"LD_IMM64 continuation at instruction {index+1} is non-canonical")
                value = ((high_imm & 0xFFFFFFFF) << 32) | (imm & 0xFFFFFFFF)
                operation = "LD_IMM64"
                histogram[operation] += 1
                decoded.append(EBPFInstruction(index, opcode, "LD", operation, dst, src, jump_off, value, None))
                index += 2
                continue
            if cls_id in (4,7):
                operation = cls.ALU_OPS.get(operation_code, f"ALU_0x{operation_code:02x}")
            elif cls_id in (5,6):
                operation = cls.JMP_OPS.get(operation_code, f"JMP_0x{operation_code:02x}")
            else:
                operation = f"{class_name}_0x{operation_code:02x}"
            if dst > 10 or src > 10:
                warnings.append(f"register index outside r0-r10 at instruction {index}")
            branch_target = None
            if cls_id in (5,6) and operation not in {"CALL","EXIT"}:
                branch_target = index + 1 + jump_off
                branch_count += 1
                if branch_target < 0 or branch_target >= count:
                    warnings.append(f"branch target out of bounds at instruction {index}: {branch_target}")
            if operation == "CALL":
                helper_calls.append({"instruction":index,"helper_id":imm,"helper_name":cls.HELPERS.get(imm,"unknown_helper")})
            if operation == "EXIT":
                exit_count += 1
            histogram[operation] += 1
            decoded.append(EBPFInstruction(index,opcode,class_name,operation,dst,src,jump_off,imm,branch_target))
            index += 1
        return {
            "instruction_count":len(decoded),
            "op_histogram":dict(sorted(histogram.items())),
            "branch_count":branch_count,
            "exit_count":exit_count,
            "helper_calls":helper_calls,
            "warnings":warnings,
            "instructions":[instruction.__dict__ for instruction in decoded[:256]],
            "analysis_mode":"static_decode_only",
        }

    @classmethod
    def analyze_elf(cls, data: bytes, max_instructions: int = 1_000_000) -> Dict:
        from reverse_forge.elf_analyzer import ELFAnalyzer
        report = ELFAnalyzer(data).analyze()
        if not report.get("is_elf"):
            raise EBPFFormatError("input is not a valid ELF image")
        if report.get("architecture") not in {"eBPF", "Unknown (0x00F7)"}:
            raise EBPFFormatError("ELF machine is not EM_BPF")
        executable_sections = []
        for section in report.get("sections", []):
            if section.get("executable") and section.get("raw_size", 0):
                offset = int(str(section.get("raw_offset","0")),16)
                size = int(section.get("raw_size",0))
                if offset < 0 or size < 0 or offset + size > len(data):
                    raise EBPFFormatError("eBPF section exceeds file bounds")
                executable_sections.append({"name":section.get("name",""),"analysis":cls.decode_program(data[offset:offset+size],max_instructions)})
        return {"format":"eBPF ELF","architecture":"eBPF","elf":report,
                "executable_sections":executable_sections,"execution_performed":False}
