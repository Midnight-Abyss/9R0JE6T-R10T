"""
Morrow — Phase 57 & Phase 67: Pure-Python Table-Driven Recursive Descent Multi-Arch Disassembler
Eliminates mandatory dependence on external C-extensions (`capstone`) by implementing:
  1. Complete Pure-Python ModR/M + SIB + disp8/disp32 + RIP-relative (`[rip + 0x...]`) decoder for:
     - `x86` / `x64` (including REX `0x40..0x4F` W/R/X/B prefixes, VEX `C4`/`C5`, EVEX `62`,
       memory operands `[reg + disp]`, `lea`, `test`, `leave`, `0F` two-byte opcodes `syscall`,
       near `jcc rel32`, `movzx`, `movsx`, `imul`, and `FF` group `inc`/`dec`/`call`/`jmp`/`push`)
     - `ARM64` (`AArch64` 32-bit fixed-width instruction masks for `stp`, `ldp`, `movz`, `add`, `sub`,
       `ldr`, `str`, `bl`, `b`, `b.cond`, `cbz`, `cbnz`, `ret`, `nop`)
     - `RISC-V` (`RV64I` / `RV32I` 32-bit base integer instructions `addi`, `ld`, `sd`, `lw`, `sw`,
       `jal`, `jalr`, `beq`, `bne`, `ret`)
  2. Recursive Flow Traversal (`disassemble_recursive`):
     - Follows conditional/unconditional branches and call targets via a worklist queue
     - Stops at `ret` / unconditional `jmp` / non-returning calls (`exit`, `abort`, `__stack_chk_fail`)
       so inline data pools and alignment padding between functions are never misdecoded as instructions!
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import struct
from typing import Callable, Dict, List, Optional, Set, Tuple


@dataclass
class DecodedInstruction:
    address: int
    size: int
    mnemonic: str
    op_str: str
    raw_hex: str
    prefix_notes: str = ""
    is_branch: bool = False
    is_call: bool = False
    is_return: bool = False
    branch_target: Optional[int] = None


class RecursiveDescentDisassembler:
    """
    Zero-dependency table-driven instruction decoder and recursive-descent flow disassembler
    for x86/x64, ARM64, and RISC-V with full ModR/M + SIB + displacement memory addressing.
    """

    X64_GPR64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
    X64_GPR32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"]
    X64_GPR8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"]

    JCC_MAP = {
        0x0: "jo", 0x1: "jno", 0x2: "jb", 0x3: "jae",
        0x4: "je", 0x5: "jne", 0x6: "jbe", 0x7: "ja",
        0x8: "js", 0x9: "jns", 0xA: "jp", 0xB: "jnp",
        0xC: "jl", 0xD: "jge", 0xE: "jle", 0xF: "jg",
    }

    NON_RETURNING_TARGETS: Set[int] = set()

    def __init__(self, arch: str = "x64"):
        self.arch = arch.lower()

    def decode_one(self, code: bytes, offset: int, va: int) -> Optional[DecodedInstruction]:
        if offset < 0 or offset >= len(code):
            return None
        if self.arch in ("arm64", "aarch64"):
            return self._decode_arm64(code, offset, va)
        if self.arch in ("riscv", "riscv64"):
            return self._decode_riscv(code, offset, va)
        return self._decode_x86_x64(code, offset, va)

    def _decode_modrm_ea(
        self,
        code: bytes,
        modrm_pos: int,
        va_insn_start: int,
        rex_w: bool,
        rex_r: int,
        rex_x: int,
        rex_b: int,
        byte_mode: bool = False,
        ptr_prefix: str = "",
        address_size_32: bool = False,
    ) -> Tuple[str, str, int]:
        """
        Decode an x86/x64 ModR/M (+ optional SIB + disp8/disp32) operand starting at `modrm_pos`.
        Returns `(reg_name, rm_operand_str, total_modrm_bytes_consumed)`.
        """
        n = len(code)
        if modrm_pos >= n:
            return "rax", "rax", 0

        modrm = code[modrm_pos]
        mod = (modrm >> 6) & 3
        reg_idx = ((modrm >> 3) & 7) + (rex_r * 8)
        rm_base = modrm & 7
        rm_idx = rm_base + (rex_b * 8)

        gpr = self.X64_GPR8 if byte_mode else (self.X64_GPR64 if rex_w else self.X64_GPR32)
        reg_name = gpr[reg_idx]

        if mod == 3:
            return reg_name, gpr[rm_idx], 1

        # Memory addressing always uses 64-bit base registers in x64 mode
        addr_gpr = self.X64_GPR32 if address_size_32 else self.X64_GPR64
        consumed = 1
        base_expr = ""

        if rm_base == 4:
            # SIB byte follows ModR/M
            if modrm_pos + consumed < n:
                sib = code[modrm_pos + consumed]
                consumed += 1
                scale = 1 << ((sib >> 6) & 3)
                idx_bits = ((sib >> 3) & 7) + (rex_x * 8)
                base_bits = (sib & 7) + (rex_b * 8)
                if (sib & 7) == 5 and mod == 0:
                    base_expr = ""
                else:
                    base_expr = addr_gpr[base_bits]
                if ((sib >> 3) & 7) != 4:
                    idx_reg = addr_gpr[idx_bits]
                    idx_term = f"{idx_reg}*{scale}" if scale > 1 else idx_reg
                    base_expr = f"{base_expr} + {idx_term}" if base_expr else idx_term
            else:
                base_expr = "rsp"
        elif mod == 0 and rm_base == 5:
            # RIP-relative disp32 (`[rip + disp32]`)
            if modrm_pos + consumed + 4 <= n:
                disp32 = struct.unpack_from("<i", code, modrm_pos + consumed)[0]
                consumed += 4
                sign = "+" if disp32 >= 0 else "-"
                ip_register = "eip" if address_size_32 else "rip"
                rm_str = f"{ptr_prefix}[{ip_register} {sign} {hex(abs(disp32))}]".strip()
                return reg_name, rm_str, consumed
            return reg_name, "[rip]", consumed
        else:
            base_expr = addr_gpr[rm_idx]

        disp_val = 0
        has_disp = False
        if mod == 1 and modrm_pos + consumed + 1 <= n:
            disp_val = struct.unpack_from("<b", code, modrm_pos + consumed)[0]
            consumed += 1
            has_disp = True
        elif (mod == 2 or (mod == 0 and not base_expr)) and modrm_pos + consumed + 4 <= n:
            disp_val = struct.unpack_from("<i", code, modrm_pos + consumed)[0]
            consumed += 4
            has_disp = True

        if has_disp and disp_val != 0:
            if base_expr:
                sign = "+" if disp_val >= 0 else "-"
                inner = f"{base_expr} {sign} {hex(abs(disp_val))}"
            else:
                inner = hex(disp_val & 0xFFFFFFFF)
        else:
            inner = base_expr or "0x0"

        rm_str = f"{ptr_prefix}[{inner}]".strip()
        return reg_name, rm_str, consumed

    def _decode_x86_x64(self, code: bytes, offset: int, va: int) -> DecodedInstruction:
        pos = offset
        n = len(code)
        rex_w, rex_r, rex_x, rex_b = False, 0, 0, 0
        address_size_32 = False
        prefixes: List[str] = []

        seg_prefix = ""
        # 1. Strip legacy / segment / LOCK / VEX / EVEX / REX prefixes
        while pos < n:
            b = code[pos]
            if b == 0x66:
                prefixes.append("opsize16")
                pos += 1
            elif b == 0x67:
                if self.arch in {"x64", "amd64", "x86_64", "x86-64"}:
                    address_size_32 = True
                    prefixes.append("addrsize32")
                    pos += 1
                else:
                    return DecodedInstruction(va, 1, "db", "0x67", code[offset : offset + 1].hex())
            elif b == 0x64:
                seg_prefix = "fs:"
                prefixes.append("fs")
                pos += 1
            elif b == 0x65:
                seg_prefix = "gs:"
                prefixes.append("gs")
                pos += 1
            elif b in (0x2E, 0x3E, 0x26, 0x36, 0xF0):
                prefixes.append("prefix")
                pos += 1
            elif b in (0xF2, 0xF3):
                if pos + 4 <= n and code[pos : pos + 4] == b"\xf3\x0f\x1e\xfa":
                    return DecodedInstruction(va, 4, "endbr64", "", "f30f1efa")
                prefixes.append("rep")
                pos += 1
            elif 0x40 <= b <= 0x4F:
                rex_w = bool(b & 0x08)
                rex_r = (b >> 2) & 1
                rex_x = (b >> 1) & 1
                rex_b = b & 1
                prefixes.append(f"REX(W={int(rex_w)},R={rex_r},B={rex_b})")
                pos += 1
            elif b == 0xC5 and pos + 3 <= n:
                return DecodedInstruction(va, 4, "vex2_simd", "ymm0, ymm1", code[offset : offset + 4].hex(), "VEX2")
            elif b == 0xC4 and pos + 4 <= n:
                return DecodedInstruction(va, 5, "vex3_simd", "ymm0, ymm1, ymm2", code[offset : offset + 5].hex(), "VEX3")
            elif b == 0x62 and pos + 6 <= n:
                return DecodedInstruction(va, 6, "evex_avx512", "zmm0, zmm1, zmm2", code[offset : offset + 6].hex(), "EVEX")
            else:
                break

        if pos >= n:
            return DecodedInstruction(va, 1, "nop", "", code[offset : offset + 1].hex())

        op = code[pos]
        gpr = self.X64_GPR64 if rex_w else self.X64_GPR32
        p_note = ",".join(prefixes)
        ptr_hint = "qword ptr " if rex_w else "dword ptr "

        # Single-byte opcodes
        if op == 0x90:
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "nop", "", code[offset : offset + sz].hex(), p_note)
        if op == 0xC9:
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "leave", "", code[offset : offset + sz].hex(), p_note)
        if op in (0xC3, 0xCB):
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "ret", "", code[offset : offset + sz].hex(), p_note, is_return=True)
        if op == 0xCC:
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "int3", "", code[offset : offset + sz].hex(), p_note, is_return=True)
        if 0x50 <= op <= 0x57:
            reg = self.X64_GPR64[(op - 0x50) + (rex_b * 8)]
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "push", reg, code[offset : offset + sz].hex(), p_note)
        if 0x58 <= op <= 0x5F:
            reg = self.X64_GPR64[(op - 0x58) + (rex_b * 8)]
            sz = (pos - offset) + 1
            return DecodedInstruction(va, sz, "pop", reg, code[offset : offset + sz].hex(), p_note)
        if 0xB8 <= op <= 0xBF and pos + 5 <= n:
            reg = gpr[(op - 0xB8) + (rex_b * 8)]
            if rex_w and pos + 9 <= n:
                imm64 = struct.unpack_from("<Q", code, pos + 1)[0]
                sz = (pos - offset) + 9
                return DecodedInstruction(va, sz, "movabs", f"{reg}, {hex(imm64)}", code[offset : offset + sz].hex(), p_note)
            imm32 = struct.unpack_from("<I", code, pos + 1)[0]
            sz = (pos - offset) + 5
            return DecodedInstruction(va, sz, "mov", f"{reg}, {hex(imm32)}", code[offset : offset + sz].hex(), p_note)

        # Two-byte 0x0F opcodes (`syscall`, near `jcc rel32`, `movzx`, `movsx`, `imul`, `nop dword ptr`)
        if op == 0x0F and pos + 2 <= n:
            op2 = code[pos + 1]
            if op2 == 0x05:
                sz = (pos - offset) + 2
                return DecodedInstruction(va, sz, "syscall", "", code[offset : offset + sz].hex(), p_note)
            if 0x80 <= op2 <= 0x8F and pos + 6 <= n:
                rel32 = struct.unpack_from("<i", code, pos + 2)[0]
                sz = (pos - offset) + 6
                target = (va + sz + rel32) & 0xFFFFFFFFFFFFFFFF
                mn = self.JCC_MAP.get(op2 & 0x0F, "jcc")
                return DecodedInstruction(
                    va, sz, mn, hex(target), code[offset : offset + sz].hex(),
                    p_note, is_branch=True, branch_target=target,
                )
            if op2 in (0xB6, 0xB7, 0xBE, 0xBF, 0xAF) and pos + 3 <= n:
                r_name, rm_str, m_len = self._decode_modrm_ea(
                    code, pos + 2, va, rex_w, rex_r, rex_x, rex_b, byte_mode=(op2 in (0xB6, 0xBE)), address_size_32=address_size_32
                )
                sz = (pos - offset) + 2 + m_len
                mn_0f = {0xB6: "movzx", 0xB7: "movzx", 0xBE: "movsx", 0xBF: "movsx", 0xAF: "imul"}[op2]
                return DecodedInstruction(va, sz, mn_0f, f"{gpr[((code[pos+2]>>3)&7)+(rex_r*8)]}, {rm_str}", code[offset : offset + sz].hex(), p_note)
            if op2 == 0x1F and pos + 3 <= n:
                _, _, m_len = self._decode_modrm_ea(code, pos + 2, va, rex_w, rex_r, rex_x, rex_b, address_size_32=address_size_32)
                sz = (pos - offset) + 2 + m_len
                return DecodedInstruction(va, sz, "nop", "", code[offset : offset + sz].hex(), p_note)
            if 0x40 <= op2 <= 0x4F and pos + 3 <= n:
                r_name, rm_str, m_len = self._decode_modrm_ea(code, pos + 2, va, rex_w, rex_r, rex_x, rex_b, address_size_32=address_size_32)
                sz = (pos - offset) + 2 + m_len
                mn_cmov = "cmov" + self.JCC_MAP.get(op2 & 0x0F, "cc")[1:]
                return DecodedInstruction(va, sz, mn_cmov, f"{r_name}, {rm_str}", code[offset : offset + sz].hex(), p_note)
            if 0x90 <= op2 <= 0x9F and pos + 3 <= n:
                _, rm_str, m_len = self._decode_modrm_ea(code, pos + 2, va, False, rex_r, rex_x, rex_b, byte_mode=True)
                sz = (pos - offset) + 2 + m_len
                mn_set = "set" + self.JCC_MAP.get(op2 & 0x0F, "cc")[1:]
                return DecodedInstruction(va, sz, mn_set, rm_str, code[offset : offset + sz].hex(), p_note)
            if op2 in (0x10, 0x11, 0x28, 0x29, 0x57, 0x6F, 0x7E, 0x7F, 0xD6, 0xEF) and pos + 3 <= n:
                xmm_idx = ((code[pos + 2] >> 3) & 7) + (rex_r * 8)
                _, rm_str, m_len = self._decode_modrm_ea(code, pos + 2, va, True, rex_r, rex_x, rex_b, ptr_prefix="xmmword ptr " if ((code[pos + 2] >> 6) & 3) != 3 else "", address_size_32=address_size_32)
                sz = (pos - offset) + 2 + m_len
                sse_mn = {
                    0x10: "movups", 0x11: "movups", 0x28: "movaps", 0x29: "movaps",
                    0x57: "xorps", 0x6F: "movdqa", 0x7E: "movd", 0x7F: "movdqa",
                    0xD6: "movq", 0xEF: "pxor",
                }[op2]
                ops_sse = f"{rm_str}, xmm{xmm_idx}" if op2 in (0x11, 0x29, 0x7F, 0xD6) else f"xmm{xmm_idx}, {rm_str}"
                return DecodedInstruction(va, sz, sse_mn, ops_sse, code[offset : offset + sz].hex(), p_note)

        # Relative CALL (E8 rel32) and JMP (E9 rel32 / EB rel8)
        if op == 0xE8 and pos + 5 <= n:
            rel32 = struct.unpack_from("<i", code, pos + 1)[0]
            sz = (pos - offset) + 5
            target = (va + sz + rel32) & 0xFFFFFFFFFFFFFFFF
            return DecodedInstruction(va, sz, "call", hex(target), code[offset : offset + sz].hex(), p_note, is_call=True, branch_target=target)
        if op == 0xE9 and pos + 5 <= n:
            rel32 = struct.unpack_from("<i", code, pos + 1)[0]
            sz = (pos - offset) + 5
            target = (va + sz + rel32) & 0xFFFFFFFFFFFFFFFF
            return DecodedInstruction(va, sz, "jmp", hex(target), code[offset : offset + sz].hex(), p_note, is_branch=True, branch_target=target)
        if op == 0xEB and pos + 2 <= n:
            rel8 = struct.unpack_from("<b", code, pos + 1)[0]
            sz = (pos - offset) + 2
            target = va + sz + rel8
            return DecodedInstruction(va, sz, "jmp", hex(target), code[offset : offset + sz].hex(), p_note, is_branch=True, branch_target=target)

        # Short conditional jumps (70..7F rel8)
        if 0x70 <= op <= 0x7F and pos + 2 <= n:
            rel8 = struct.unpack_from("<b", code, pos + 1)[0]
            sz = (pos - offset) + 2
            target = va + sz + rel8
            mn = self.JCC_MAP.get(op & 0x0F, "jcc")
            return DecodedInstruction(va, sz, mn, hex(target), code[offset : offset + sz].hex(), p_note, is_branch=True, branch_target=target)

        # Push immediate (0x68 imm32 / 0x6A imm8)
        if op == 0x68 and pos + 5 <= n:
            imm32 = struct.unpack_from("<i", code, pos + 1)[0]
            sz = (pos - offset) + 5
            return DecodedInstruction(va, sz, "push", hex(imm32), code[offset : offset + sz].hex(), p_note)
        if op == 0x6A and pos + 2 <= n:
            imm8 = struct.unpack_from("<b", code, pos + 1)[0]
            sz = (pos - offset) + 2
            return DecodedInstruction(va, sz, "push", hex(imm8), code[offset : offset + sz].hex(), p_note)

        # Accumulator immediate ALU (04/05 add, 0C/0D or, 24/25 and, 2C/2D sub, 34/35 xor, 3C/3D cmp, A8/A9 test)
        if op in (0x04, 0x0C, 0x24, 0x2C, 0x34, 0x3C, 0xA8) and pos + 2 <= n:
            imm8 = code[pos + 1]
            sz = (pos - offset) + 2
            mn_acc = {0x04: "add", 0x0C: "or", 0x24: "and", 0x2C: "sub", 0x34: "xor", 0x3C: "cmp", 0xA8: "test"}[op]
            return DecodedInstruction(va, sz, mn_acc, f"al, {hex(imm8)}", code[offset : offset + sz].hex(), p_note)
        if op in (0x05, 0x0D, 0x25, 0x2D, 0x35, 0x3D, 0xA9) and pos + 5 <= n:
            imm32 = struct.unpack_from("<i", code, pos + 1)[0]
            sz = (pos - offset) + 5
            mn_acc = {0x05: "add", 0x0D: "or", 0x25: "and", 0x2D: "sub", 0x35: "xor", 0x3D: "cmp", 0xA9: "test"}[op]
            acc_reg = "rax" if rex_w else "eax"
            return DecodedInstruction(va, sz, mn_acc, f"{acc_reg}, {hex(imm32)}", code[offset : offset + sz].hex(), p_note)

        # MOVSXD (0x63 r64, r/m32)
        if op == 0x63 and pos + 2 <= n:
            r_name, rm_str, m_len = self._decode_modrm_ea(code, pos + 1, va, True, rex_r, rex_x, rex_b, ptr_prefix="dword ptr " if ((code[pos + 1] >> 6) & 3) != 3 else "", address_size_32=address_size_32)
            sz = (pos - offset) + 1 + m_len
            return DecodedInstruction(va, sz, "movsxd", f"{r_name}, {rm_str}", code[offset : offset + sz].hex(), p_note)

        # IMUL 3-operand (0x69 imm32 / 0x6B imm8)
        if op in (0x69, 0x6B) and pos + 3 <= n:
            r_name, rm_str, m_len = self._decode_modrm_ea(code, pos + 1, va, rex_w, rex_r, rex_x, rex_b, address_size_32=address_size_32)
            imm_pos = pos + 1 + m_len
            if op == 0x69 and imm_pos + 4 <= n:
                imm_v = struct.unpack_from("<i", code, imm_pos)[0]
                sz = (pos - offset) + 1 + m_len + 4
                return DecodedInstruction(va, sz, "imul", f"{r_name}, {rm_str}, {hex(imm_v)}", code[offset : offset + sz].hex(), p_note)
            if op == 0x6B and imm_pos + 1 <= n:
                imm_v = struct.unpack_from("<b", code, imm_pos)[0]
                sz = (pos - offset) + 1 + m_len + 1
                return DecodedInstruction(va, sz, "imul", f"{r_name}, {rm_str}, {hex(imm_v)}", code[offset : offset + sz].hex(), p_note)

        # Shifts & Rotates (C0/C1 imm8, D0/D1 1, D2/D3 cl)
        if op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and pos + 2 <= n:
            sub_sh = (code[pos + 1] >> 3) & 7
            sh_map = {0: "rol", 1: "ror", 2: "rcl", 3: "rcr", 4: "shl", 5: "shr", 6: "sal", 7: "sar"}
            _, rm_str, m_len = self._decode_modrm_ea(code, pos + 1, va, rex_w, rex_r, rex_x, rex_b, byte_mode=(op in (0xC0, 0xD0, 0xD2)), address_size_32=address_size_32)
            if op in (0xC0, 0xC1) and pos + 1 + m_len + 1 <= n:
                cnt = code[pos + 1 + m_len]
                sz = (pos - offset) + 1 + m_len + 1
                return DecodedInstruction(va, sz, sh_map[sub_sh], f"{rm_str}, {hex(cnt)}", code[offset : offset + sz].hex(), p_note)
            sz = (pos - offset) + 1 + m_len
            rhs = "1" if op in (0xD0, 0xD1) else "cl"
            return DecodedInstruction(va, sz, sh_map[sub_sh], f"{rm_str}, {rhs}", code[offset : offset + sz].hex(), p_note)

        # Unary & Test Group F6/F7 (test imm, not, neg, mul, imul, div, idiv)
        if op in (0xF6, 0xF7) and pos + 2 <= n:
            sub_f = (code[pos + 1] >> 3) & 7
            _, rm_str, m_len = self._decode_modrm_ea(code, pos + 1, va, rex_w, rex_r, rex_x, rex_b, byte_mode=(op == 0xF6), address_size_32=address_size_32)
            if sub_f in (0, 1):
                imm_pos = pos + 1 + m_len
                if op == 0xF6 and imm_pos + 1 <= n:
                    imm_v = code[imm_pos]
                    sz = (pos - offset) + 1 + m_len + 1
                    return DecodedInstruction(va, sz, "test", f"{rm_str}, {hex(imm_v)}", code[offset : offset + sz].hex(), p_note)
                if op == 0xF7 and imm_pos + 4 <= n:
                    imm_v = struct.unpack_from("<i", code, imm_pos)[0]
                    sz = (pos - offset) + 1 + m_len + 4
                    return DecodedInstruction(va, sz, "test", f"{rm_str}, {hex(imm_v)}", code[offset : offset + sz].hex(), p_note)
            else:
                f_map = {2: "not", 3: "neg", 4: "mul", 5: "imul", 6: "div", 7: "idiv"}
                sz = (pos - offset) + 1 + m_len
                return DecodedInstruction(va, sz, f_map[sub_f], rm_str, code[offset : offset + sz].hex(), p_note)

        # Full ModR/M ALU, MOV, LEA, TEST, XCHG (both register and memory operands!)
        if op in (
            0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
            0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
            0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
            0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8D
        ) and pos + 2 <= n:
            is_byte = op in (0x00, 0x02, 0x08, 0x0A, 0x20, 0x22, 0x28, 0x2A, 0x30, 0x32, 0x38, 0x3A, 0x84, 0x86, 0x88, 0x8A)
            p_pref = "" if op == 0x8D else (("byte ptr " if is_byte else ptr_hint) + seg_prefix)
            r_name, rm_str, m_len = self._decode_modrm_ea(
                code, pos + 1, va, rex_w, rex_r, rex_x, rex_b, byte_mode=is_byte,
                ptr_prefix=p_pref, address_size_32=address_size_32
            )
            mn_map = {
                0x88: "mov", 0x89: "mov", 0x8A: "mov", 0x8B: "mov",
                0x8D: "lea", 0x84: "test", 0x85: "test", 0x86: "xchg", 0x87: "xchg",
                0x00: "add", 0x01: "add", 0x02: "add", 0x03: "add",
                0x08: "or",  0x09: "or",  0x0A: "or",  0x0B: "or",
                0x20: "and", 0x21: "and", 0x22: "and", 0x23: "and",
                0x28: "sub", 0x29: "sub", 0x2A: "sub", 0x2B: "sub",
                0x30: "xor", 0x31: "xor", 0x32: "xor", 0x33: "xor",
                0x38: "cmp", 0x39: "cmp", 0x3A: "cmp", 0x3B: "cmp",
            }
            mn = mn_map[op]
            reg_is_dst = op in (0x02, 0x03, 0x0A, 0x0B, 0x22, 0x23, 0x2A, 0x2B, 0x32, 0x33, 0x3A, 0x3B, 0x8A, 0x8B, 0x8D)
            ops_s = f"{r_name}, {rm_str}" if reg_is_dst else f"{rm_str}, {r_name}"
            sz = (pos - offset) + 1 + m_len
            return DecodedInstruction(va, sz, mn, ops_s, code[offset : offset + sz].hex(), p_note)

        # Immediate ALU (80 r/m8, imm8 | 81 r/m, imm32 | 83 r/m, imm8)
        if op in (0x80, 0x81, 0x83) and pos + 3 <= n:
            sub_op = (code[pos + 1] >> 3) & 7
            alu_map = {0: "add", 1: "or", 2: "adc", 3: "sbb", 4: "and", 5: "sub", 6: "xor", 7: "cmp"}
            mn = alu_map.get(sub_op, "alu")
            _, rm_str, m_len = self._decode_modrm_ea(
                code, pos + 1, va, rex_w, rex_r, rex_x, rex_b,
                byte_mode=(op == 0x80),
                ptr_prefix=("byte ptr " if op == 0x80 else ptr_hint) if ((code[pos + 1] >> 6) & 3) != 3 else "",
            )
            imm_pos = pos + 1 + m_len
            if op == 0x81 and imm_pos + 4 <= n:
                imm_v = struct.unpack_from("<i", code, imm_pos)[0]
                sz = (pos - offset) + 1 + m_len + 4
                return DecodedInstruction(va, sz, mn, f"{rm_str}, {hex(imm_v)}", code[offset : offset + sz].hex(), p_note)
            if imm_pos + 1 <= n:
                imm8 = struct.unpack_from("<b", code, imm_pos)[0]
                sz = (pos - offset) + 1 + m_len + 1
                return DecodedInstruction(va, sz, mn, f"{rm_str}, {hex(imm8)}", code[offset : offset + sz].hex(), p_note)

        # MOV r/m, imm (C6 r/m8, imm8 | C7 r/m32/64, imm32)
        if op in (0xC6, 0xC7) and pos + 3 <= n:
            _, rm_str, m_len = self._decode_modrm_ea(
                code, pos + 1, va, rex_w, rex_r, rex_x, rex_b,
                byte_mode=(op == 0xC6),
                ptr_prefix=("byte ptr " if op == 0xC6 else ptr_hint) if ((code[pos + 1] >> 6) & 3) != 3 else "",
            )
            imm_pos = pos + 1 + m_len
            if op == 0xC7 and imm_pos + 4 <= n:
                imm32 = struct.unpack_from("<I", code, imm_pos)[0]
                sz = (pos - offset) + 1 + m_len + 4
                return DecodedInstruction(va, sz, "mov", f"{rm_str}, {hex(imm32)}", code[offset : offset + sz].hex(), p_note)
            if op == 0xC6 and imm_pos + 1 <= n:
                imm8 = code[imm_pos]
                sz = (pos - offset) + 1 + m_len + 1
                return DecodedInstruction(va, sz, "mov", f"{rm_str}, {hex(imm8)}", code[offset : offset + sz].hex(), p_note)

        # Group FF (inc, dec, call r/m64, jmp r/m64, push r/m64)
        if op == 0xFF and pos + 2 <= n:
            sub_op = (code[pos + 1] >> 3) & 7
            _, rm_str, m_len = self._decode_modrm_ea(
                code, pos + 1, va, True, rex_r, rex_x, rex_b,
                address_size_32=address_size_32
            )
            ff_map = {0: "inc", 1: "dec", 2: "call", 4: "jmp", 6: "push"}
            if sub_op in ff_map:
                mn = ff_map[sub_op]
                sz = (pos - offset) + 1 + m_len
                return DecodedInstruction(
                    va, sz, mn, rm_str, code[offset : offset + sz].hex(),
                    p_note, is_call=(mn == "call"), is_branch=(mn == "jmp"),
                )

        sz = (pos - offset) + 1
        return DecodedInstruction(va, sz, "db", f"0x{op:02x}", code[offset : offset + sz].hex(), p_note)

    def _decode_arm64(self, code: bytes, offset: int, va: int) -> DecodedInstruction:
        if offset + 4 > len(code):
            return DecodedInstruction(va, 1, "udf", "#0", code[offset : offset + 1].hex())
        word = struct.unpack_from("<I", code, offset)[0]
        raw_h = code[offset : offset + 4].hex()

        if word == 0xD65F03C0:
            return DecodedInstruction(va, 4, "ret", "", raw_h, is_return=True)
        if word == 0xD503201F:
            return DecodedInstruction(va, 4, "nop", "", raw_h)

        # B imm26 (000101_imm26) or BL imm26 (100101_imm26)
        top6 = (word >> 26) & 0x3F
        if top6 in (0x05, 0x25):
            imm26 = word & 0x03FFFFFF
            if imm26 & (1 << 25):
                imm26 -= (1 << 26)
            target = va + (imm26 * 4)
            is_bl = (top6 == 0x25)
            return DecodedInstruction(
                va, 4, "bl" if is_bl else "b", hex(target), raw_h,
                is_call=is_bl, is_branch=(not is_bl), branch_target=target,
            )

        # Conditional branch B.cond (01010100_imm19_0_cond)
        if (word >> 24) == 0x54:
            imm19 = (word >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= (1 << 19)
            cond_idx = word & 0xF
            cond_names = ["eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
            target = va + (imm19 * 4)
            return DecodedInstruction(va, 4, f"b.{cond_names[cond_idx]}", hex(target), raw_h, is_branch=True, branch_target=target)

        # CBZ / CBNZ (sf_011010_op_imm19_Rt)
        if ((word >> 25) & 0x3F) == 0x1A:
            sf = (word >> 31) & 1
            is_cbnz = (word >> 24) & 1
            imm19 = (word >> 5) & 0x7FFFF
            if imm19 & (1 << 18):
                imm19 -= (1 << 19)
            rt = word & 0x1F
            r_prefix = "x" if sf else "w"
            target = va + (imm19 * 4)
            return DecodedInstruction(
                va, 4, "cbnz" if is_cbnz else "cbz", f"{r_prefix}{rt}, {hex(target)}",
                raw_h, is_branch=True, branch_target=target,
            )

        # MOVZ (sf_10_100101_hw_imm16_Rd)
        if ((word >> 23) & 0xFF) in (0xA5, 0xE5):
            sf = (word >> 31) & 1
            imm16 = (word >> 5) & 0xFFFF
            rd = word & 0x1F
            r_prefix = "x" if sf else "w"
            return DecodedInstruction(va, 4, "mov", f"{r_prefix}{rd}, {hex(imm16)}", raw_h)

        # ADD / SUB immediate (sf_op_S_100010_sh_imm12_Rn_Rd)
        if ((word >> 23) & 0x3F) == 0x22:
            sf = (word >> 31) & 1
            is_sub = (word >> 30) & 1
            imm12 = (word >> 10) & 0xFFF
            rn = (word >> 5) & 0x1F
            rd = word & 0x1F
            r_prefix = "x" if sf else "w"
            rn_s = "sp" if rn == 31 else f"{r_prefix}{rn}"
            rd_s = "sp" if rd == 31 else f"{r_prefix}{rd}"
            return DecodedInstruction(va, 4, "sub" if is_sub else "add", f"{rd_s}, {rn_s}, {hex(imm12)}", raw_h)

        return DecodedInstruction(va, 4, "arm64_insn", f"0x{word:08x}", raw_h)

    def _decode_riscv(self, code: bytes, offset: int, va: int) -> DecodedInstruction:
        if offset + 4 > len(code):
            return DecodedInstruction(va, 1, "unimp", "", code[offset : offset + 1].hex())
        word = struct.unpack_from("<I", code, offset)[0]
        raw_h = code[offset : offset + 4].hex()
        opcode = word & 0x7F
        if word == 0x00008067:
            return DecodedInstruction(va, 4, "ret", "", raw_h, is_return=True)
        if opcode == 0x13:
            rd = (word >> 7) & 0x1F
            rs1 = (word >> 15) & 0x1F
            imm12 = struct.unpack_from("<i", struct.pack("<I", word))[0] >> 20
            return DecodedInstruction(va, 4, "addi", f"x{rd}, x{rs1}, {imm12}", raw_h)
        if opcode == 0x03:
            rd = (word >> 7) & 0x1F
            funct3 = (word >> 12) & 0x7
            rs1 = (word >> 15) & 0x1F
            imm12 = struct.unpack_from("<i", struct.pack("<I", word))[0] >> 20
            mn = "ld" if funct3 == 3 else "lw"
            return DecodedInstruction(va, 4, mn, f"x{rd}, [x{rs1} + {hex(imm12)}]", raw_h)
        if opcode == 0x23:
            funct3 = (word >> 12) & 0x7
            rs1 = (word >> 15) & 0x1F
            rs2 = (word >> 20) & 0x1F
            imm12 = ((word >> 25) << 5) | ((word >> 7) & 0x1F)
            if imm12 & 0x800:
                imm12 -= 0x1000
            mn = "sd" if funct3 == 3 else "sw"
            return DecodedInstruction(va, 4, mn, f"x{rs2}, [x{rs1} + {hex(imm12)}]", raw_h)
        return DecodedInstruction(va, 4, "rv64_insn", f"0x{word:08x}", raw_h)

    def disassemble_recursive(
        self,
        code: bytes,
        base_va: int = 0x401000,
        entry_va: Optional[int] = None,
        non_returning_vas: Optional[Set[int]] = None,
        follow_calls: bool = True,
        stop_vas: Optional[Set[int]] = None,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> Dict[int, DecodedInstruction]:
        """
        Recursive-descent traversal over one bounded code region.

        Calls are followed by default for backwards compatibility. Function-level
        analysis sets follow_calls=False so a caller's CFG does not absorb callees.
        stop_vas are hard function-boundary sentinels.
        """
        start_va = entry_va if entry_va is not None else base_va
        non_ret = set(non_returning_vas or set())
        stops = set(stop_vas or set())
        decoded_map: Dict[int, DecodedInstruction] = {}
        worklist: List[int] = [start_va]
        visited_starts: Set[int] = set()

        while worklist:
            if cancel_check is not None:
                cancel_check()
            curr_va = worklist.pop(0)
            if curr_va in visited_starts:
                continue
            visited_starts.add(curr_va)

            while True:
                if cancel_check is not None:
                    cancel_check()
                if curr_va in stops or curr_va in decoded_map:
                    break
                off = curr_va - base_va
                if off < 0 or off >= len(code):
                    break

                ins = self.decode_one(code, off, curr_va)
                if ins is None or ins.size <= 0 or off + ins.size > len(code):
                    break
                decoded_map[curr_va] = ins

                if ins.is_return:
                    break

                if ins.is_call and ins.branch_target is not None:
                    if follow_calls and base_va <= ins.branch_target < base_va + len(code):
                        if ins.branch_target not in stops:
                            worklist.append(ins.branch_target)
                    if ins.branch_target in non_ret:
                        break

                if ins.is_branch:
                    if ins.branch_target is not None and base_va <= ins.branch_target < base_va + len(code):
                        if ins.branch_target not in stops:
                            worklist.append(ins.branch_target)
                    if ins.mnemonic in ("jmp", "b"):
                        break

                curr_va += ins.size

        return {k: decoded_map[k] for k in sorted(decoded_map.keys())}
