"""
Morrow — Phase 34: Declarative Datalog Fact Engine & Value-Set Analysis (VSA)
Modeled on GrammaTech ddisasm (Soufflé Datalog disassembly) and Balakrishnan & Reps'
Value-Set Analysis (strided intervals s[l, u] = {l, l+s, ..., u}).
Provides:
  1. Stratified Fixed-Point Datalog Fact Inference (ReachableBlock, DefUse, PointsTo, CallGraph)
  2. Strided-Interval Abstract Domain s[lower, upper] for Indirect Call / Jump-Table / VTable Resolution
  3. Whole-Section Recursive Function Discovery across entire executable sections (.text / __text)
"""

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from reverse_forge.unified_il_lifter import UILInstruction, UnifiedILLifter


@dataclass(frozen=True)
class StridedInterval:
    """
    Balakrishnan & Reps Value-Set Analysis (VSA) strided interval:
      stride[lower, upper] represents { lower + k * stride | k >= 0 and lower + k * stride <= upper }
    """
    stride: int
    lower: int
    upper: int

    def __post_init__(self) -> None:
        values = (self.stride, self.lower, self.upper)
        if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
            raise TypeError("strided interval bounds and stride must be integers")
        if self.stride < 0 or self.lower > self.upper:
            raise ValueError("strided interval must have non-negative stride and ordered bounds")
        if self.stride == 0 and self.lower != self.upper:
            raise ValueError("zero-stride interval must be a singleton")

    def is_singleton(self) -> bool:
        return self.lower == self.upper or self.stride == 0

    def enumerate_values(self, max_elements: int = 64) -> List[int]:
        if self.lower > self.upper:
            return []
        if self.stride <= 0 or self.lower == self.upper:
            return [self.lower]
        vals: List[int] = []
        curr = self.lower
        while curr <= self.upper and len(vals) < max_elements:
            vals.append(curr)
            curr += self.stride
        return vals

    def add(self, other: "StridedInterval") -> "StridedInterval":
        import math
        new_stride = math.gcd(self.stride, other.stride) if (self.stride and other.stride) else max(self.stride, other.stride)
        return StridedInterval(
            stride=new_stride,
            lower=self.lower + other.lower,
            upper=self.upper + other.upper,
        )

    def sub(self, other: "StridedInterval") -> "StridedInterval":
        import math
        new_stride = math.gcd(self.stride, other.stride) if (self.stride and other.stride) else max(self.stride, other.stride)
        return StridedInterval(
            stride=new_stride,
            lower=self.lower - other.upper,
            upper=self.upper - other.lower,
        )

    def scale(self, factor: int) -> "StridedInterval":
        if factor == 0:
            return StridedInterval(0, 0, 0)
        f = abs(factor)
        lo, hi = self.lower * factor, self.upper * factor
        if lo > hi:
            lo, hi = hi, lo
        return StridedInterval(stride=self.stride * f, lower=lo, upper=hi)

    def join(self, other: "StridedInterval") -> "StridedInterval":
        import math
        lo = min(self.lower, other.lower)
        hi = max(self.upper, other.upper)
        diff = abs(self.lower - other.lower)
        g = math.gcd(self.stride, other.stride)
        new_stride = math.gcd(g, diff) if diff > 0 else g
        if new_stride == 0 and lo < hi:
            new_stride = hi - lo
        return StridedInterval(stride=new_stride, lower=lo, upper=hi)


class VSABudgetExceeded(RuntimeError):
    """VSA work exceeded an explicit instruction, relation, or iteration ceiling."""


@dataclass
class DatalogVSAReport:
    discovered_functions: List[int]
    call_edges: List[Tuple[int, str]]
    points_to_facts: Dict[str, List[str]]
    indirect_call_targets: Dict[int, List[int]]
    register_value_sets: Dict[str, Dict[str, int]]
    datalog_iterations: int
    unresolved_indirect_targets: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    cfg_analysis: Dict[str, Any] = field(default_factory=dict)
    resource_metrics: Dict[str, int] = field(default_factory=dict)


class DatalogVSAEngine:
    """
    Combines declarative Datalog fixed-point inference with Value-Set Analysis (VSA)
    to resolve indirect control flow (vtable calls, jump tables) and discover all functions.
    """

    IMM_RE = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")
    SCALE_MEM_RE = re.compile(
        r"(0x[0-9a-fA-F]+|\d+)\s*\+\s*([a-zA-Z0-9_]+)\s*\*\s*(\d+)"
        r"|([a-zA-Z0-9_]+)\s*\+\s*([a-zA-Z0-9_]+)\s*\*\s*(\d+)"
    )

    def __init__(self, arch: str = "x64"):
        self.arch = arch.lower()
        self.lifter = UnifiedILLifter(target_arch=self.arch)

    @staticmethod
    def _normalize_register(token: str) -> str:
        value = str(token or "").strip().lower().lstrip("%")
        aliases = {
            "al": "rax", "ah": "rax", "ax": "rax", "eax": "rax", "rax": "rax",
            "bl": "rbx", "bh": "rbx", "bx": "rbx", "ebx": "rbx", "rbx": "rbx",
            "cl": "rcx", "ch": "rcx", "cx": "rcx", "ecx": "rcx", "rcx": "rcx",
            "dl": "rdx", "dh": "rdx", "dx": "rdx", "edx": "rdx", "rdx": "rdx",
            "sil": "rsi", "si": "rsi", "esi": "rsi", "rsi": "rsi",
            "dil": "rdi", "di": "rdi", "edi": "rdi", "rdi": "rdi",
            "bpl": "rbp", "bp": "rbp", "ebp": "rbp", "rbp": "rbp",
            "spl": "rsp", "sp": "rsp", "esp": "rsp", "rsp": "rsp",
            "ip": "rip", "eip": "rip", "rip": "rip",
        }
        if value in aliases:
            return aliases[value]
        match = re.fullmatch(r"r(8|9|1[0-5])(?:d|w|b)?", value)
        return f"r{match.group(1)}" if match else value

    @staticmethod
    def _is_register_name(token: str) -> bool:
        value = DatalogVSAEngine._normalize_register(token)
        return value in {
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
        } or bool(re.fullmatch(r"r(?:8|9|1[0-5])", value))

    @staticmethod
    def _is_partial_width_register(token: str) -> bool:
        value = str(token or "").strip().lower().lstrip("%")
        if value in {
            "al", "ah", "ax", "bl", "bh", "bx", "cl", "ch", "cx",
            "dl", "dh", "dx", "sil", "si", "dil", "di", "bpl", "bp",
            "spl", "sp",
        }:
            return True
        return bool(re.fullmatch(r"r(?:8|9|1[0-5])(?:w|b)", value))

    @staticmethod
    def _is_32bit_register(token: str) -> bool:
        value = str(token or "").strip().lower().lstrip("%")
        return value in {
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip",
        } or bool(re.fullmatch(r"r(?:8|9|1[0-5])d", value))

    @classmethod
    def _parse_int(cls, token: Optional[str]) -> Optional[int]:
        if token is None:
            return None
        s = token.strip()
        if not cls.IMM_RE.match(s):
            return None
        try:
            return int(s, 16) if s.lower().startswith(("0x", "-0x")) else int(s, 10)
        except ValueError:
            return None

    def analyze_instruction_facts(
        self,
        instructions: List[Tuple[int, str, str]],
        initial_bounds: Optional[Dict[str, Tuple[int, int]]] = None,
        memory_table: Optional[Dict[int, int]] = None,
        initial_value_sets: Optional[Dict[str, StridedInterval]] = None,
        discover_entry: bool = True,
        *,
        cancel_check: Optional[Callable[[], None]] = None,
        max_instructions: int = 50000,
        max_relation_facts: int = 200000,
        max_datalog_iterations: int = 128,
    ) -> DatalogVSAReport:
        """
        Populate initial Datalog base facts from an instruction stream, run Value-Set Analysis
        over strided intervals, and iterate fixed-point Datalog rules until saturation.
        """
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check_must_be_callable")
        for name, value in (
            ("max_instructions", max_instructions),
            ("max_relation_facts", max_relation_facts),
            ("max_datalog_iterations", max_datalog_iterations),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name}_must_be_positive_integer")
        if len(instructions) > max_instructions:
            raise VSABudgetExceeded(
                f"vsa_instruction_budget_exceeded:{len(instructions)}>{max_instructions}"
            )
        vsa_state: Dict[str, StridedInterval] = {}
        if initial_bounds:
            for reg, (lo, hi) in initial_bounds.items():
                stride = 1 if lo < hi else 0
                vsa_state[self._normalize_register(reg)] = StridedInterval(stride=stride, lower=lo, upper=hi)
        for reg, interval in (initial_value_sets or {}).items():
            if not isinstance(interval, StridedInterval):
                raise TypeError("initial_value_sets values must be StridedInterval instances")
            if interval.stride < 0 or interval.lower > interval.upper:
                raise ValueError("initial_value_sets contains an invalid interval")
            vsa_state[self._normalize_register(reg)] = interval

        mem_cells: Dict[int, int] = dict(memory_table or {})

        # Datalog Extensional (EDB) & Intensional (IDB) Relations
        functions: Set[int] = {instructions[0][0]} if instructions and discover_entry else set()
        call_edges: Set[Tuple[int, str]] = set()
        points_to: Dict[str, Set[str]] = {}
        assign_edges: Set[Tuple[str, str]] = set()
        indirect_targets: Dict[int, List[int]] = {}
        unresolved_indirect: Dict[int, List[Dict[str, Any]]] = {}

        def unresolved(addr: int, reason: str, **details: Any) -> None:
            unresolved_indirect.setdefault(addr, []).append({"reason": reason, **details})

        def enumerate_complete(interval: StridedInterval, limit: int = 64) -> Optional[List[int]]:
            if interval.lower > interval.upper:
                return []
            if interval.stride <= 0:
                return [interval.lower]
            cardinality = ((interval.upper - interval.lower) // interval.stride) + 1
            if cardinality > limit:
                return None
            return interval.enumerate_values(max_elements=limit)

        def invalidate_scaled_destination(mnemonic: str, operands: List[str]) -> None:
            if mnemonic in {"jmp", "call", "br", "blr"} or not operands:
                return
            raw_destination = operands[0]
            if (
                self._is_register_name(raw_destination)
                or self._is_partial_width_register(raw_destination)
                or self._is_32bit_register(raw_destination)
            ):
                destination = self._normalize_register(raw_destination)
                vsa_state.pop(destination, None)
                points_to.pop(destination, None)

        for instruction_index, (addr, mnem, op_str) in enumerate(instructions):
            if cancel_check is not None and instruction_index % 64 == 0:
                cancel_check()
            m = mnem.strip().lower()
            ops = [p.strip() for p in op_str.split(",") if p.strip()]

            # Detect function prologues (`push rbp` / `endbr64` / `stp x29, x30`)
            if m == "endbr64" or (m == "push" and ops and ops[0].lower() in ("rbp", "ebp")):
                functions.add(addr)

            # Check for indexed jump-table / vtable load: mov rax, [base + idx*8] or jmp [base + idx*8]
            m_scale = self.SCALE_MEM_RE.search(op_str)
            if m_scale:
                if m_scale.group(1):
                    parsed_base = self._parse_int(m_scale.group(1))
                    base_val = parsed_base
                    raw_base_reg = None
                    raw_idx_reg = m_scale.group(2)
                    idx_reg = self._normalize_register(raw_idx_reg)
                    scale = int(m_scale.group(3))
                else:
                    raw_base_reg = m_scale.group(4)
                    base_reg = self._normalize_register(raw_base_reg)
                    base_si = vsa_state.get(base_reg)
                    base_val = base_si.lower if base_si and base_si.is_singleton() else None
                    if (
                        self._is_partial_width_register(raw_base_reg)
                        or (
                            self._is_32bit_register(raw_base_reg)
                            and base_si is not None
                            and (base_si.lower < 0 or base_si.upper > 0xFFFFFFFF)
                        )
                    ):
                        base_val = None
                    raw_idx_reg = m_scale.group(5)
                    idx_reg = self._normalize_register(raw_idx_reg)
                    scale = int(m_scale.group(6))

                idx_si = vsa_state.get(idx_reg)
                if (
                    self._is_partial_width_register(raw_idx_reg)
                    or (
                        self._is_32bit_register(raw_idx_reg)
                        and idx_si is not None
                        and (idx_si.lower < 0 or idx_si.upper > 0xFFFFFFFF)
                    )
                ):
                    idx_si = None
                if base_val is None:
                    unresolved(addr, "unknown_or_non_singleton_base_register", base_register=raw_base_reg)
                    invalidate_scaled_destination(m, ops)
                    continue
                if idx_si is None:
                    unresolved(addr, "unbounded_index_register", index_register=raw_idx_reg)
                    invalidate_scaled_destination(m, ops)
                    continue

                addr_si = StridedInterval(0, base_val, base_val).add(idx_si.scale(scale))
                slot_addresses = enumerate_complete(addr_si)
                if slot_addresses is None:
                    unresolved(
                        addr, "value_set_enumeration_budget_exceeded",
                        max_elements=64, lower=addr_si.lower,
                        upper=addr_si.upper, stride=addr_si.stride,
                    )
                    invalidate_scaled_destination(m, ops)
                    continue
                if m in ("jmp", "call", "br", "blr"):
                    resolved: List[int] = []
                    missing_slots = []
                    for slot_addr in slot_addresses:
                        if slot_addr not in mem_cells:
                            missing_slots.append(slot_addr)
                            continue
                        resolved.append(mem_cells[slot_addr])
                    if missing_slots:
                        for slot_addr in missing_slots:
                            unresolved(addr, "memory_value_unavailable", table_slot=hex(slot_addr))
                    elif resolved:
                        complete_targets = sorted(set(resolved))
                        indirect_targets[addr] = complete_targets
                        for target_va in complete_targets:
                            functions.add(target_va)
                            call_edges.add((addr, hex(target_va)))
                    if m == "call":
                        for reg in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                            vsa_state.pop(reg, None)
                            points_to.pop(reg, None)
                    continue
                elif m in {"mov", "movzx", "movsx", "movsxd", "lea"} and ops:
                    dst_reg = self._normalize_register(ops[0])
                    if self._is_partial_width_register(ops[0]):
                        vsa_state.pop(dst_reg, None)
                        points_to.pop(dst_reg, None)
                        unresolved(addr, "partial_register_write_not_modeled",
                                   destination_register=ops[0])
                        continue
                    if m == "lea":
                        vsa_state[dst_reg] = addr_si
                    else:
                        loaded = [mem_cells[slot] for slot in slot_addresses if slot in mem_cells]
                        if slot_addresses and len(loaded) == len(slot_addresses):
                            lo, hi = min(loaded), max(loaded)
                            stride = 0
                            if len(loaded) > 1:
                                import math
                                stride = math.gcd(*(abs(loaded[i] - loaded[i - 1]) for i in range(1, len(loaded))))
                            vsa_state[dst_reg] = StridedInterval(stride, lo, hi)
                        else:
                            vsa_state.pop(dst_reg, None)
                            unresolved(addr, "memory_load_values_unavailable",
                                   destination_register=dst_reg)
                    continue
                else:
                    invalidate_scaled_destination(m, ops)
                    if ops and m not in {"jmp", "call", "br", "blr"}:
                        unresolved(addr, "indexed_memory_operation_not_modeled",
                                   mnemonic=m, operands=op_str)
                    continue

            # Lift instruction to UnifiedIL
            uil = self.lifter.lift_instruction(m, ops, raw_text=f"{mnem} {op_str}")

            if uil.opcode == "ASSIGN" and uil.dest and uil.src1:
                dst = self._normalize_register(uil.dest)
                src = self._normalize_register(uil.src1)
                imm = self._parse_int(uil.src1)
                if self._is_partial_width_register(uil.dest) or (
                    imm is None and self._is_partial_width_register(uil.src1)
                ):
                    vsa_state.pop(dst, None)
                    points_to.pop(dst, None)
                    unresolved(addr, "partial_register_semantics_not_modeled",
                               destination_register=uil.dest, source_operand=uil.src1)
                elif imm is not None:
                    vsa_state[dst] = StridedInterval(0, imm, imm)
                    points_to.setdefault(dst, set()).add(hex(imm))
                elif src in vsa_state:
                    source_interval = vsa_state[src]
                    if self._is_32bit_register(uil.src1) and (
                        source_interval.lower < 0 or source_interval.upper > 0xFFFFFFFF
                    ):
                        vsa_state.pop(dst, None)
                        points_to.pop(dst, None)
                        unresolved(addr, "32bit_source_projection_not_modeled",
                                   source_register=uil.src1,
                                   lower=source_interval.lower,
                                   upper=source_interval.upper)
                        continue
                    vsa_state[dst] = source_interval
                    if points_to.get(src):
                        points_to.setdefault(dst, set()).update(points_to[src])
                    else:
                        points_to.pop(dst, None)
                    assign_edges.add((dst, src))
                else:
                    vsa_state.pop(dst, None)
                    points_to.pop(dst, None)
                    assign_edges.add((dst, src))

            elif uil.opcode in ("ADD", "SUB", "SHL", "AND") and uil.dest and uil.src1 and uil.src2:
                dst = self._normalize_register(uil.dest)
                s1 = self._normalize_register(uil.src1)
                s2 = self._normalize_register(uil.src2)
                si1 = vsa_state.get(s1)
                imm2 = self._parse_int(uil.src2)
                si2 = vsa_state.get(s2) if imm2 is None else StridedInterval(0, imm2, imm2)
                narrow_write = self._is_partial_width_register(uil.dest)
                source_partial = (
                    self._is_partial_width_register(uil.src1)
                    or (imm2 is None and self._is_partial_width_register(uil.src2))
                )
                source_32_projection_unknown = (
                    (
                        self._is_32bit_register(uil.src1)
                        and si1 is not None
                        and (si1.lower < 0 or si1.upper > 0xFFFFFFFF)
                    )
                    or (
                        imm2 is None
                        and self._is_32bit_register(uil.src2)
                        and si2 is not None
                        and (si2.lower < 0 or si2.upper > 0xFFFFFFFF)
                    )
                )
                computed = None
                if narrow_write or source_partial or source_32_projection_unknown:
                    vsa_state.pop(dst, None)
                    unresolved(
                        addr,
                        "32bit_source_projection_not_modeled"
                        if source_32_projection_unknown else
                        "partial_register_semantics_not_modeled",
                        destination_register=uil.dest,
                        source_operands=[uil.src1, uil.src2],
                    )
                elif uil.opcode == "AND" and imm2 is not None and imm2 >= 0:
                    computed = StridedInterval(1 if imm2 > 0 else 0, 0, imm2)
                elif si1 is not None and si2 is not None:
                    if uil.opcode == "ADD":
                        computed = si1.add(si2)
                    elif uil.opcode == "SUB":
                        computed = si1.sub(si2)
                    elif uil.opcode == "SHL" and imm2 is not None and 0 <= imm2 <= 16:
                        computed = si1.scale(1 << imm2)

                if computed is not None:
                    if self._is_32bit_register(uil.dest) and (
                        computed.lower < 0 or computed.upper > 0xFFFFFFFF
                    ):
                        vsa_state.pop(dst, None)
                        unresolved(addr, "32bit_register_wraparound_not_modeled",
                                   destination_register=uil.dest,
                                   lower=computed.lower, upper=computed.upper)
                    else:
                        vsa_state[dst] = computed
                elif not (narrow_write or source_partial or source_32_projection_unknown):
                    vsa_state.pop(dst, None)
                points_to.pop(dst, None)

            elif uil.opcode == "LOAD" and uil.dest and uil.src1:
                dst = self._normalize_register(uil.dest)
                base = self._normalize_register(uil.src1)
                base_si = vsa_state.get(base)
                if base_si is None:
                    vsa_state.pop(dst, None)
                    points_to.pop(dst, None)
                    unresolved(addr, "load_address_unknown", destination_register=dst)
                else:
                    slot_si = base_si.add(StridedInterval(0, uil.offset, uil.offset))
                    slots = enumerate_complete(slot_si)
                    if slots is None:
                        vsa_state.pop(dst, None)
                        points_to.pop(dst, None)
                        unresolved(
                            addr, "value_set_enumeration_budget_exceeded",
                            max_elements=64, lower=slot_si.lower,
                            upper=slot_si.upper, stride=slot_si.stride,
                        )
                        continue
                    loaded_vals = [mem_cells[a] for a in slots if a in mem_cells]
                    if slots and len(loaded_vals) == len(slots):
                        lo, hi = min(loaded_vals), max(loaded_vals)
                        stride = 0
                        if len(loaded_vals) > 1:
                            import math
                            stride = math.gcd(*(abs(loaded_vals[i] - loaded_vals[i - 1])
                                                for i in range(1, len(loaded_vals))))
                        vsa_state[dst] = StridedInterval(stride, lo, hi)
                        points_to[dst] = {hex(value) for value in loaded_vals}
                    else:
                        vsa_state.pop(dst, None)
                        points_to.pop(dst, None)
                        unresolved(addr, "load_values_unavailable", destination_register=dst)

            elif uil.opcode in ("CALL", "JUMP") and uil.dest:
                target_tok = self._normalize_register(uil.dest)
                imm_t = self._parse_int(target_tok)
                if imm_t is not None:
                    if uil.opcode == "CALL":
                        functions.add(imm_t)
                    call_edges.add((addr, hex(imm_t)))
                elif target_tok in vsa_state:
                    target_values = enumerate_complete(vsa_state[target_tok])
                    if target_values is None:
                        interval = vsa_state[target_tok]
                        unresolved(
                            addr, "value_set_enumeration_budget_exceeded",
                            register=target_tok, max_elements=64,
                            lower=interval.lower, upper=interval.upper,
                            stride=interval.stride,
                        )
                        target_values = []
                    resolved = []
                    for v in target_values:
                        # A register-indirect transfer consumes the register
                        # value itself. It is not an implicit memory dereference.
                        target_va = v
                        resolved.append(target_va)
                        if uil.opcode == "CALL":
                            functions.add(target_va)
                        call_edges.add((addr, hex(target_va)))
                    if resolved:
                        indirect_targets[addr] = sorted(set(resolved))
                else:
                    if self._is_register_name(uil.dest):
                        unresolved(
                            addr, "indirect_target_register_value_unknown",
                            register=target_tok,
                        )
                    elif "[" in str(uil.dest) or "(" in str(uil.dest):
                        unresolved(
                            addr, "memory_indirect_target_not_resolved",
                            operand=str(uil.dest),
                        )
                    else:
                        call_edges.add((addr, target_tok))
                if uil.opcode == "CALL":
                    for reg in ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"):
                        vsa_state.pop(reg, None)
                        points_to.pop(reg, None)

            else:
                write_mnemonics = {
                    "mov", "movzx", "movsx", "movsxd", "lea", "xor", "or", "and",
                    "imul", "mul", "div", "idiv", "inc", "dec", "neg", "not",
                    "shl", "shr", "sar", "rol", "ror", "pop", "setne", "sete",
                }
                if m in write_mnemonics and ops:
                    destination = self._normalize_register(ops[0])
                    if self._is_partial_width_register(ops[0]):
                        vsa_state.pop(destination, None)
                        points_to.pop(destination, None)
                        unresolved(addr, "partial_register_semantics_not_modeled",
                                   destination_register=ops[0])
                    elif m == "xor" and len(ops) > 1 and destination == self._normalize_register(ops[1]):
                        vsa_state[destination] = StridedInterval(0, 0, 0)
                        points_to.pop(destination, None)
                    elif m == "and" and len(ops) > 1:
                        mask = self._parse_int(ops[1])
                        if mask is not None and mask >= 0:
                            vsa_state[destination] = StridedInterval(1 if mask > 0 else 0, 0, mask)
                        else:
                            vsa_state.pop(destination, None)
                        points_to.pop(destination, None)
                    else:
                        vsa_state.pop(destination, None)
                        points_to.pop(destination, None)

        relation_fact_count = len(assign_edges) + sum(len(items) for items in points_to.values())
        if relation_fact_count > max_relation_facts:
            raise VSABudgetExceeded(
                f"vsa_relation_budget_exceeded:{relation_fact_count}>{max_relation_facts}"
            )

        # Stratified Fixed-Point Datalog Saturation for transitive PointsTo facts.
        iterations = 0
        changed = True
        while changed:
            if iterations >= max_datalog_iterations:
                raise VSABudgetExceeded(
                    f"vsa_fixed_point_budget_exceeded:{iterations}>={max_datalog_iterations}"
                )
            if cancel_check is not None:
                cancel_check()
            changed = False
            iterations += 1
            for dst, src in assign_edges:
                src_objs = points_to.get(src, set())
                dst_objs = points_to.setdefault(dst, set())
                before = len(dst_objs)
                dst_objs.update(src_objs)
                if len(dst_objs) > before:
                    changed = True
            relation_fact_count = len(assign_edges) + sum(len(items) for items in points_to.values())
            if relation_fact_count > max_relation_facts:
                raise VSABudgetExceeded(
                    f"vsa_relation_budget_exceeded:{relation_fact_count}>{max_relation_facts}"
                )

        return DatalogVSAReport(
            discovered_functions=sorted(functions),
            call_edges=sorted(call_edges),
            points_to_facts={k: sorted(v) for k, v in points_to.items() if v},
            indirect_call_targets=indirect_targets,
            register_value_sets={
                k: {"stride": v.stride, "lower": v.lower, "upper": v.upper}
                for k, v in vsa_state.items()
            },
            datalog_iterations=iterations,
            unresolved_indirect_targets={
                address: rows for address, rows in sorted(unresolved_indirect.items())
            },
            resource_metrics={
                "instructions_processed": len(instructions),
                "relation_facts": relation_fact_count,
                "datalog_iterations": iterations,
            },
        )

    def analyze_cfg_facts(
        self,
        cfg_blocks: List[Dict[str, Any]],
        *,
        entry_va: Optional[int] = None,
        initial_bounds: Optional[Dict[str, Tuple[int, int]]] = None,
        memory_table: Optional[Dict[int, int]] = None,
        initial_value_sets: Optional[Dict[str, StridedInterval]] = None,
        max_iterations: Optional[int] = None,
        max_blocks: int = 512,
        max_total_instructions: int = 50000,
        widen_after: int = 2,
        cancel_check: Optional[Callable[[], None]] = None,
        max_relation_facts: int = 200000,
        max_datalog_iterations: int = 128,
    ) -> DatalogVSAReport:
        """Run bounded forward VSA over recovered basic blocks and successor edges.

        A register fact survives a join only when every currently available
        incoming path carries that register. Loop-carried intervals that keep
        expanding are widened to unknown. Non-convergence returns no candidate
        targets, preserving the candidate-only contract.
        """
        from collections import defaultdict, deque

        if not isinstance(cfg_blocks, list) or not cfg_blocks:
            raise ValueError("cfg_blocks must be a non-empty list")
        if len(cfg_blocks) > max_blocks:
            raise ValueError("CFG block budget exceeded")
        if isinstance(widen_after, bool) or not isinstance(widen_after, int) or widen_after < 1:
            raise ValueError("widen_after must be a positive integer")
        if isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or not 1 <= max_blocks <= 4096:
            raise ValueError("max_blocks must be between 1 and 4096")
        if (
            isinstance(max_total_instructions, bool)
            or not isinstance(max_total_instructions, int)
            or not 1 <= max_total_instructions <= 100000
        ):
            raise ValueError("max_total_instructions must be between 1 and 100000")

        def parse_address(value: Any) -> Optional[int]:
            if isinstance(value, bool):
                return None
            if isinstance(value, int):
                return value
            token = str(value or "").strip()
            if not token:
                return None
            try:
                return int(token, 0)
            except ValueError:
                return self._parse_int(token)

        blocks: Dict[int, Dict[str, Any]] = {}
        instruction_owners: Dict[int, int] = {}
        invalid_edges = []
        total_instructions = 0
        for block_index, raw in enumerate(cfg_blocks):
            if cancel_check is not None and block_index % 32 == 0:
                cancel_check()
            if not isinstance(raw, dict):
                raise ValueError("CFG block must be an object")
            address = parse_address(raw.get("addr", raw.get("start")))
            if address is None or address in blocks:
                raise ValueError("CFG block address is missing or duplicated")
            raw_insns = raw.get("insns", raw.get("instructions", []))
            if not isinstance(raw_insns, list) or not raw_insns:
                raise ValueError("CFG block must contain recovered instructions")
            instructions: List[Tuple[int, str, str]] = []
            for row_index, row in enumerate(raw_insns):
                if cancel_check is not None and row_index % 128 == 0:
                    cancel_check()
                if not isinstance(row, dict):
                    continue
                va = parse_address(row.get("va", row.get("address")))
                mnemonic = str(row.get("mnem", row.get("mnemonic", ""))).strip().lower()
                operands = str(row.get("ops", row.get("operands", ""))).strip()
                if va is None or not mnemonic:
                    continue
                owner = instruction_owners.get(va)
                if owner is not None and owner != address:
                    raise ValueError("instruction address is duplicated across CFG blocks")
                instruction_owners[va] = address
                instructions.append((va, mnemonic, operands))
            instructions.sort(key=lambda item: item[0])
            if not instructions:
                raise ValueError("CFG block has no parseable instructions")
            total_instructions += len(instructions)
            if total_instructions > max_total_instructions:
                raise ValueError("CFG instruction budget exceeded")
            raw_successors = raw.get("successors", []) or []
            if not isinstance(raw_successors, list):
                raise ValueError("CFG successors must be a list")
            successors = []
            for value in raw_successors:
                target = parse_address(value)
                if target is None:
                    invalid_edges.append({"source": hex(address), "target": str(value)[:128]})
                    continue
                successors.append(target)
            blocks[address] = {
                "instructions": instructions,
                "successors": sorted(set(successors)),
            }

        entry = parse_address(entry_va) if entry_va is not None else min(blocks)
        if entry not in blocks:
            raise ValueError("CFG entry address is not a recovered block")

        unknown_edges = []
        successors: Dict[int, List[int]] = {}
        predecessors: Dict[int, Set[int]] = {address: set() for address in blocks}
        for address, block in blocks.items():
            valid = []
            for target in block["successors"]:
                if target not in blocks:
                    unknown_edges.append({"source": hex(address), "target": hex(target)})
                    continue
                valid.append(target)
                predecessors[target].add(address)
            successors[address] = valid

        reachable: Set[int] = set()
        queue = deque([entry])
        while queue:
            if cancel_check is not None:
                cancel_check()
            current = queue.popleft()
            if current in reachable:
                continue
            reachable.add(current)
            queue.extend(target for target in successors[current] if target not in reachable)

        predecessors = {
            address: {pred for pred in predecessors[address] if pred in reachable}
            for address in reachable
        }

        # Identify cyclic CFG nodes so widening is applied to loops, not ordinary joins.
        index = 0
        stack: List[int] = []
        on_stack: Set[int] = set()
        indices: Dict[int, int] = {}
        lowlinks: Dict[int, int] = {}
        loop_nodes: Set[int] = set()

        def visit(node: int) -> None:
            nonlocal index
            if cancel_check is not None:
                cancel_check()
            indices[node] = index
            lowlinks[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for target in successors[node]:
                if target not in reachable:
                    continue
                if target not in indices:
                    visit(target)
                    lowlinks[node] = min(lowlinks[node], lowlinks[target])
                elif target in on_stack:
                    lowlinks[node] = min(lowlinks[node], indices[target])
            if lowlinks[node] == indices[node]:
                component = []
                while stack:
                    member = stack.pop()
                    on_stack.remove(member)
                    component.append(member)
                    if member == node:
                        break
                if len(component) > 1 or node in successors[node]:
                    loop_nodes.update(component)

        for address in sorted(reachable):
            if cancel_check is not None:
                cancel_check()
            if address not in indices:
                visit(address)

        initial_state: Dict[str, StridedInterval] = {}
        for reg, (lo, hi) in (initial_bounds or {}).items():
            if isinstance(lo, bool) or isinstance(hi, bool) or not isinstance(lo, int) or not isinstance(hi, int) or lo > hi:
                raise ValueError("initial_bounds contains an invalid interval")
            initial_state[self._normalize_register(reg)] = StridedInterval(1 if lo < hi else 0, lo, hi)
        for reg, interval in (initial_value_sets or {}).items():
            if not isinstance(interval, StridedInterval) or interval.stride < 0 or interval.lower > interval.upper:
                raise ValueError("initial_value_sets contains an invalid interval")
            initial_state[self._normalize_register(reg)] = interval

        budget = max_iterations if max_iterations is not None else max(32, len(reachable) * 16)
        if isinstance(budget, bool) or not isinstance(budget, int) or not 1 <= budget <= 100000:
            raise ValueError("max_iterations must be between 1 and 100000")

        in_states: Dict[int, Dict[str, StridedInterval]] = {}
        out_states: Dict[int, Dict[str, StridedInterval]] = {}
        block_reports: Dict[int, DatalogVSAReport] = {}
        update_counts: Dict[Tuple[int, str], int] = defaultdict(int)
        widened_registers: Dict[int, Set[str]] = defaultdict(set)
        worklist = deque([entry])
        queued = {entry}
        evaluations = 0

        def merge_predecessors(address: int) -> Dict[str, StridedInterval]:
            incoming = []
            if address == entry:
                incoming.append(initial_state)
            for pred in sorted(predecessors.get(address, set())):
                if pred in out_states:
                    incoming.append(out_states[pred])
            if not incoming:
                return {}
            common = set(incoming[0])
            for state in incoming[1:]:
                common.intersection_update(state)
            merged = {}
            for reg in sorted(common):
                interval = incoming[0][reg]
                for state in incoming[1:]:
                    interval = interval.join(state[reg])
                merged[reg] = interval
            return merged

        converged = True
        while worklist:
            if cancel_check is not None:
                cancel_check()
            if evaluations >= budget:
                converged = False
                break
            address = worklist.popleft()
            queued.discard(address)
            evaluations += 1
            new_in = merge_predecessors(address)
            old_in = in_states.get(address)
            if old_in is not None and address in loop_nodes:
                for reg in sorted(set(old_in).intersection(new_in)):
                    before = old_in[reg]
                    after = new_in[reg]
                    if after.lower < before.lower or after.upper > before.upper:
                        key = (address, reg)
                        update_counts[key] += 1
                        if update_counts[key] >= widen_after:
                            widened_registers[address].add(reg)
                for reg in widened_registers[address]:
                    new_in.pop(reg, None)

            in_states[address] = new_in
            block_report = self.analyze_instruction_facts(
                blocks[address]["instructions"],
                memory_table=memory_table,
                initial_value_sets=new_in,
                discover_entry=False,
                cancel_check=cancel_check,
                max_instructions=max_total_instructions,
                max_relation_facts=max_relation_facts,
                max_datalog_iterations=max_datalog_iterations,
            )
            block_reports[address] = block_report
            new_out = {
                reg: StridedInterval(
                    int(value["stride"]), int(value["lower"]), int(value["upper"])
                )
                for reg, value in block_report.register_value_sets.items()
            }
            if out_states.get(address) != new_out:
                out_states[address] = new_out
                for target in successors[address]:
                    if target in reachable and target not in queued:
                        worklist.append(target)
                        queued.add(target)

        if not converged:
            unresolved = {}
            for address in sorted(reachable):
                for va, mnemonic, operands in blocks[address]["instructions"]:
                    if mnemonic not in {"call", "callq", "jmp", "ljmp", "br", "blr"}:
                        continue
                    operand = str(operands or "").strip().lstrip("*%").strip()
                    is_indirect = (
                        self._is_register_name(operand)
                        or "[" in operand
                        or "(" in operand
                    )
                    if is_indirect:
                        unresolved.setdefault(va, []).append({
                            "reason": "cfg_vsa_non_convergence",
                            "iteration_budget": budget,
                            "mnemonic": mnemonic,
                            "operands": operands,
                        })
            return DatalogVSAReport(
                discovered_functions=[entry],
                call_edges=[],
                points_to_facts={},
                indirect_call_targets={},
                register_value_sets={},
                datalog_iterations=0,
                unresolved_indirect_targets=unresolved,
                cfg_analysis={
                    "enabled": True,
                    "converged": False,
                    "entry_va": hex(entry),
                    "reachable_block_count": len(reachable),
                    "block_evaluations": evaluations,
                    "iteration_budget": budget,
                    "loop_block_count": len(loop_nodes),
                    "widened_registers": {
                        hex(addr): sorted(values)
                        for addr, values in sorted(widened_registers.items()) if values
                    },
                    "unknown_successor_count": len(unknown_edges) + len(invalid_edges),
                    "invalid_successor_count": len(invalid_edges),
                },
            )

        discovered_functions: Set[int] = {entry}
        call_edges: Set[Tuple[int, str]] = set()
        points_to: Dict[str, Set[str]] = {}
        indirect_targets: Dict[int, Set[int]] = {}
        unresolved: Dict[int, List[Dict[str, Any]]] = {}
        datalog_iterations = 0
        for report in block_reports.values():
            call_edges.update(report.call_edges)
            datalog_iterations += report.datalog_iterations
            for reg, values in report.points_to_facts.items():
                points_to.setdefault(reg, set()).update(values)
            for va, targets in report.indirect_call_targets.items():
                indirect_targets.setdefault(va, set()).update(targets)
            for va, rows in report.unresolved_indirect_targets.items():
                unresolved.setdefault(va, []).extend(rows)
        for _, target in call_edges:
            parsed = parse_address(target)
            if parsed is not None:
                discovered_functions.add(parsed)

        exits = [
            out_states[address] for address in sorted(reachable)
            if not successors[address]
        ]
        exit_state: Dict[str, StridedInterval] = {}
        if exits:
            common = set(exits[0])
            for state in exits[1:]:
                common.intersection_update(state)
            for reg in sorted(common):
                interval = exits[0][reg]
                for state in exits[1:]:
                    interval = interval.join(state[reg])
                exit_state[reg] = interval

        return DatalogVSAReport(
            discovered_functions=sorted(discovered_functions),
            call_edges=sorted(call_edges),
            points_to_facts={reg: sorted(values) for reg, values in sorted(points_to.items()) if values},
            indirect_call_targets={
                va: sorted(values) for va, values in sorted(indirect_targets.items())
            },
            register_value_sets={
                reg: {"stride": value.stride, "lower": value.lower, "upper": value.upper}
                for reg, value in sorted(exit_state.items())
            },
            datalog_iterations=datalog_iterations,
            unresolved_indirect_targets={
                va: rows for va, rows in sorted(unresolved.items())
            },
            cfg_analysis={
                "enabled": True,
                "converged": True,
                "entry_va": hex(entry),
                "reachable_block_count": len(reachable),
                "block_evaluations": evaluations,
                "iteration_budget": budget,
                "loop_block_count": len(loop_nodes),
                "widened_registers": {
                    hex(addr): sorted(values)
                    for addr, values in sorted(widened_registers.items()) if values
                },
                "unknown_successor_count": len(unknown_edges) + len(invalid_edges),
                "invalid_successor_count": len(invalid_edges),
            },
        )

    def sweep_executable_section(self, code_bytes: bytes, base_addr: int = 0x401000) -> List[int]:
        """
        Scan an entire executable code section (.text / __text) for function prologues
        and relative direct call targets (`E8 rel32` on x86/x64, `BL imm26` on ARM64).
        """
        discovered: Set[int] = {base_addr}
        n = len(code_bytes)
        i = 0
        while i < n:
            b = code_bytes[i]
            # x86-64 endbr64: F3 0F 1E FA
            if i + 4 <= n and code_bytes[i:i + 4] == b"\xf3\x0f\x1e\xfa":
                discovered.add(base_addr + i)
                i += 4
                continue
            # x86-64 classic prologue: push rbp; mov rbp, rsp (55 48 89 E5)
            if i + 4 <= n and code_bytes[i:i + 4] == b"\x55\x48\x89\xe5":
                discovered.add(base_addr + i)
                i += 4
                continue
            # Direct relative call: E8 rel32
            if b == 0xE8 and i + 5 <= n:
                rel32 = int.from_bytes(code_bytes[i + 1:i + 5], "little", signed=True)
                target = base_addr + i + 5 + rel32
                if base_addr <= target < base_addr + n:
                    discovered.add(target)
                i += 5
                continue
            i += 1
        return sorted(discovered)
