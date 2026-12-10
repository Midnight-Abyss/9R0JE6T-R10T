"""Conservative CFG stack-pointer/frame-pointer delta analysis for x86/x64."""

from __future__ import annotations

import re
from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple


def _parse_va(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    try:
        return int(str(value).strip(), 0)
    except (TypeError, ValueError):
        try:
            return int(str(value).strip(), 16)
        except (TypeError, ValueError):
            return None


def _operands(text: Any) -> List[str]:
    result = []
    current = []
    depth = 0
    for char in str(text or ""):
        if char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            result.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if current:
        result.append("".join(current).strip())
    return [item for item in result if item]


def _immediate(value: str) -> Optional[int]:
    token = value.strip().lower().lstrip("$")
    try:
        return int(token, 0)
    except ValueError:
        return None


def _register(value: str, arch: str) -> Optional[Tuple[str, bool]]:
    token = value.strip().lower().lstrip("%")
    aliases = {
        "rsp": ("rsp", True), "esp": ("rsp", arch == "x86"),
        "sp": ("rsp", arch == "x86"), "spl": ("rsp", False),
        "rbp": ("rbp", True), "ebp": ("rbp", arch == "x86"),
        "bp": ("rbp", arch == "x86"), "bpl": ("rbp", False),
    }
    return aliases.get(token)


def _stack_expression(value: str, arch: str) -> Optional[Tuple[str, int]]:
    token = value.strip().lower()
    match = re.fullmatch(
        r"(?:byte|word|dword|qword|xmmword)\s+ptr\s*\[\s*"
        r"(rsp|esp|rbp|ebp)\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*\]",
        token,
    )
    if not match:
        return None
    register = _register(match.group(1), arch)
    if register is None or not register[1]:
        return None
    amount = int(match.group(3), 16 if match.group(3) and match.group(3).startswith("0x") else 10) if match.group(3) else 0
    if match.group(2) == "-":
        amount = -amount
    return register[0], amount


def _transfer(
    row: Dict[str, Any],
    state: Tuple[Optional[int], Optional[int]],
    arch: str,
) -> Tuple[Optional[int], Optional[int]]:
    rsp, rbp = state
    word = 8 if arch == "x64" else 4
    mnemonic = str(row.get("mnem") or "").lower()
    aliases = {
        "pushq": "push", "pushl": "push", "pushf": "push", "pushfq": "push",
        "popq": "pop", "popl": "pop", "popf": "pop", "popfq": "pop",
        "movq": "mov", "movl": "mov",
        "subq": "sub", "subl": "sub",
        "addq": "add", "addl": "add",
        "leaq": "lea", "leal": "lea",
        "leaveq": "leave", "retq": "ret", "callq": "call",
    }
    mnemonic = aliases.get(mnemonic, mnemonic)
    operands = _operands(row.get("ops"))
    registers = [_register(item, arch) for item in operands]
    first = registers[0] if registers else None

    if mnemonic == "push":
        return (None if rsp is None else rsp - word, rbp)
    if mnemonic == "pop":
        if first and first[0] == "rsp":
            return None, rbp
        if first and first[0] == "rbp":
            return (None if rsp is None else rsp + word), None
        return (None if rsp is None else rsp + word), rbp
    if mnemonic == "leave":
        return (None if rbp is None else rbp + word), None
    if mnemonic == "enter":
        return None, None
    if mnemonic == "ret":
        extra = _immediate(operands[0]) if operands else 0
        if extra is None or abs(extra) > 0x100000:
            return None, rbp
        return (None if rsp is None else rsp + word + extra), rbp
    if mnemonic in {"retf", "lret", "iret", "iretq", "sysret", "sysretq"}:
        return None, rbp
    if mnemonic in {"call", "callq"}:
        # Under the supported x86 ABIs the callee restores the caller's stack
        # pointer before returning; callee-saved frame pointers are preserved.
        return rsp, rbp

    if mnemonic in {"mov", "movabs"} and len(operands) >= 2 and first:
        destination = first[0]
        source = registers[1]
        source_is_full_width = bool(source and source[1])
        if destination == "rsp":
            if not first[1]:
                return None, rbp
            if source and source[0] == "rbp" and source_is_full_width:
                return rbp, rbp
            if source and source[0] == "rsp" and source_is_full_width:
                return rsp, rbp
            return None, rbp
        if destination == "rbp":
            if not first[1]:
                return rsp, None
            if source and source[0] == "rsp" and source_is_full_width:
                return rsp, rsp
            if source and source[0] == "rbp" and source_is_full_width:
                return rsp, rbp
            return rsp, None
        return rsp, rbp

    if mnemonic in {"add", "sub"} and len(operands) >= 2 and first:
        destination = first[0]
        amount = _immediate(operands[1])
        if destination in {"rsp", "rbp"}:
            if not first[1] or amount is None or abs(amount) > 0x100000:
                return (None, rbp) if destination == "rsp" else (rsp, None)
            delta = amount if mnemonic == "add" else -amount
            if destination == "rsp":
                return (None if rsp is None else rsp + delta), rbp
            return rsp, (None if rbp is None else rbp + delta)
        return rsp, rbp

    if mnemonic == "lea" and len(operands) >= 2 and first and first[0] in {"rsp", "rbp"}:
        if not first[1]:
            return (None, rbp) if first[0] == "rsp" else (rsp, None)
        expression = _stack_expression(operands[1], arch)
        if expression is None:
            return (None, rbp) if first[0] == "rsp" else (rsp, None)
        base, displacement = expression
        base_delta = rsp if base == "rsp" else rbp
        value = None if base_delta is None else base_delta + displacement
        if first[0] == "rsp":
            return value, rbp
        return rsp, value

    if mnemonic in {"inc", "dec"} and first and first[0] in {"rsp", "rbp"}:
        if not first[1]:
            return (None, rbp) if first[0] == "rsp" else (rsp, None)
        delta = 1 if mnemonic == "inc" else -1
        if first[0] == "rsp":
            return (None if rsp is None else rsp + delta), rbp
        return rsp, (None if rbp is None else rbp + delta)

    # Any other explicit write/exchange of a stack register invalidates its
    # delta. Do not try to infer arithmetic or partial-register semantics.
    if mnemonic == "xchg":
        for register in registers:
            if register and register[0] == "rsp":
                rsp = None
            if register and register[0] == "rbp":
                rbp = None
        return rsp, rbp
    if first and first[0] == "rsp":
        return None, rbp
    if first and first[0] == "rbp":
        return rsp, None
    return rsp, rbp


def analyze_cfg_stack_deltas(
    function_analysis: Dict[str, Any],
    *,
    max_iterations: Optional[int] = None,
) -> Dict[str, Any]:
    """Return per-instruction RSP/RBP deltas only when all available CFG paths agree."""
    arch = str(function_analysis.get("arch") or "x64").lower()
    if arch in {"amd64", "x86_64", "x86-64"}:
        arch = "x64"
    elif arch in {"i386", "i686"}:
        arch = "x86"
    if arch not in {"x86", "x64"}:
        return {
            "schema_version": 1, "status": "unsupported", "instruction_states": {},
            "summary": {"converged": True, "known_rsp_instructions": 0},
            "limitations": [f"Stack-delta analysis supports x86/x64 only; {arch} is unsupported."],
        }
    if max_iterations is not None and (
        isinstance(max_iterations, bool) or not isinstance(max_iterations, int) or not 1 <= max_iterations <= 65536
    ):
        raise ValueError("max_iterations must be between 1 and 65536")

    rows = [
        row for row in function_analysis.get("instructions", [])
        if isinstance(row, dict) and _parse_va(row.get("va")) is not None
    ]
    if len(rows) > 50000:
        return {
            "schema_version": 1, "status": "bounded_incomplete", "instruction_states": {},
            "summary": {"converged": False, "known_rsp_instructions": 0},
            "limitations": ["Instruction budget exceeded; stack deltas were discarded."],
        }
    rows.sort(key=lambda row: _parse_va(row.get("va")) or 0)
    row_by_va = {_parse_va(row.get("va")): row for row in rows}
    if len(row_by_va) != len(rows):
        return {
            "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
            "summary": {"converged": False, "known_rsp_instructions": 0},
            "limitations": ["Duplicate instruction addresses prevent reliable stack-delta mapping."],
        }
    raw_blocks = [
        block for block in function_analysis.get("cfg", [])
        if isinstance(block, dict) and _parse_va(block.get("addr")) is not None
    ]
    if len(raw_blocks) > 512:
        return {
            "schema_version": 1, "status": "bounded_incomplete", "instruction_states": {},
            "summary": {"converged": False, "known_rsp_instructions": 0},
            "limitations": ["CFG block budget exceeded; stack deltas were discarded."],
        }
    if not raw_blocks:
        raw_blocks = [{
            "addr": hex(_parse_va(function_analysis.get("va")) or (_parse_va(rows[0].get("va")) if rows else 0)),
            "successors": [],
            "insns": rows,
            "is_entry": True,
        }]

    block_rows: Dict[int, List[Dict[str, Any]]] = {}
    block_meta: Dict[int, Dict[str, Any]] = {}
    for block in raw_blocks:
        start = _parse_va(block.get("addr"))
        if start is None:
            continue
        if start in block_meta:
            return {
                "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
                "summary": {"converged": False, "known_rsp_instructions": 0},
                "limitations": ["Duplicate CFG block addresses prevent reliable stack-delta mapping."],
            }
        block_meta[start] = block
        embedded = block.get("insns")
        members = []
        if isinstance(embedded, list) and embedded:
            for item in embedded:
                va = _parse_va(item.get("va")) if isinstance(item, dict) else _parse_va(item)
                if va is None:
                    return {
                        "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
                        "summary": {"converged": False, "known_rsp_instructions": 0},
                        "limitations": ["An embedded CFG instruction has no valid address; stack deltas were discarded."],
                    }
                if va in row_by_va:
                    members.append(row_by_va[va])
                elif isinstance(item, dict) and item.get("mnem"):
                    members.append(item)
                else:
                    return {
                        "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
                        "summary": {"converged": False, "known_rsp_instructions": 0},
                        "limitations": ["An embedded CFG instruction is missing from the instruction map; stack deltas were discarded."],
                    }
        block_rows[start] = sorted({(_parse_va(row.get("va")) or 0): row for row in members}.values(),
                                   key=lambda row: _parse_va(row.get("va")) or 0)

    ordered_starts = sorted(block_rows)
    for index, start in enumerate(ordered_starts):
        block = block_meta[start]
        embedded = block.get("insns")
        if isinstance(embedded, list) and embedded:
            continue
        next_start = ordered_starts[index + 1] if index + 1 < len(ordered_starts) else None
        block_rows[start] = [
            row for row in rows
            if (_parse_va(row.get("va")) or -1) >= start
            and (next_start is None or (_parse_va(row.get("va")) or -1) < next_start)
        ]

    if not block_rows:
        return {
            "schema_version": 1, "status": "unavailable", "instruction_states": {},
            "summary": {"converged": True, "known_rsp_instructions": 0},
            "limitations": ["No parseable CFG blocks or instructions were recovered."],
        }

    starts = sorted(block_rows)
    start_set = set(starts)
    successors: Dict[int, Set[int]] = {start: set() for start in starts}
    for start, block in block_meta.items():
        for target in block.get("successors", []) or []:
            target_va = _parse_va(target.get("addr") if isinstance(target, dict) else target)
            if target_va is None or target_va not in start_set:
                return {
                    "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
                    "summary": {"converged": False, "known_rsp_instructions": 0},
                    "limitations": ["A CFG successor is malformed or has no recovered block; stack deltas were discarded."],
                }
            successors[start].add(target_va)
    instruction_owners: Dict[int, int] = {}
    for block_start, members in block_rows.items():
        for row in members:
            address = _parse_va(row.get("va"))
            if address is None:
                continue
            owner = instruction_owners.get(address)
            if owner is not None and owner != block_start:
                return {
                    "schema_version": 1, "status": "invalid_cfg", "instruction_states": {},
                    "summary": {"converged": False, "known_rsp_instructions": 0},
                    "limitations": ["An instruction is assigned to multiple CFG blocks; stack deltas were discarded."],
                }
            instruction_owners[address] = block_start
    explicit_entries = [
        start for start, block in block_meta.items()
        if block.get("is_entry") is True or block.get("entry") is True
    ]
    entry_va = _parse_va(function_analysis.get("va") or function_analysis.get("addr"))
    entry = explicit_entries[0] if explicit_entries else (entry_va if entry_va in start_set else starts[0])

    reachable: Set[int] = set()
    queue = deque([entry])
    while queue:
        current = queue.popleft()
        if current in reachable:
            continue
        reachable.add(current)
        queue.extend(sorted(successors[current] - reachable))
    predecessors: Dict[int, Set[int]] = {start: set() for start in reachable}
    for source in reachable:
        for target in successors[source] & reachable:
            predecessors[target].add(source)

    out_states: Dict[int, Tuple[Optional[int], Optional[int]]] = {}
    instruction_states: Dict[str, Dict[str, Any]] = {}
    worklist = deque([entry])
    queued = {entry}
    limit = max_iterations or max(32, len(reachable) * 16)
    iterations = 0

    def merge(states: List[Tuple[Optional[int], Optional[int]]]) -> Tuple[Optional[int], Optional[int]]:
        if not states:
            return None, None
        rsp_values = [item[0] for item in states]
        rbp_values = [item[1] for item in states]
        rsp = rsp_values[0] if all(value == rsp_values[0] for value in rsp_values[1:]) else None
        rbp = rbp_values[0] if all(value == rbp_values[0] for value in rbp_values[1:]) else None
        return rsp, rbp

    while worklist and iterations < limit:
        block_start = worklist.popleft()
        queued.discard(block_start)
        iterations += 1
        pred_states = [out_states[pred] for pred in sorted(predecessors[block_start]) if pred in out_states]
        if block_start == entry:
            pred_states.insert(0, (0, None))
        if block_start != entry and not pred_states:
            continue
        state = merge(pred_states)
        for row in block_rows[block_start]:
            va = _parse_va(row.get("va"))
            if va is not None:
                instruction_states[hex(va)] = {
                    "rsp_delta": state[0],
                    "rbp_delta": state[1],
                    "rsp_known": state[0] is not None,
                    "rbp_known": state[1] is not None,
                    "coordinate": "entry_rsp",
                }
            state = _transfer(row, state, arch)
        if out_states.get(block_start) != state:
            out_states[block_start] = state
            for successor in sorted(successors[block_start] & reachable):
                if successor not in queued:
                    worklist.append(successor)
                    queued.add(successor)

    converged = not worklist
    if not converged:
        instruction_states = {}
    known_rsp = sum(row["rsp_known"] for row in instruction_states.values())
    known_rbp = sum(row["rbp_known"] for row in instruction_states.values())
    return {
        "schema_version": 1,
        "status": "converged" if converged else "non_converged",
        "instruction_states": instruction_states,
        "summary": {
            "converged": converged,
            "reachable_blocks": len(reachable),
            "iterations": iterations,
            "known_rsp_instructions": known_rsp,
            "unknown_rsp_instructions": max(0, len(instruction_states) - known_rsp),
            "known_rbp_instructions": known_rbp,
        },
        "limitations": [
            "Only explicit push/pop, immediate add/sub, simple LEA, MOV, INC/DEC, LEAVE/ENTER, CALL and RET stack effects are modeled.",
            "Dynamic stack allocation, alignment masks, partial stack-register writes, unrecognized writes, and disagreeing CFG predecessors invalidate the affected delta.",
            "CALL is modeled as net-zero stack movement under the supported x86 ABI; custom conventions and stack-switching code are not modeled.",
            "The entry RSP is the coordinate origin; no absolute stack address or runtime stack contents are inferred.",
        ],
    }
