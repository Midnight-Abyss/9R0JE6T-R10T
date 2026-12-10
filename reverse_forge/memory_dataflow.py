"""Conservative, CFG-aware memory reaching-definitions for x86-64.

The analysis models locations whose identity is supported by static operand
and encoding evidence: frame-pointer-relative stack bytes, absolute addresses,
and x86-64 RIP-relative effective addresses with exact instruction VA/length.
Same-basic-block LEA/copy/add/sub chains can preserve stack-frame or global
pointer identity. RSP-relative and other unproven pointer expressions remain
unknown.
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

_SIZE_BYTES = {
    "byte": 1, "word": 2, "dword": 4, "qword": 8,
    "tbyte": 10, "xmmword": 16, "ymmword": 32, "zmmword": 64,
}
_REG_WIDTH = {
    "al": 1, "ah": 1, "bl": 1, "bh": 1, "cl": 1, "ch": 1, "dl": 1, "dh": 1,
    "sil": 1, "dil": 1, "bpl": 1, "spl": 1,
    "ax": 2, "bx": 2, "cx": 2, "dx": 2, "si": 2, "di": 2, "bp": 2, "sp": 2,
    "eax": 4, "ebx": 4, "ecx": 4, "edx": 4, "esi": 4, "edi": 4, "ebp": 4, "esp": 4,
    "rax": 8, "rbx": 8, "rcx": 8, "rdx": 8, "rsi": 8, "rdi": 8, "rbp": 8, "rsp": 8,
}
for _n in range(8, 16):
    _REG_WIDTH.update({f"r{_n}b": 1, f"r{_n}w": 2, f"r{_n}d": 4, f"r{_n}": 8})


def _va(value: Any) -> Optional[int]:
    try:
        raw = str(value).strip().lower()
        return int(raw, 16 if raw.startswith("0x") else 10)
    except (TypeError, ValueError):
        return None


def _hex(value: Optional[int]) -> Optional[str]:
    return hex(value) if value is not None else None


def _split_operands(raw: str) -> List[str]:
    # Intel x86 operands are comma-separated; bracketed memory expressions in
    # this supported subset do not contain commas.
    return [part.strip() for part in str(raw or "").split(",") if part.strip()]


def _reg(value: str) -> Optional[str]:
    value = value.strip().lower().lstrip("%")
    if value in _REG_WIDTH:
        if value.startswith("r") and value[1:-1].isdigit():
            return value[:-1] if value.endswith(("b", "w", "d")) else value
        aliases = {
            "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
            "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
            "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
            "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
            "esi": "rsi", "si": "rsi", "sil": "rsi",
            "edi": "rdi", "di": "rdi", "dil": "rdi",
            "ebp": "rbp", "bp": "rbp", "bpl": "rbp",
            "esp": "rsp", "sp": "rsp", "spl": "rsp",
        }
        return aliases.get(value, value)
    return None


def _operand_width(operand: str) -> Optional[int]:
    match = re.match(r"\s*(byte|word|dword|qword|tbyte|xmmword|ymmword|zmmword)\s+ptr\b", operand, re.I)
    if match:
        return _SIZE_BYTES[match.group(1).lower()]
    token = operand.strip().lower()
    return _REG_WIDTH.get(token)


def _instruction_bytes(row: Dict[str, Any]) -> Optional[bytes]:
    raw = row.get("bytes", row.get("raw_bytes"))
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw) if raw else None
    if isinstance(raw, str):
        compact = re.sub(r"[^0-9a-fA-F]", "", raw)
        if compact and len(compact) % 2 == 0:
            try:
                return bytes.fromhex(compact)
            except ValueError:
                return None
    if isinstance(raw, (list, tuple)):
        try:
            values = [int(str(item), 16) if isinstance(item, str) else int(item) for item in raw]
            if values and all(0 <= item <= 255 for item in values):
                return bytes(values)
        except (TypeError, ValueError):
            return None
    return None


def _has_address_size_override(row: Dict[str, Any]) -> bool:
    raw = _instruction_bytes(row)
    if not raw:
        return False
    legacy_prefixes = {
        0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67
    }
    for byte in raw:
        if byte == 0x67:
            return True
        if byte in legacy_prefixes or 0x40 <= byte <= 0x4F:
            continue
        break
    return False


def _instruction_size(row: Dict[str, Any]) -> Optional[int]:
    explicit = row.get("size", row.get("instruction_size"))
    try:
        size = int(explicit) if explicit is not None else 0
    except (TypeError, ValueError):
        size = 0
    if size > 0:
        return size

    raw = row.get("bytes", row.get("raw_bytes"))
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return len(raw) if len(raw) > 0 else None
    if isinstance(raw, str):
        compact = re.sub(r"[^0-9a-fA-F]", "", raw)
        if compact and len(compact) % 2 == 0:
            return len(compact) // 2
    return None


def _memory_location(
    operand: str,
    pointer_facts: Dict[str, Tuple[str, int]],
    instruction: Optional[Dict[str, Any]] = None,
    arch: str = "x64",
    stack_delta: Optional[Dict[str, Any]] = None,
    stack_delta_analysis_enabled: bool = False,
) -> Dict[str, Any]:
    text = operand.strip().lower()
    size_match = re.match(r"^\s*(byte|word|dword|qword|tbyte|xmmword|ymmword|zmmword)\s+ptr\s+", text)
    declared_width = _SIZE_BYTES[size_match.group(1)] if size_match else None
    body = text[size_match.end():].strip() if size_match else text
    if not body.startswith("["):
        symbol_memory = re.fullmatch(
            r"[a-z_.$@][a-z0-9_.$@+-]*\s+(\[.*\])",
            body,
        )
        if symbol_memory:
            body = symbol_memory.group(1)
    match = re.fullmatch(r"(?:[a-z]{2,3}:)?\s*\[(.*)\]", body)
    if not match:
        return {"known": False, "kind": "not_memory", "width": declared_width}
    expression = match.group(1).replace(" ", "")
    if not expression or any(token in expression for token in ("*", ",", ":", "?")):
        return {"known": False, "kind": "unknown_pointer", "width": declared_width}

    # Absolute address: [0x401000] or [4198400].
    if re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", expression):
        address = int(expression, 16 if expression.startswith("0x") else 10)
        return {"known": True, "kind": "global_absolute", "region": "global",
                "offset": address, "width": declared_width, "expression": expression}

    # Parse one base register plus an optional constant displacement.
    base_match = re.match(r"^([a-z][a-z0-9]*)(.*)$", expression)
    if not base_match:
        return {"known": False, "kind": "unknown_pointer", "width": declared_width}
    base, tail = base_match.group(1), base_match.group(2)
    displacement = 0
    if tail:
        disp_match = re.fullmatch(r"([+-])(0x[0-9a-f]+|[0-9]+)", tail)
        if not disp_match:
            return {"known": False, "kind": "unknown_pointer", "width": declared_width,
                    "expression": expression}
        magnitude = int(disp_match.group(2), 16 if disp_match.group(2).startswith("0x") else 10)
        displacement = magnitude if disp_match.group(1) == "+" else -magnitude

    # x86-64 RIP-relative effective addresses are the address of the next
    # instruction plus the signed displacement. Fail closed without the exact
    # instruction VA and encoded length; never infer length from the mnemonic.
    if base == "rip":
        row = instruction or {}
        instruction_va = _va(row.get("va"))
        instruction_size = _instruction_size(row)
        if str(arch or "").lower() in {"x64", "amd64", "x86_64", "x86-64"} and (
            instruction_va is not None and instruction_size is not None
        ):
            address = (instruction_va + instruction_size + displacement) & 0xFFFFFFFFFFFFFFFF
            return {
                "known": True, "kind": "global_rip_relative", "region": "global",
                "offset": address, "width": declared_width, "expression": expression,
                "instruction_va": _hex(instruction_va), "instruction_size": instruction_size,
                "displacement": displacement,
            }
        return {"known": False, "kind": "global_candidate", "width": declared_width,
                "expression": expression, "reason": "rip_relative_instruction_size_unavailable"}

    if base in {"rsp", "esp"}:
        normalized_arch = str(arch or "x64").lower()
        is_x64 = normalized_arch in {"x64", "amd64", "x86_64", "x86-64"}
        is_x86 = normalized_arch in {"x86", "i386"}
        expected_base = "rsp" if is_x64 else "esp" if is_x86 else None
        rsp_delta = stack_delta.get("rsp_delta") if isinstance(stack_delta, dict) else None
        rbp_delta = stack_delta.get("rbp_delta") if isinstance(stack_delta, dict) else None
        if (
            base == expected_base
            and isinstance(rsp_delta, int)
            and not isinstance(rsp_delta, bool)
            and (not stack_delta_analysis_enabled or bool(stack_delta.get("rsp_known", True)))
        ):
            if isinstance(rbp_delta, int) and not isinstance(rbp_delta, bool):
                offset = rsp_delta - rbp_delta + displacement
                frame_base = "rbp"
            else:
                offset = rsp_delta + displacement
                frame_base = "entry_rsp"
            return {
                "known": True,
                "kind": "stack_frame",
                "region": "stack_frame",
                "offset": offset,
                "width": declared_width,
                "expression": expression,
                "addressing_register": base,
                "stack_base": frame_base,
                "stack_delta": {
                    "rsp_delta": rsp_delta,
                    "rbp_delta": rbp_delta if isinstance(rbp_delta, int) else None,
                    "displacement": displacement,
                },
            }
        return {
            "known": False,
            "kind": "stack_pointer_unstable",
            "width": declared_width,
            "expression": expression,
            "reason": "rsp_delta_unavailable_or_conflicting",
        }

    if base == "eip":
        row = instruction or {}
        instruction_va = _va(row.get("va"))
        instruction_size = _instruction_size(row)
        normalized_arch = str(arch or "").lower()
        if (
            normalized_arch in {"x64", "amd64", "x86_64", "x86-64"}
            and _has_address_size_override(row)
            and instruction_va is not None
            and instruction_size is not None
        ):
            # In long mode the 67h prefix truncates and zero-extends the
            # otherwise RIP-relative effective address to 32 bits.
            address = (instruction_va + instruction_size + displacement) & 0xFFFFFFFF
            return {
                "known": True,
                "kind": "global_eip_relative",
                "region": "global",
                "offset": address,
                "width": declared_width,
                "expression": expression,
                "addressing_register": "eip",
                "address_size": 32,
                "instruction_va": _hex(instruction_va),
                "instruction_size": instruction_size,
                "displacement": displacement,
            }
        return {
            "known": False,
            "kind": "global_candidate",
            "width": declared_width,
            "expression": expression,
            "reason": "eip_relative_requires_x64_67_prefix_and_exact_instruction_length",
        }

    if base in {"rbp", "ebp"}:
        return {"known": True, "kind": "stack_frame", "region": "stack_frame",
                "offset": displacement, "width": declared_width, "expression": expression}
    pointer = pointer_facts.get(base)
    if pointer and pointer[0] in {"stack_frame", "global"}:
        region = pointer[0]
        return {"known": True, "kind": "stack_frame" if region == "stack_frame" else "global_pointer",
                "region": region, "offset": pointer[1] + displacement, "width": declared_width,
                "expression": expression, "derived_from": base}
    return {"known": False, "kind": "unknown_pointer", "width": declared_width,
            "expression": expression}


def _memory_effects(
    row: Dict[str, Any],
    pointer_facts: Dict[str, Tuple[str, int]],
    stack_deltas_by_va: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    mnemonic = str(row.get("mnem") or "").lower()
    instruction_va = _va(row.get("va"))
    stack_delta = (
        stack_deltas_by_va.get(_hex(instruction_va))
        if stack_deltas_by_va is not None and instruction_va is not None
        else None
    )
    stack_delta_enabled = stack_deltas_by_va is not None
    operands = _split_operands(str(row.get("ops") or ""))
    if not operands or mnemonic in {"lea", "nop"}:
        return []
    effects: List[Dict[str, Any]] = []
    if mnemonic in {"call", "callq", "jmp", "jmpq"} and operands:
        location = _memory_location(
            operands[0], pointer_facts, row, str(row.get("arch") or "x64"),
            stack_delta, stack_delta_enabled
        )
        if location["kind"] != "not_memory":
            pointer_width = 8 if str(row.get("arch") or "x64").lower() in {
                "x64", "amd64", "x86_64", "x86-64"
            } else 4
            effects.append({
                **location,
                "access": "read",
                "width": location.get("width") or pointer_width,
            })
        return effects
    move_ops = {"mov", "movabs", "movzx", "movsx", "movsxd"}
    read_modify_write = {"add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not", "shl", "shr", "sar", "rol", "ror"}
    if mnemonic in move_ops and len(operands) >= 2:
        destination, source = operands[0], operands[1]
        dest_loc = _memory_location(destination, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
        src_loc = _memory_location(source, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
        if dest_loc["kind"] != "not_memory":
            width = dest_loc.get("width") or _operand_width(source)
            effects.append({**dest_loc, "access": "write", "width": width})
        if src_loc["kind"] != "not_memory":
            width = src_loc.get("width") or _operand_width(destination)
            effects.append({**src_loc, "access": "read", "width": width})
        return effects
    if mnemonic in read_modify_write and operands:
        destination = operands[0]
        dest_loc = _memory_location(destination, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
        if dest_loc["kind"] != "not_memory":
            width = dest_loc.get("width") or ( _operand_width(operands[1]) if len(operands) > 1 else None )
            effects.append({**dest_loc, "access": "read", "width": width})
            effects.append({**dest_loc, "access": "write", "width": width})
        for source in operands[1:]:
            src_loc = _memory_location(source, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
            if src_loc["kind"] != "not_memory":
                effects.append({**src_loc, "access": "read", "width": src_loc.get("width") or _operand_width(destination)})
        return effects
    if mnemonic in {"cmp", "test", "bt"}:
        for operand in operands:
            location = _memory_location(operand, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
            if location["kind"] != "not_memory":
                effects.append({**location, "access": "read",
                                "width": location.get("width") or next((_operand_width(x) for x in operands if _operand_width(x)), None)})
    elif mnemonic == "xchg":
        for operand in operands:
            location = _memory_location(operand, pointer_facts, row, str(row.get("arch") or "x64"), stack_delta, stack_delta_enabled)
            if location["kind"] != "not_memory":
                width = location.get("width") or next((_operand_width(x) for x in operands if _operand_width(x)), None)
                effects.extend([{**location, "access": "read", "width": width},
                                {**location, "access": "write", "width": width}])
    return effects


def _update_pointer_facts(
    row: Dict[str, Any],
    facts: Dict[str, Tuple[str, int]],
    stack_deltas_by_va: Optional[Dict[str, Dict[str, Any]]] = None,
) -> None:
    mnemonic = str(row.get("mnem") or "").lower()
    instruction_va = _va(row.get("va"))
    stack_delta = (
        stack_deltas_by_va.get(_hex(instruction_va))
        if stack_deltas_by_va is not None and instruction_va is not None
        else None
    )
    stack_delta_enabled = stack_deltas_by_va is not None
    operands = _split_operands(str(row.get("ops") or ""))
    if not operands:
        return
    destination = _reg(operands[0])
    if mnemonic == "lea" and len(operands) >= 2 and destination:
        location = _memory_location(
            operands[1], facts, row, str(row.get("arch") or "x64"),
            stack_delta, stack_delta_enabled
        )
        destination_width = _REG_WIDTH.get(operands[0].strip().lower().lstrip("%"))
        if (
            location.get("known")
            and location.get("region") in {"stack_frame", "global"}
            and destination_width == 8
        ):
            facts[destination] = (str(location["region"]), int(location["offset"]))
        else:
            facts.pop(destination, None)
        return
    if mnemonic in {"mov", "movabs"} and len(operands) >= 2 and destination:
        source = _reg(operands[1])
        destination_width = _REG_WIDTH.get(operands[0].strip().lower().lstrip("%"))
        source_width = _REG_WIDTH.get(operands[1].strip().lower().lstrip("%"))
        if source and source in facts and destination_width == 8 and source_width == 8:
            facts[destination] = facts[source]
        else:
            facts.pop(destination, None)
        return
    if mnemonic in {"add", "sub"} and len(operands) >= 2 and destination:
        current = facts.get(destination)
        immediate = operands[1].strip().lower()
        destination_width = _REG_WIDTH.get(operands[0].strip().lower().lstrip("%"))
        if current and destination_width == 8 and re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", immediate):
            amount = int(immediate, 16 if immediate.startswith("0x") else 10)
            facts[destination] = (current[0], current[1] + (amount if mnemonic == "add" else -amount))
        else:
            facts.pop(destination, None)
        return
    if destination:
        facts.pop(destination, None)
    if mnemonic in {"call", "callq"}:
        # Without a validated ABI/callee summary, do not carry pointer facts
        # across a call boundary.
        facts.clear()


def _merge_pointer_facts(states: List[Dict[str, Tuple[str, int]]]) -> Dict[str, Tuple[str, int]]:
    """Retain only register aliases identical on every available predecessor."""
    if not states:
        return {}
    merged = dict(states[0])
    for register, location in list(merged.items()):
        if any(state.get(register) != location for state in states[1:]):
            merged.pop(register, None)
    return merged


def _merge_may(states: List[Dict[Tuple[str, int], Set[str]]]) -> Dict[Tuple[str, int], Set[str]]:
    result: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
    for state in states:
        for key, values in state.items():
            result[key].update(values)
    return {key: value for key, value in result.items() if value}


def _merge_must(states: List[Dict[Tuple[str, int], Set[str]]], universe: Dict[Tuple[str, int], Set[str]]) -> Dict[Tuple[str, int], Set[str]]:
    if not states:
        return {}
    result = {}
    for key in universe:
        common = set(states[0].get(key, set()))
        for state in states[1:]:
            common.intersection_update(state.get(key, set()))
        if common:
            result[key] = common
    return result


def analyze_memory_dataflow(
    function_analysis: Dict[str, Any],
    max_iterations: Optional[int] = None,
    cancel_check: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Compute bounded CFG-aware byte-level memory reaching definitions.

    Stable identities cover x86/x64 frame-pointer-relative and absolute
    references plus x64 RIP-relative addresses whose exact instruction encoding
    supplies the next-instruction address. Unknown stores conservatively may-clobber all
    known locations; they never create must-reaching claims.
    """
    if cancel_check is not None and not callable(cancel_check):
        raise ValueError("cancel_check must be callable")

    def checkpoint() -> None:
        if cancel_check is not None:
            cancel_check()

    checkpoint()
    arch = str(function_analysis.get("arch") or "x64").lower()
    stack_delta_analysis = function_analysis.get("stack_delta_analysis")
    stack_deltas_by_va = function_analysis.get("stack_deltas_by_va")
    if not isinstance(stack_delta_analysis, dict) or not isinstance(stack_deltas_by_va, dict):
        from reverse_forge.stack_delta_analysis import analyze_cfg_stack_deltas

        stack_delta_analysis = analyze_cfg_stack_deltas(function_analysis)
        stack_deltas_by_va = stack_delta_analysis.get("instruction_states", {})
    if not isinstance(stack_deltas_by_va, dict):
        stack_deltas_by_va = {}
    if arch not in {"x86", "i386", "x64", "amd64"}:
        return {
            "schema_version": 1, "analysis_mode": "static_evidence_only",
            "summary": {"access_count": 0, "memory_definitions": 0, "resolved_loads": 0,
                        "must_reaching_loads": 0, "ambiguous_loads": 0, "unknown_accesses": 0,
                        "alias_pairs": 0, "converged": True, "iterations": 0},
            "accesses": [], "definitions": [], "aliases": [], "layout_candidates": [],
            "limitations": [f"Memory dataflow currently supports x86/x64; {arch} is not analyzed."],
        }

    rows = [
        {**row, "arch": str(row.get("arch") or arch)}
        for row in function_analysis.get("instructions", [])
        if isinstance(row, dict)
    ]
    rows = sorted(rows, key=lambda row: _va(row.get("va")) if _va(row.get("va")) is not None else -1)
    row_by_va = {_va(row.get("va")): row for row in rows if _va(row.get("va")) is not None}
    raw_blocks = [item for item in function_analysis.get("cfg", []) if isinstance(item, dict)]
    if not raw_blocks:
        raw_blocks = [{"addr": rows[0].get("va") if rows else "0x0", "successors": [], "insns": rows}]

    blocks: Dict[str, List[Dict[str, Any]]] = {}
    block_starts: List[Tuple[int, str]] = []
    for index, block in enumerate(raw_blocks):
        start = _va(block.get("addr"))
        key = _hex(start) if start is not None else f"block_{index}"
        block_starts.append((start if start is not None else -1, key))
        embedded = block.get("insns")
        embedded_rows = []
        if isinstance(embedded, list):
            for item in embedded:
                address = _va(item.get("va")) if isinstance(item, dict) else _va(item)
                if address in row_by_va:
                    embedded_rows.append(row_by_va[address])
        blocks[key] = sorted(embedded_rows, key=lambda row: _va(row.get("va")) or 0)

    # When CFG records contain only block starts, assign instructions by the
    # half-open address interval ending at the next block start.
    ordered_starts = sorted(block_starts)
    for index, (start, key) in enumerate(ordered_starts):
        if blocks[key]:
            continue
        next_start = ordered_starts[index + 1][0] if index + 1 < len(ordered_starts) else None
        blocks[key] = [
            row for row in rows
            if _va(row.get("va")) is not None and start >= 0 and _va(row.get("va")) >= start
            and (next_start is None or _va(row.get("va")) < next_start)
        ]

    start_to_key = {_va(block.get("addr")): key for (block, (_, key)) in zip(raw_blocks, block_starts)
                    if _va(block.get("addr")) is not None}
    successors: Dict[str, Set[str]] = {key: set() for key in blocks}
    for block, (_, key) in zip(raw_blocks, block_starts):
        for successor in block.get("successors", []) or []:
            parsed = _va(successor.get("addr") if isinstance(successor, dict) else successor)
            target = start_to_key.get(parsed)
            if target is not None:
                successors[key].add(target)
    entry_address = _va(function_analysis.get("va") or function_analysis.get("addr"))
    entry = start_to_key.get(entry_address) if ordered_starts and entry_address is not None else None
    if entry is None:
        entry = ordered_starts[0][1] if ordered_starts else next(iter(blocks))
    predecessors: Dict[str, Set[str]] = {key: set() for key in blocks}
    for source, targets in successors.items():
        for target in targets:
            predecessors[target].add(source)

    reachable: Set[str] = set()
    queue = deque([entry])
    while queue:
        checkpoint()
        current = queue.popleft()
        if current in reachable:
            continue
        reachable.add(current)
        queue.extend(sorted(successors[current] - reachable))

    # Compute must-alias pointer facts across the CFG before collecting any
    # memory effects. A fact survives a join only when every incoming path
    # carries exactly the same (region, offset) for that full-width register.
    # Nodes are initially processed when at least one predecessor has an
    # available output; loop back-edges are incorporated when their outputs
    # become available, avoiding the "empty back-edge kills everything"
    # initialization error common in must analyses.
    pointer_in: Dict[str, Dict[str, Tuple[str, int]]] = {}
    pointer_out: Dict[str, Dict[str, Tuple[str, int]]] = {}
    pointer_queue = deque([entry])
    pointer_queued = {entry}
    pointer_limit = max_iterations or max(32, len(reachable) * 16)
    pointer_iterations = 0

    def pointer_transfer(
        block_id: str, incoming: Dict[str, Tuple[str, int]]
    ) -> Dict[str, Tuple[str, int]]:
        facts = dict(incoming)
        for instruction in blocks[block_id]:
            checkpoint()
            _update_pointer_facts(instruction, facts)
        return facts

    while pointer_queue and pointer_iterations < pointer_limit:
        checkpoint()
        block_id = pointer_queue.popleft()
        pointer_queued.discard(block_id)
        pointer_iterations += 1
        predecessor_states = [
            pointer_out[pred]
            for pred in sorted(predecessors[block_id] & reachable)
            if pred in pointer_out
        ]
        if block_id == entry:
            predecessor_states.insert(0, {})
        if block_id != entry and not predecessor_states:
            continue

        incoming = _merge_pointer_facts(predecessor_states)
        outgoing = pointer_transfer(block_id, incoming)
        output_changed = pointer_out.get(block_id) != outgoing
        pointer_in[block_id] = incoming
        pointer_out[block_id] = outgoing
        if output_changed:
            for successor in sorted(successors[block_id] & reachable):
                if successor not in pointer_queued:
                    pointer_queue.append(successor)
                    pointer_queued.add(successor)

    pointer_converged = not pointer_queue
    if not pointer_converged:
        # Fail closed: incomplete pointer states must not be used to create
        # stable memory identities or must-reaching claims.
        pointer_in = {block_id: {} for block_id in reachable}
    else:
        pointer_in = {block_id: pointer_in.get(block_id, {}) for block_id in reachable}

    # First pass: identify stable accesses and the byte universe.
    known_bytes: Set[Tuple[str, int]] = set()
    for block_id in sorted(reachable):
        checkpoint()
        pointer_facts: Dict[str, Tuple[str, int]] = dict(pointer_in[block_id])
        for row in blocks[block_id]:
            checkpoint()
            address = _va(row.get("va"))
            site = _hex(address) or str(row.get("va") or "unknown")
            effects = _memory_effects(row, pointer_facts, stack_deltas_by_va)
            for effect in effects:
                width = effect.get("width")
                if effect.get("known") and isinstance(width, int) and 0 < width <= 64:
                    known_bytes.update((str(effect["region"]), int(effect["offset"]) + index) for index in range(width))
            _update_pointer_facts(row, pointer_facts, stack_deltas_by_va)

    # Stable definition IDs are instruction-site based; multiple writes from a
    # single instruction share a definition ID.
    definition_rows: Dict[str, Dict[str, Any]] = {}
    for block_id in sorted(reachable):
        checkpoint()
        pointer_facts = dict(pointer_in[block_id])
        for row in blocks[block_id]:
            checkpoint()
            address = _va(row.get("va"))
            site = _hex(address) or str(row.get("va") or "unknown")
            for effect in _memory_effects(row, pointer_facts, stack_deltas_by_va):
                if effect.get("access") == "write":
                    definition_id = f"{function_analysis.get('name', 'function')}:{site}"
                    definition_rows[definition_id] = {
                        "id": definition_id, "site_va": site, "mnemonic": str(row.get("mnem") or "").lower(),
                        "region_kind": effect.get("kind"), "offset": effect.get("offset"),
                        "width_bytes": effect.get("width"),
                        "location_status": "resolved" if effect.get("known") and isinstance(effect.get("width"), int) else "unknown",
                    }
            _update_pointer_facts(row, pointer_facts, stack_deltas_by_va)

    universe: Dict[Tuple[str, int], Set[str]] = {key: set() for key in known_bytes}
    for block_id in sorted(reachable):
        checkpoint()
        pointer_facts = dict(pointer_in[block_id])
        for row in blocks[block_id]:
            checkpoint()
            address = _va(row.get("va"))
            site = _hex(address) or str(row.get("va") or "unknown")
            for effect in _memory_effects(row, pointer_facts, stack_deltas_by_va):
                width = effect.get("width")
                if effect.get("access") == "write" and effect.get("known") and isinstance(width, int) and 0 < width <= 64:
                    definition_id = f"{function_analysis.get('name', 'function')}:{site}"
                    for index in range(width):
                        universe[(str(effect["region"]), int(effect["offset"]) + index)].add(definition_id)
            _update_pointer_facts(row, pointer_facts, stack_deltas_by_va)

    def transfer(block_id: str, incoming: Dict[Tuple[str, int], Set[str]], mode: str) -> Dict[Tuple[str, int], Set[str]]:
        state = {key: set(values) for key, values in incoming.items()}
        pointer_facts: Dict[str, Tuple[str, int]] = dict(pointer_in[block_id])
        for row in blocks[block_id]:
            checkpoint()
            address = _va(row.get("va"))
            site = _hex(address) or str(row.get("va") or "unknown")
            for effect in _memory_effects(row, pointer_facts, stack_deltas_by_va):
                if effect.get("access") != "write":
                    continue
                definition_id = f"{function_analysis.get('name', 'function')}:{site}"
                width = effect.get("width")
                if effect.get("known") and isinstance(width, int) and 0 < width <= 64:
                    for index in range(width):
                        key = (str(effect["region"]), int(effect["offset"]) + index)
                        state[key] = {definition_id}
                else:
                    # Unknown writes may alias any known byte. They are added to
                    # may states but clear all must states.
                    for key in list(universe):
                        if mode == "may":
                            state.setdefault(key, set()).add(definition_id)
                        else:
                            state.pop(key, None)
            _update_pointer_facts(row, pointer_facts, stack_deltas_by_va)
        return state

    may_in = {key: {} for key in reachable}
    may_out = {key: {} for key in reachable}
    must_in = {key: ({} if key == entry else {loc: set(defs) for loc, defs in universe.items() if defs})
               for key in reachable}
    must_out = {key: {loc: set(defs) for loc, defs in universe.items() if defs} for key in reachable}
    limit = max_iterations or max(16, len(reachable) * max(8, len(definition_rows) + 1))
    changed = True
    iterations = 0
    order = sorted(reachable, key=lambda value: _va(value) if _va(value) is not None else 0)
    while changed and iterations < limit:
        checkpoint()
        changed = False
        iterations += 1
        for block_id in order:
            checkpoint()
            preds = sorted(predecessors[block_id] & reachable)
            incoming = _merge_may(([{}] if block_id == entry else []) + [may_out[p] for p in preds])
            outgoing = transfer(block_id, incoming, "may")
            if incoming != may_in[block_id] or outgoing != may_out[block_id]:
                may_in[block_id], may_out[block_id] = incoming, outgoing
                changed = True

    must_changed = True
    must_iterations = 0
    while must_changed and must_iterations < limit:
        checkpoint()
        must_changed = False
        must_iterations += 1
        for block_id in order:
            preds = sorted(predecessors[block_id] & reachable)
            incoming = _merge_must(([{}] if block_id == entry else []) + [must_out[p] for p in preds], universe)
            outgoing = transfer(block_id, incoming, "must")
            if incoming != must_in[block_id] or outgoing != must_out[block_id]:
                must_in[block_id], must_out[block_id] = incoming, outgoing
                must_changed = True

    accesses: List[Dict[str, Any]] = []
    layout: Dict[int, Dict[str, Any]] = defaultdict(lambda: {"offset": 0, "widths": set(), "access_count": 0, "read_count": 0, "write_count": 0})
    for block_id in order:
        checkpoint()
        may_state = {key: set(values) for key, values in may_in[block_id].items()}
        must_state = {key: set(values) for key, values in must_in[block_id].items()}
        pointer_facts = dict(pointer_in[block_id])
        for row in blocks[block_id]:
            address = _va(row.get("va"))
            site = _hex(address) or str(row.get("va") or "unknown")
            effects = _memory_effects(row, pointer_facts, stack_deltas_by_va)
            for index, effect in enumerate(effects):
                width = effect.get("width")
                resolved_width = isinstance(width, int) and 0 < width <= 64
                known = bool(effect.get("known")) and resolved_width
                access = {
                    "id": f"{function_analysis.get('name', 'function')}:{site}:{effect.get('access')}:{index}",
                    "site_va": site, "mnemonic": str(row.get("mnem") or "").lower(),
                    "access": effect.get("access"), "location_kind": effect.get("kind"),
                    "region": effect.get("region") if effect.get("known") else None,
                    "offset": effect.get("offset") if effect.get("known") else None,
                    "width_bytes": width, "resolution": "resolved" if known else "unknown",
                    "addressing_register": effect.get("addressing_register"),
                    "address_size": effect.get("address_size"),
                    "effective_address": _hex(effect.get("offset")) if effect.get("addressing_register") == "eip" else None,
                    "stack_base": effect.get("stack_base"),
                    "stack_delta": effect.get("stack_delta"),
                    "reaching_definitions": [], "must_reaching_definition": None,
                    "reaching_status": "not_applicable",
                    "relocation_references": list(row.get("relocations", []) or []),
                }
                if known:
                    byte_keys = [(str(effect["region"]), int(effect["offset"]) + offset) for offset in range(width)]
                    may_defs = set().union(*(may_state.get(key, set()) for key in byte_keys))
                    must_per_byte = [must_state.get(key, set()) for key in byte_keys]
                    must_defs = set.intersection(*must_per_byte) if must_per_byte else set()
                    access["reaching_definitions"] = sorted(may_defs)
                    if effect.get("access") == "read":
                        if not may_defs:
                            status = "no_reaching_definition"
                        elif any(not may_state.get(key) for key in byte_keys):
                            status = "partially_defined"
                        elif len(must_defs) == 1 and all(must_state.get(key) == must_defs for key in byte_keys):
                            status = "must_reach"
                            access["must_reaching_definition"] = next(iter(must_defs))
                        else:
                            status = "ambiguous_may_reach"
                        access["reaching_status"] = status
                    else:
                        access["reaching_status"] = "memory_definition"
                    if effect.get("kind") == "stack_frame":
                        item = layout[int(effect["offset"])]
                        item["offset"] = int(effect["offset"])
                        item["widths"].add(width)
                        item["access_count"] += 1
                        item["read_count"] += effect.get("access") == "read"
                        item["write_count"] += effect.get("access") == "write"
                else:
                    access["reaching_status"] = "unknown_location_or_width"
                accesses.append(access)
                if effect.get("access") == "write":
                    if known:
                        definition_id = f"{function_analysis.get('name', 'function')}:{site}"
                        for key in [(str(effect["region"]), int(effect["offset"]) + offset) for offset in range(width)]:
                            may_state[key] = {definition_id}
                            must_state[key] = {definition_id}
                    else:
                        for key in list(universe):
                            may_state.setdefault(key, set()).add(f"{function_analysis.get('name', 'function')}:{site}")
                            must_state.pop(key, None)
            _update_pointer_facts(row, pointer_facts, stack_deltas_by_va)

    got_metadata = function_analysis.get("got_slot_metadata")
    got_metadata = got_metadata if isinstance(got_metadata, dict) else {}
    got_slots = got_metadata.get("slots") if isinstance(got_metadata.get("slots"), dict) else {}
    got_slot_by_va = {}
    for slot_key, slot_row in got_slots.items():
        if not isinstance(slot_row, dict):
            continue
        try:
            slot_va = int(str(slot_key), 0)
        except ValueError:
            continue
        got_slot_by_va[slot_va] = slot_row
    for access in accesses:
        if access.get("region") != "global" or not isinstance(access.get("offset"), int):
            continue
        slot = got_slot_by_va.get(int(access["offset"]))
        if slot is None:
            continue
        matching_references = [
            reference for reference in access.get("relocation_references", [])
            if isinstance(reference, dict)
            and any(
                str(candidate.get("slot_va", "")).lower() == str(slot.get("slot_va", "")).lower()
                for candidate in reference.get("slot_candidates", [])
                if isinstance(candidate, dict)
            )
        ]
        access.update({
            "memory_object": "got_slot",
            "instruction_relocation": matching_references[0] if matching_references else None,
            "instruction_relocation_slot_correlation": (
                "effective_address_matches_symbol_slot_candidate"
                if matching_references else "no_correlated_instruction_relocation"
            ),
            "got_slot_va": slot.get("slot_va"),
            "got_slot_kind": slot.get("slot_kind"),
            "symbol": slot.get("symbol"),
            "relocation_type": slot.get("relocation_type"),
            "relocation_name": slot.get("relocation_name"),
            "relocation_section": slot.get("relocation_section"),
            "slot_section": slot.get("slot_section"),
            "binding_model": slot.get("binding_model"),
            "runtime_resolution": slot.get("runtime_resolution"),
            "runtime_value_resolved": False,
            "gnu_relro_covered": slot.get("gnu_relro_covered"),
            "binding_policy": slot.get("binding_policy"),
            "bind_now": slot.get("bind_now"),
            "lazy_binding_possible": slot.get("lazy_binding_possible"),
            "runtime_mutability": slot.get("runtime_mutability"),
            "mutation_model": slot.get("mutation_model"),
            "identity_confidence": slot.get("identity_confidence"),
        })

    # Pairwise alias facts are emitted only for resolved locations.
    resolved_accesses = [item for item in accesses if item["resolution"] == "resolved"]
    aliases = []
    for index, left in enumerate(resolved_accesses):
        for right in resolved_accesses[index + 1:]:
            if left["region"] != right["region"]:
                continue
            l0, l1 = int(left["offset"]), int(left["offset"]) + int(left["width_bytes"])
            r0, r1 = int(right["offset"]), int(right["offset"]) + int(right["width_bytes"])
            if max(l0, r0) >= min(l1, r1):
                continue
            exact = l0 == r0 and l1 == r1
            aliases.append({
                "left_access": left["id"], "right_access": right["id"],
                "relation": "must_alias" if exact else "may_alias",
                "overlap_bytes": min(l1, r1) - max(l0, r0),
                "evidence": "same abstract memory region with equal range" if exact else "same abstract memory region with partial byte-range overlap",
            })
            if len(aliases) >= 2000:
                break
        if len(aliases) >= 2000:
            break

    layout_candidates = [
        {"region": "stack_frame", "offset": offset, "observed_widths": sorted(item["widths"]),
         "access_count": item["access_count"], "read_count": item["read_count"],
         "write_count": item["write_count"], "type_inference": "not_asserted"}
        for offset, item in sorted(layout.items())
    ]
    loads = [item for item in accesses if item["access"] == "read"]
    summary = {
        "access_count": len(accesses), "memory_definitions": len(definition_rows),
        "resolved_loads": sum(item["resolution"] == "resolved" for item in loads),
        "must_reaching_loads": sum(item["reaching_status"] == "must_reach" for item in loads),
        "ambiguous_loads": sum(item["reaching_status"] in {"ambiguous_may_reach", "partially_defined"} for item in loads),
        "unknown_accesses": sum(item["resolution"] != "resolved" for item in accesses),
        "alias_pairs": len(aliases), "layout_candidates": len(layout_candidates),
        "rsp_relative_resolved_accesses": sum(
            item.get("addressing_register") in {"rsp", "esp"} and item.get("resolution") == "resolved"
            for item in accesses
        ),
        "rsp_relative_unknown_accesses": sum(
            item.get("location_kind") == "stack_pointer_unstable"
            for item in accesses
        ),
        "eip_relative_resolved_accesses": sum(
            item.get("addressing_register") == "eip" and item.get("resolution") == "resolved"
            for item in accesses
        ),
        "eip_relative_unknown_accesses": sum(
            item.get("location_kind") == "global_candidate"
            and "eip" in str(item.get("expression", "")).lower()
            for item in accesses
        ),
        "stack_delta_status": stack_delta_analysis.get("status", "unavailable"),
        "stack_delta_known_rsp_instructions": stack_delta_analysis.get("summary", {}).get("known_rsp_instructions", 0),
        "got_slot_accesses": sum(item.get("memory_object") == "got_slot" for item in accesses),
        "got_plt_slot_accesses": sum(
            item.get("memory_object") == "got_slot" and item.get("got_slot_kind") == "plt"
            for item in accesses
        ),
        "got_external_symbol_accesses": sum(
            item.get("memory_object") == "got_slot" and item.get("binding_model") == "external_dynamic_symbol"
            for item in accesses
        ),
        "got_relro_covered_accesses": sum(
            item.get("memory_object") == "got_slot" and item.get("gnu_relro_covered") is True
            for item in accesses
        ),
        "got_eager_binding_accesses": sum(
            item.get("memory_object") == "got_slot" and item.get("binding_policy") == "eager"
            for item in accesses
        ),
        "got_lazy_binding_possible_accesses": sum(
            item.get("memory_object") == "got_slot" and item.get("lazy_binding_possible") is True
            for item in accesses
        ),
        "reachable_blocks": len(reachable), "converged": not changed and not must_changed and pointer_converged,
        "pointer_facts_converged": pointer_converged,
        "pointer_facts_iterations": pointer_iterations,
        "iterations": iterations + must_iterations,
    }
    limitations = [
        "Only x86/x64 explicit memory operands are modeled; implicit memory effects and other architectures are not analyzed.",
        "Stable locations cover RBP/EBP frame-relative, absolute, x64 RIP-relative references with exact instruction VA/encoded length, and RSP/ESP-relative references with converged CFG stack deltas; EIP-relative references remain unresolved.",
        "Must-alias LEA/copy/add/sub-derived stack/global pointer facts are propagated across CFG joins only when every predecessor agrees exactly; facts are invalidated at calls and are not treated as path-feasible.",
        "Unknown or width-ambiguous stores conservatively may-clobber known locations and clear must-reaching facts.",
        "RIP-relative identities use the loaded image VA and displacement. Relocation-backed ELF64 GOT slot identities are annotated and PT_DYNAMIC flags classify eager binding versus lazy-binding possibility; runtime rebasing, symbol interposition, and final loader-resolved pointer values remain unknown.",
        "Heap objects, allocator lifetimes, escaped pointers across calls, interprocedural memory side effects, and custom calling conventions are not modeled.",
        "Layout candidates report observed offsets and access widths; they do not infer C field types or prove structure boundaries.",
        "Static reaching definitions do not establish feasible runtime paths, exploitability, or vulnerability.",
    ]
    if not pointer_converged:
        limitations.append("Pointer-fact CFG propagation reached its iteration budget; all cross-block pointer identities were discarded.")
    if not summary["converged"]:
        limitations.append("Memory dataflow reached its iteration budget before convergence; reaching-definition claims must be treated as incomplete.")
    return {
        "schema_version": 1, "analysis_mode": "static_evidence_only",
        "stack_delta_analysis": {
            "status": stack_delta_analysis.get("status", "unavailable"),
            "summary": stack_delta_analysis.get("summary", {}),
            "limitations": stack_delta_analysis.get("limitations", []),
        },
        "got_slot_semantics": {
            "status": got_metadata.get("status", "unavailable"),
            "slot_count": len(got_slot_by_va),
            "access_count": summary["got_slot_accesses"],
            "dynamic_linker": got_metadata.get("dynamic_linker", {"status": "unavailable", "binding_policy": "unknown"}),
            "limitations": [
                "GOT slot identity is relocation-backed; runtime loader resolution, symbol interposition, lazy/eager binding, and final pointer values are not inferred."
            ],
        },
        "summary": summary, "accesses": accesses,
        "definitions": [definition_rows[key] for key in sorted(definition_rows)],
        "aliases": aliases, "layout_candidates": layout_candidates,
        "limitations": limitations,
    }
