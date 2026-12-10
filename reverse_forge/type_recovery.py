"""Evidence-gated type and object-layout candidates for static binary analysis.

This module reports candidates and their provenance. Access width is not treated as
proof of signedness, source-language type, or a C structure declaration.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple

_ABIS = {
    "sysv": ("sysv_amd64", ("rdi", "rsi", "rdx", "rcx", "r8", "r9")),
    "sysv_amd64": ("sysv_amd64", ("rdi", "rsi", "rdx", "rcx", "r8", "r9")),
    "amd64": ("sysv_amd64", ("rdi", "rsi", "rdx", "rcx", "r8", "r9")),
    "linux_x64": ("sysv_amd64", ("rdi", "rsi", "rdx", "rcx", "r8", "r9")),
    "win64": ("win64", ("rcx", "rdx", "r8", "r9")),
    "windows": ("win64", ("rcx", "rdx", "r8", "r9")),
    "ms_x64": ("win64", ("rcx", "rdx", "r8", "r9")),
    "windows_x64": ("win64", ("rcx", "rdx", "r8", "r9")),
}
_ALIASES = {
    "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
    "ebx": "rbx", "bx": "rbx", "bl": "rbx", "bh": "rbx",
    "ecx": "rcx", "cx": "rcx", "cl": "rcx", "ch": "rcx",
    "edx": "rdx", "dx": "rdx", "dl": "rdx", "dh": "rdx",
    "esi": "rsi", "si": "rsi", "sil": "rsi",
    "edi": "rdi", "di": "rdi", "dil": "rdi",
}
for _n in range(8, 16):
    _ALIASES.update({f"r{_n}d": f"r{_n}", f"r{_n}w": f"r{_n}", f"r{_n}b": f"r{_n}"})
_WIDTHS = {
    "byte": 1, "word": 2, "dword": 4, "qword": 8,
    "xmmword": 16, "ymmword": 32, "zmmword": 64,
}
_MEMORY_RE = re.compile(
    r"(?:(byte|word|dword|qword|xmmword|ymmword|zmmword)\s+ptr\s*)?"
    r"\[\s*([a-z][a-z0-9]*)([^\]]*)\]",
    re.IGNORECASE,
)
_SIMPLE_DISP_RE = re.compile(r"^\s*(?:([+-])\s*(0x[0-9a-f]+|[0-9]+))?\s*$", re.IGNORECASE)
_IMMEDIATE_RE = re.compile(r"(?:-)?(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_WRITE_FIRST = {
    "mov", "movabs", "movzx", "movsx", "movsxd", "lea", "add", "sub",
    "and", "or", "xor", "imul", "shl", "shr", "sar", "inc", "dec",
    "neg", "not", "pop", "seta", "setae", "setb", "setbe", "sete",
    "setne", "setz", "setnz",
}
_PURE_WRITE_FIRST = {"mov", "movabs", "movzx", "movsx", "movsxd", "lea", "pop"}


def _base_reg(value: str) -> Optional[str]:
    token = value.strip().lower().lstrip("%")
    token = _ALIASES.get(token, token)
    if re.fullmatch(r"r(?:ax|bx|cx|dx|si|di|bp|sp)|r[8-9]|r1[0-5]", token):
        return token
    return None


def _split_operands(raw: Any) -> List[str]:
    return [part.strip() for part in str(raw or "").split(",") if part.strip()]


def _instruction_address(value: Any) -> int:
    try:
        raw = str(value).strip().lower()
        return int(raw, 16 if raw.startswith("0x") else 10)
    except (TypeError, ValueError):
        return -1


def _address_offset(match: re.Match) -> Optional[int]:
    displacement = _SIMPLE_DISP_RE.fullmatch(match.group(3) or "")
    if displacement is None:
        return None
    raw = displacement.group(2)
    if raw is None:
        return 0
    value = int(raw, 16 if raw.lower().startswith("0x") else 10)
    return -value if displacement.group(1) == "-" else value


def _indexed_address(match: re.Match) -> Optional[Dict[str, Any]]:
    tail = (match.group(3) or "").strip()
    indexed = re.fullmatch(
        r"([+-])?\s*([a-z][a-z0-9]*)(?:\s*\*\s*(1|2|4|8|16))?"
        r"(?:\s*([+-])\s*(0x[0-9a-f]+|[0-9]+))?",
        tail,
        re.IGNORECASE,
    )
    if indexed is None or "*" not in tail:
        return None
    index_register = _base_reg(indexed.group(2))
    if index_register is None:
        return None
    raw_scale = indexed.group(3) or "1"
    scale = int(raw_scale, 10)
    raw_displacement = indexed.group(5)
    displacement = (
        int(raw_displacement, 16 if raw_displacement.lower().startswith("0x") else 10)
        if raw_displacement else 0
    )
    if indexed.group(4) == "-":
        displacement = -displacement
    return {
        "index_register": index_register,
        "index_scale": scale,
        "index_sign": -1 if indexed.group(1) == "-" else 1,
        "constant_displacement": displacement,
    }


def _abi_for(function: Dict[str, Any], override: Optional[str]) -> Tuple[Optional[str], Tuple[str, ...]]:
    raw = override or function.get("abi") or function.get("calling_convention")
    if raw is None:
        return None, ()
    return _ABIS.get(str(raw).strip().lower(), (None, ()))


def _access_mode(mnemonic: str, operand_index: int) -> str:
    if mnemonic in _PURE_WRITE_FIRST:
        return "write" if operand_index == 0 else "read"
    if mnemonic in _WRITE_FIRST:
        return "read_write" if operand_index == 0 else "read"
    if mnemonic in {"cmp", "test", "push", "call", "callq"}:
        return "read"
    return "unknown"


def _local_parameter_evidence(
    function: Dict[str, Any], arg_registers: Tuple[str, ...]
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    observed: Dict[str, Dict[str, Any]] = {
        reg: {"reads": [], "pointer_accesses": [], "register_widths": set(), "scalar_operations": []}
        for reg in arg_registers
    }
    written = set()
    instructions = [
        row for row in function.get("instructions", [])
        if isinstance(row, dict)
    ]
    for row in sorted(instructions, key=lambda item: _instruction_address(item.get("va"))):
        mnemonic = str(row.get("mnem") or "").lower().strip()
        operands = _split_operands(row.get("ops"))
        for op_index, operand in enumerate(operands):
            memory = _MEMORY_RE.fullmatch(operand)
            if memory:
                base = _base_reg(memory.group(2))
                if base in observed and base not in written:
                    if mnemonic == "lea":
                        observed[base]["reads"].append({
                            "site_va": row.get("va"), "kind": "address_calculation_input",
                            "operand": operand,
                        })
                    else:
                        width = _WIDTHS.get((memory.group(1) or "").lower())
                        observed[base]["reads"].append({
                            "site_va": row.get("va"), "kind": "memory_base_read",
                            "operand": operand,
                        })
                        observed[base]["pointer_accesses"].append({
                            "site_va": row.get("va"),
                            "offset": _address_offset(memory),
                            "width_bytes": width,
                            **(_indexed_address(memory) or {}),
                            "access": _access_mode(mnemonic, op_index),
                            "mnemonic": mnemonic,
                        })
                # Index registers are inputs to the effective-address calculation,
                # not proof of pointer use. Preserve them as unresolved scalar/pointer
                # candidates unless they are independently dereferenced.
                for token in memory.group(3).lower().replace("+", " ").replace("-", " ").replace("*", " ").split():
                    index_reg = _base_reg(token)
                    if index_reg in observed and index_reg not in written:
                        observed[index_reg]["reads"].append({
                            "site_va": row.get("va"), "kind": "address_index_read",
                            "operand": operand,
                        })
                continue
            base = _base_reg(operand)
            if base in observed:
                is_destination = op_index == 0 and mnemonic in _WRITE_FIRST
                if not is_destination and base not in written:
                    observed[base]["reads"].append({
                        "site_va": row.get("va"), "kind": "register_read",
                        "operand": operand,
                    })
                    if mnemonic in {"add", "sub", "and", "or", "xor", "imul", "cmp", "test", "shl", "shr", "sar"}:
                        observed[base]["scalar_operations"].append({
                            "site_va": row.get("va"), "mnemonic": mnemonic, "operand": operand,
                        })
        if operands and mnemonic in _WRITE_FIRST:
            destination = operands[0]
            if "[" not in destination:
                reg = _base_reg(destination)
                if reg:
                    written.add(reg)

    parameters = []
    for index, register in enumerate(arg_registers):
        evidence = observed[register]
        if not evidence["reads"]:
            continue
        pointer_accesses = evidence["pointer_accesses"]
        if pointer_accesses:
            candidate = "pointer_candidate"
            rationale = "ABI argument register is read as an explicit memory base before being overwritten"
        else:
            candidate = "scalar_or_pointer_unresolved"
            rationale = "ABI argument register is read before being overwritten; no explicit dereference proves pointer use"
        parameters.append({
            "parameter_index": index,
            "register": register,
            "type_candidate": candidate,
            "status": "candidate_not_confirmed",
            "pointer_accesses": pointer_accesses,
            "scalar_operations": evidence["scalar_operations"],
            "evidence": evidence["reads"],
            "rationale": rationale,
            "interprocedural_constraints": [],
        })
    return parameters


def _object_layouts(parameters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    layouts = []
    for parameter in parameters:
        accesses = parameter["pointer_accesses"]
        known_offsets = sorted({
            item["offset"] for item in accesses if isinstance(item.get("offset"), int)
        })
        fields = []
        for offset in known_offsets:
            rows = [item for item in accesses if item.get("offset") == offset]
            fields.append({
                "offset": offset,
                "observed_widths": sorted({item["width_bytes"] for item in rows if item.get("width_bytes")}),
                "access_modes": sorted({item["access"] for item in rows}),
                "access_sites": sorted({str(item["site_va"]) for item in rows}),
                "type_candidate": "width_only_no_source_type_asserted",
            })
        if accesses:
            indexed_candidates = {}
            for access in accesses:
                scale = access.get("index_scale")
                if not isinstance(scale, int) or scale not in {1, 2, 4, 8, 16}:
                    continue
                width = access.get("width_bytes")
                key = (access.get("index_register"), scale, width)
                indexed_candidates[key] = {
                    "index_register": access.get("index_register"),
                    "scale_bytes": scale,
                    "element_size_candidate_bytes": scale,
                    "access_width_bytes": width,
                    "constant_displacement": access.get("constant_displacement", 0),
                    "evidence_sites": sorted({
                        str(item.get("site_va")) for item in accesses
                        if item.get("index_register") == key[0]
                        and item.get("index_scale") == scale
                        and item.get("width_bytes") == width
                    }),
                    "confidence": "scale_matches_access_width" if width == scale else "scale_only",
                    "status": "array_stride_candidate_not_confirmed",
                }
            layouts.append({
                "parameter_index": parameter["parameter_index"],
                "base_register": parameter["register"],
                "candidate_kind": "pointer_referenced_object",
                "fields": fields,
                "array_stride_candidates": [indexed_candidates[key] for key in sorted(
                    indexed_candidates, key=lambda item: (str(item[0]), item[1], item[2] or 0)
                )],
                "unresolved_indexed_accesses": sum(item.get("offset") is None for item in accesses),
                "status": "layout_candidate_not_confirmed",
            })
    return layouts


def recover_type_evidence(
    function_analyses: Iterable[Dict[str, Any]],
    interprocedural_dataflow: Optional[Dict[str, Any]] = None,
    interprocedural_summaries: Optional[Dict[str, Any]] = None,
    abi: Optional[str] = None,
) -> Dict[str, Any]:
    """Recover conservative parameter, return, stack-slot and object-layout candidates."""
    functions = {
        str(item.get("name")): item for item in function_analyses
        if isinstance(item, dict) and item.get("name") and item.get("status") != "FAILED"
    }
    recovered: Dict[str, Dict[str, Any]] = {}
    for name in sorted(functions):
        function = functions[name]
        abi_name, arg_registers = _abi_for(function, abi)
        if not arg_registers or str(function.get("arch") or "").lower() not in {
            "x64", "amd64", "x86_64"
        }:
            parameters = []
            abi_status = "unsupported_or_unknown"
        else:
            parameters = _local_parameter_evidence(function, arg_registers)
            abi_status = "explicit_supported_abi"

        memory = function.get("memory_dataflow") or {}
        stack_slots: Dict[int, Dict[str, Any]] = {}
        for access in memory.get("accesses", []) if isinstance(memory, dict) else []:
            if not isinstance(access, dict) or access.get("location_kind") != "stack_frame":
                continue
            if access.get("resolution") != "resolved" or not isinstance(access.get("offset"), int):
                continue
            slot = stack_slots.setdefault(access["offset"], {
                "offset": access["offset"], "observed_widths": set(),
                "access_modes": set(), "access_sites": set(),
            })
            if isinstance(access.get("width_bytes"), int):
                slot["observed_widths"].add(access["width_bytes"])
            slot["access_modes"].add(str(access.get("access")))
            slot["access_sites"].add(str(access.get("site_va")))
        stack_layout = [
            {**item,
             "observed_widths": sorted(item["observed_widths"]),
             "access_modes": sorted(item["access_modes"]),
             "access_sites": sorted(item["access_sites"]),
             "type_candidate": "width_only_no_signedness_or_source_type"}
            for _, item in sorted(stack_slots.items())
        ]

        recovered[name] = {
            "function": name,
            "abi": abi_name,
            "abi_status": abi_status,
            "parameters": parameters,
            "return_type": {
                "type_candidate": "unresolved",
                "status": "insufficient_evidence",
                "evidence": [],
            },
            "object_layout_candidates": _object_layouts(parameters),
            "stack_slot_candidates": stack_layout,
            "limitations": [],
        }

    # Bind return provenance to local parameter evidence only when the summary
    # is resolved and the parameter index is present in the explicitly supported ABI.
    summaries = (interprocedural_summaries or {}).get("function_summaries", [])
    for summary in summaries:
        if not isinstance(summary, dict):
            continue
        name = str(summary.get("function"))
        target = recovered.get(name)
        if target is None:
            continue
        result = summary.get("return_summary") or {}
        if result.get("status") != "resolved":
            target["return_type"] = {
                "type_candidate": "unresolved",
                "status": result.get("status", "insufficient_evidence"),
                "evidence": [result.get("reason", "return summary is not resolved")],
            }
            continue
        kind = result.get("kind")
        index = result.get("parameter_index")
        parameter = next((item for item in target["parameters"] if item["parameter_index"] == index), None)
        if kind == "parameter" and parameter and parameter["type_candidate"] == "pointer_candidate":
            candidate = "pointer_candidate"
            rationale = "resolved return provenance aliases a parameter with explicit memory-base use"
        elif kind == "parameter" and parameter:
            candidate = "same_as_parameter_candidate"
            rationale = "resolved return provenance aliases a parameter; source type remains unresolved"
        elif kind == "constant":
            candidate = "integer_or_null_pointer_ambiguous"
            rationale = "constant return may represent an integer, status code, or null pointer"
        elif kind == "derived_from_parameters":
            candidate = "derived_value_type_unresolved"
            rationale = "return depends on multiple parameters; compatible source types are not established"
        else:
            candidate = "unresolved"
            rationale = "return provenance does not support a type candidate"
        target["return_type"] = {
            "type_candidate": candidate, "status": "candidate_not_confirmed",
            "evidence": [result.get("evidence_level", "static_return_summary")],
            "rationale": rationale, "parameter_index": index,
        }

    # A must-propagated register copy into a callee formal slot can transfer a
    # callee pointer-use requirement to a caller parameter. This is a constraint,
    # not proof that the caller's source-language declaration was a pointer.
    callsite_constraints = []
    flows = (interprocedural_dataflow or {}).get("argument_flows", [])
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        caller = recovered.get(str(flow.get("caller")))
        callee = recovered.get(str(flow.get("callee")))
        if caller is None or callee is None or flow.get("status") != "analyzed":
            continue
        caller_params = {item["register"]: item for item in caller["parameters"]}
        callee_params = {item["parameter_index"]: item for item in callee["parameters"]}
        for argument in flow.get("argument_flows", []):
            if not isinstance(argument, dict) or argument.get("status") != "must_propagate":
                continue
            callee_index = argument.get("callee_parameter_index")
            formal = callee_params.get(callee_index)
            if formal is None:
                continue
            source_reg = _base_reg(str(argument.get("source_operand") or ""))
            actual = caller_params.get(source_reg) if argument.get("value_kind") == "register" else None
            constraint = {
                "caller": caller["function"], "callee": callee["function"],
                "call_site_va": flow.get("call_site_va"),
                "callee_parameter_index": callee_index,
                "required_use_candidate": formal["type_candidate"],
                "actual_source_register": source_reg,
                "status": "constraint_only",
                "evidence": argument.get("provenance"),
            }
            callsite_constraints.append(constraint)
            if actual and formal["type_candidate"] == "pointer_candidate":
                actual["interprocedural_constraints"].append({
                    "required_use_candidate": "pointer_candidate",
                    "callee": callee["function"],
                    "call_site_va": flow.get("call_site_va"),
                    "status": "constraint_only",
                })
                if actual["scalar_operations"]:
                    actual["type_candidate"] = "conflicting_pointer_and_scalar_evidence"
                    actual["rationale"] = "callee memory-base use conflicts with local scalar-operation evidence"
                    actual["status"] = "conflicting_evidence_requires_review"
                elif actual["type_candidate"] == "scalar_or_pointer_unresolved":
                    actual["type_candidate"] = "pointer_candidate"
                    actual["rationale"] = "caller parameter is must-propagated to a callee formal parameter used as a memory base"
                    actual["status"] = "interprocedurally_constrained_candidate"

    function_types = [recovered[name] for name in sorted(recovered)]
    summary = {
        "functions_analyzed": len(function_types),
        "functions_with_explicit_supported_abi": sum(item["abi_status"] == "explicit_supported_abi" for item in function_types),
        "parameter_candidates": sum(len(item["parameters"]) for item in function_types),
        "pointer_parameter_candidates": sum(
            1 for item in function_types for parameter in item["parameters"]
            if parameter["type_candidate"] == "pointer_candidate"
        ),
        "return_candidates": sum(
            item["return_type"]["type_candidate"] != "unresolved" for item in function_types
        ),
        "object_layout_candidates": sum(len(item["object_layout_candidates"]) for item in function_types),
        "stack_slot_candidates": sum(len(item["stack_slot_candidates"]) for item in function_types),
        "interprocedural_constraints": len(callsite_constraints),
    }
    return {
        "schema_version": 1,
        "analysis_mode": "static_evidence_only",
        "type_system": "candidate_types_with_provenance",
        "function_types": function_types,
        "callsite_constraints": callsite_constraints,
        "summary": summary,
        "limitations": [
            "Type candidates are not confirmed source-language declarations.",
            "Memory access width does not establish signedness, enum identity, typedef identity, or semantic integer type.",
            "Pointer candidates require explicit ABI evidence and a memory-base use before the argument register is overwritten.",
            "Object layouts contain observed offsets and widths only; field names, padding, unions, inheritance, and structure boundaries are not inferred.",
            "Only explicit SysV AMD64 and Windows x64 register arguments are analyzed in this phase.",
            "Stack slots are storage candidates; their lifetime, variable coalescing, and source-level declarations are not established.",
            "Interprocedural constraints require must-propagated register provenance and a callee pointer-use candidate; they do not prove source-language type identity.",
            "Unknown ABI, indirect unresolved calls, indexed memory expressions, and unsupported instructions remain unresolved.",
            "No target binary is executed and no dynamic behavior is inferred.",
        ],
    }
