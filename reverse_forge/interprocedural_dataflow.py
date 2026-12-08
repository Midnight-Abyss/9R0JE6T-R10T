"""Evidence-aware interprocedural argument propagation."""
from __future__ import annotations
import re
from typing import Any, Dict, Iterable, Optional

_ABI_REGISTERS = {
    "sysv_amd64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "win64": ("rcx", "rdx", "r8", "r9"),
    "aapcs64": ("x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"),
}
_ABI_ALIASES = {
    "sysv": "sysv_amd64", "sysv_amd64": "sysv_amd64", "amd64": "sysv_amd64",
    "linux_x64": "sysv_amd64", "win64": "win64", "windows": "win64",
    "ms": "win64", "ms64": "win64", "ms_x64": "win64", "windows_x64": "win64",
    "aapcs64": "aapcs64", "arm64": "aapcs64", "aarch64": "aapcs64",
}


def _address(value: Any) -> Optional[int]:
    if isinstance(value, int):
        return value
    try:
        raw = str(value).strip()
        return int(raw, 16 if raw.lower().startswith("0x") else 10)
    except (TypeError, ValueError):
        return None


def _hex(value: Any) -> Optional[str]:
    parsed = _address(value)
    return hex(parsed) if parsed is not None else None


def _register_base(value: Any) -> Optional[str]:
    if value is None:
        return None
    reg = str(value).strip().lower().lstrip("%$")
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
    for n in range(8, 16):
        aliases.update({f"r{n}d": f"r{n}", f"r{n}w": f"r{n}", f"r{n}b": f"r{n}"})
    for n in range(8):
        aliases[f"w{n}"] = f"x{n}"
    base = aliases.get(reg, reg)
    return base if re.fullmatch(r"(?:r(?:ax|bx|cx|dx|si|di|bp|sp)|r1[0-5]|r[8-9]|x[0-7])", base) else None


def _classify_definition(instruction: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(instruction, dict):
        return {"value_kind": "unresolved", "source_operand": None,
                "evidence": "definition instruction is unavailable"}
    mnemonic = str(instruction.get("mnem") or "").lower()
    operands = [part.strip() for part in str(instruction.get("ops") or "").split(",")]
    source = operands[1] if len(operands) > 1 else None
    if mnemonic in {"call", "callq", "bl", "blr"}:
        return {"value_kind": "call_return", "source_operand": source,
                "evidence": "call return definition; callee semantics are not inferred"}
    if source is None:
        return {"value_kind": "unresolved", "source_operand": None,
                "evidence": "definition has no recoverable source operand"}
    if re.fullmatch(r"(?:#|-)?(?:0x[0-9a-fA-F]+|[0-9]+)", source):
        return {"value_kind": "constant", "source_operand": source,
                "evidence": "immediate operand in reaching definition"}
    if _register_base(source) is not None:
        return {"value_kind": "register", "source_operand": source,
                "evidence": "register-copy source; upstream alias chain is not collapsed"}
    lowered = source.lower()
    if "[" in lowered or "]" in lowered:
        kind = "stack_slot" if any(token in lowered for token in ("rbp", "rsp", "sp", "x29")) else "memory_reference"
        return {"value_kind": kind, "source_operand": source,
                "evidence": "memory operand; alias identity is not assumed"}
    if "rip" in lowered or "rel " in lowered:
        return {"value_kind": "global_reference", "source_operand": source,
                "evidence": "instruction-relative memory reference"}
    return {"value_kind": "unresolved", "source_operand": source,
            "evidence": "source operand could not be classified conservatively"}


def recover_interprocedural_dataflow(
    function_analyses: Iterable[Dict[str, Any]],
    control_flow: Dict[str, Any],
    abi: Optional[str] = None,
) -> Dict[str, Any]:
    """Propagate provenance only over verified calls with must-reaching definitions."""
    analyses = {
        str(item.get("name")): item for item in function_analyses
        if isinstance(item, dict) and item.get("name") and item.get("status") != "FAILED"
    }
    edges = control_flow.get("edges", []) if isinstance(control_flow, dict) else []
    recursive = control_flow.get("recursive_components", []) if isinstance(control_flow, dict) else []
    flows = []
    checked = unknown_abi_calls = unresolved = must_count = may_count = edge_count = 0

    for edge in edges:
        if not isinstance(edge, dict) or edge.get("kind") not in {"direct_call", "validated_indirect_call"}:
            continue
        caller_name, callee_name = str(edge.get("caller")), str(edge.get("callee"))
        caller, callee = analyses.get(caller_name), analyses.get(callee_name)
        if caller is None or callee is None:
            continue
        edge_count += 1
        call_va = _hex(edge.get("call_site_va"))
        if call_va is None:
            unresolved += 1
            flows.append({"caller": caller_name, "callee": callee_name, "status": "unresolved",
                          "reason": "call-site address is missing or invalid"})
            continue

        abi_value = abi or caller.get("abi") or caller.get("calling_convention")
        selected_abi = _ABI_ALIASES.get(str(abi_value).strip().lower()) if abi_value is not None else None
        registers = _ABI_REGISTERS.get(selected_abi or "")
        callee_abi_value = abi or callee.get("abi") or callee.get("calling_convention")
        selected_callee_abi = (
            _ABI_ALIASES.get(str(callee_abi_value).strip().lower())
            if callee_abi_value is not None else None
        )
        if registers is None or selected_callee_abi is None or selected_callee_abi != selected_abi:
            unknown_abi_calls += 1
            flows.append({
                "caller": caller_name, "callee": callee_name, "call_site_va": call_va,
                "status": "unknown_abi" if registers is None else "unknown_or_mismatched_abi",
                "abi": selected_abi,
                "callee_abi": selected_callee_abi, "argument_flows": [],
                "reason": "caller and callee ABI must both be explicit and match before formal-parameter binding",
                "evidence": edge.get("evidence"),
            })
            continue

        instructions = {
            _hex(row.get("va")): row for row in caller.get("instructions", [])
            if isinstance(row, dict) and _hex(row.get("va")) is not None
        }
        flow_data = caller.get("cfg_register_dataflow") or {}
        chains = flow_data.get("chains", []) if isinstance(flow_data, dict) else []
        per_argument = []
        for index, register in enumerate(registers):
            checked += 1
            matching = [
                chain for chain in chains
                if isinstance(chain, dict) and _hex(chain.get("use_va")) == call_va
                and _register_base(chain.get("register")) == register
            ]
            if not matching:
                unresolved += 1
                per_argument.append({
                    "index": index, "register": register, "callee_parameter_index": index,
                    "callee_parameter_register": register, "binding_status": "parameter_slot_known_value_unresolved",
                    "status": "unresolved",
                    "reason": "no reaching-definition evidence at this call site",
                })
                continue
            must_defs = [
                row for row in matching if row.get("must_reach") is True
                or row.get("reachability") == "must_reach"
                or row.get("classification") == "must_reach"
            ]
            if len(matching) != 1 or len(must_defs) != 1:
                may_count += 1
                per_argument.append({
                    "index": index, "register": register, "callee_parameter_index": index,
                    "callee_parameter_register": register, "binding_status": "parameter_slot_known_value_ambiguous",
                    "status": "ambiguous",
                    "definition_vas": sorted({str(row.get("definition_va")) for row in matching}),
                    "reason": "multiple or non-must reaching definitions; no definite transfer asserted",
                })
                continue
            definition = must_defs[0]
            definition_va = _hex(definition.get("definition_va"))
            detail = _classify_definition(instructions.get(definition_va))
            must_count += 1
            per_argument.append({
                "index": index, "register": register,
                "callee_parameter_index": index, "callee_parameter_register": register,
                "binding_status": "must_propagate_to_formal_parameter",
                "status": "must_propagate",
                "definition_va": definition_va,
                "definition_mnemonic": definition.get("definition_mnemonic"),
                "value_kind": detail["value_kind"], "source_operand": detail["source_operand"],
                "confidence": "evidence-backed-static",
                "provenance": {
                    "caller": caller_name, "instruction_va": definition_va, "call_site_va": call_va,
                    "reaching_definition": True, "evidence": detail["evidence"],
                },
            })
        flows.append({
            "caller": caller_name, "callee": callee_name, "call_site_va": call_va,
            "call_kind": edge.get("kind"), "abi": selected_abi,
            "status": "analyzed", "argument_flows": per_argument,
            "return_value": {
                "status": "unresolved",
                "reason": "callee return-value semantics are not established by validated return-site def-use evidence",
            },
            "evidence": edge.get("evidence"),
        })

    flows.sort(key=lambda row: (str(row.get("caller")), str(row.get("call_site_va")), str(row.get("callee"))))
    return {
        "schema_version": 1, "analysis_mode": "static_evidence_only",
        "argument_flows": flows, "recursive_components": recursive,
        "summary": {
            "verified_internal_call_edges_analyzed": edge_count,
            "argument_register_slots_checked": checked,
            "must_propagated_arguments": must_count,
            "ambiguous_or_may_arguments": may_count,
            "unresolved_argument_slots": unresolved,
            "calls_with_unknown_abi": unknown_abi_calls,
            "recursive_component_count": len(recursive),
            "return_value_flows_proven": 0,
        },
        "limitations": [
            "Only direct calls and validated indirect calls to recovered function entries are analyzed.",
            "Only explicit SysV AMD64, Windows x64, and AAPCS64 register argument mappings are supported.",
            "Stack-passed arguments, variadic details, vector arguments, hidden structure-return pointers, and custom conventions remain unresolved.",
            "A must-reaching definition binds caller-side provenance to the ABI-matched callee parameter slot; it does not prove the callee reads or uses that parameter.",
            "Register copies are retained as provenance and are not recursively collapsed into guessed aliases.",
            "Return-value semantics require validated return-site def-use evidence and are not inferred here.",
            "Argument provenance alone does not establish taint, sanitizer behavior, or vulnerability.",
            "Static propagation does not establish feasible runtime paths or exploitability.",
        ],
    }
