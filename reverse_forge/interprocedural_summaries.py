"""Bounded, evidence-labelled function summaries and interprocedural return propagation."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

_ABI_ARGUMENTS = {
    "sysv": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "sysv_amd64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "amd64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "linux_x64": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"),
    "win64": ("rcx", "rdx", "r8", "r9"),
    "windows": ("rcx", "rdx", "r8", "r9"),
    "ms": ("rcx", "rdx", "r8", "r9"),
    "ms64": ("rcx", "rdx", "r8", "r9"),
    "windows_x64": ("rcx", "rdx", "r8", "r9"),
}


def _addr(value: Any) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(str(value).strip(), 16 if str(value).strip().lower().startswith("0x") else 10)
    except (TypeError, ValueError):
        return None
    return hex(number) if number >= 0 else None


def _abi(value: Any) -> Optional[str]:
    if value is None:
        return None
    return str(value).strip().lower().replace("-", "_")


def _reg(value: Any) -> Optional[str]:
    if value is None:
        return None
    token = str(value).strip().lower().lstrip("%$")
    aliases = {
        "eax": "rax", "ax": "rax", "al": "rax", "ah": "rax",
        "ebx": "rbx", "bx": "rbx", "bl": "rbx",
        "ecx": "rcx", "cx": "rcx", "cl": "rcx",
        "edx": "rdx", "dx": "rdx", "dl": "rdx",
        "esi": "rsi", "si": "rsi", "edi": "rdi", "di": "rdi",
    }
    for index in range(8, 16):
        aliases.update({f"r{index}d": f"r{index}", f"r{index}w": f"r{index}", f"r{index}b": f"r{index}"})
    return aliases.get(token, token)


def _instruction_kind(row: Optional[Dict[str, Any]]) -> Tuple[str, Optional[str], List[str]]:
    if not isinstance(row, dict):
        return "unresolved", None, []
    mnemonic = str(row.get("mnem") or "").lower()
    operands = [part.strip() for part in str(row.get("ops") or "").split(",")]
    source = operands[1] if len(operands) > 1 else None
    if mnemonic in {"call", "callq"}:
        return "call_return", source, []
    if source is None:
        return "unresolved", None, []
    if re.fullmatch(r"(?:#|-)?(?:0x[0-9a-f]+|[0-9]+)", source.lower()):
        return "constant", source, []
    registers = sorted({_reg(item) for item in re.findall(
        r"(?<![A-Za-z0-9_])(?:r(?:ax|bx|cx|dx|si|di|8|9|1[0-5])|e(?:ax|bx|cx|dx|si|di)|[abcd]x|[sd]i)(?![A-Za-z0-9_])",
        source.lower()
    ) if _reg(item)})
    if "[" in source or "]" in source:
        return "memory_derived", source, registers
    if registers:
        return ("register_copy" if mnemonic.startswith("mov") else "computed"), source, registers
    return "unresolved", source, []


def _entry_parameter_index(definition_va: Any) -> Optional[int]:
    match = re.fullmatch(r"entry:parameter:(\d+)", str(definition_va or ""))
    return int(match.group(1)) if match else None


def _local_return_summary(
    function: Dict[str, Any],
    abi_name: Optional[str],
    argument_registers: Tuple[str, ...],
) -> Dict[str, Any]:
    flow = function.get("cfg_register_dataflow") or {}
    if abi_name not in _ABI_ARGUMENTS:
        return {
            "function": function.get("name"),
            "function_va": _addr(function.get("va", function.get("addr"))),
            "abi": None,
            "return_register": None,
            "return_sites": [
                {
                    "return_site_va": _addr(site.get("return_site_va")),
                    "status": "unresolved",
                    "reason": "return-register and parameter mapping require an explicit supported ABI",
                    "evidence_level": site.get("evidence_level"),
                }
                for site in flow.get("return_sites", [])
                if isinstance(site, dict)
            ],
        }
    instructions = {
        _addr(row.get("va")): row for row in function.get("instructions", [])
        if isinstance(row, dict) and _addr(row.get("va")) is not None
    }
    chains = [
        row for row in flow.get("chains", [])
        if isinstance(row, dict)
    ]
    sites = flow.get("return_sites", [])
    summaries = []
    for site in sites if isinstance(sites, list) else []:
        if not isinstance(site, dict):
            continue
        may_defs = site.get("may_definitions") or []
        must_defs = site.get("must_definitions") or []
        if site.get("status") != "must" or len(must_defs) != 1:
            summaries.append({
                "return_site_va": _addr(site.get("return_site_va")),
                "status": "ambiguous" if may_defs else "unresolved",
                "reason": "return register has no unique must-reaching definition",
                "evidence_level": site.get("evidence_level"),
            })
            continue
        definition = must_defs[0]
        definition_va = str(definition.get("definition_va") or "")
        if _entry_parameter_index(definition_va) is not None:
            summaries.append({
                "return_site_va": _addr(site.get("return_site_va")),
                "status": "resolved", "kind": "parameter",
                "parameter_index": _entry_parameter_index(definition_va),
                "definition_va": definition_va, "evidence_level": site.get("evidence_level"),
            })
            continue
        instruction = instructions.get(_addr(definition_va))
        kind, source, source_registers = _instruction_kind(instruction)
        if definition.get("definition_mnemonic") == "call_return" or kind == "call_return":
            kind = "call_return"
        parameter_indices = set()
        source_evidence = []
        for source_register in source_registers:
            matching = [
                chain for chain in chains
                if _addr(chain.get("use_va")) == _addr(definition_va)
                and _reg(chain.get("register")) == source_register
                and chain.get("must_reach") is True
            ]
            for chain in matching:
                index = _entry_parameter_index(chain.get("definition_va"))
                if index is not None:
                    parameter_indices.add(index)
                    source_evidence.append({
                        "parameter_index": index, "register": source_register,
                        "definition_va": chain.get("definition_va"),
                        "use_va": chain.get("use_va"),
                    })
        if kind == "constant":
            status, resolved_kind = "resolved", "constant"
        elif parameter_indices:
            status, resolved_kind = "resolved", "derived_from_parameters"
        elif kind == "call_return":
            status, resolved_kind = "awaiting_callee_summary", "call_return"
        else:
            status, resolved_kind = "unresolved", kind
        summaries.append({
            "return_site_va": _addr(site.get("return_site_va")),
            "status": status, "kind": resolved_kind,
            "definition_va": _addr(definition_va) or definition_va,
            "definition_mnemonic": definition.get("definition_mnemonic"),
            "source_operand": source, "constant": source if kind == "constant" else None,
            "source_registers": source_registers,
            "parameter_indices": sorted(parameter_indices),
            "source_evidence": source_evidence,
            "evidence_level": site.get("evidence_level"),
        })
    return {
        "function": function.get("name"),
        "function_va": _addr(function.get("va", function.get("addr"))),
        "abi": abi_name,
        "return_register": "rax" if abi_name in _ABI_ARGUMENTS else None,
        "return_sites": summaries,
    }


def recover_interprocedural_summaries(
    function_analyses: Iterable[Dict[str, Any]],
    control_flow: Dict[str, Any],
    abi: Optional[str] = None,
    max_iterations: int = 8,
) -> Dict[str, Any]:
    """Summarize return provenance and compose it over verified internal call edges."""
    functions = {
        str(item.get("name")): item for item in function_analyses
        if isinstance(item, dict) and item.get("name") and item.get("status") != "FAILED"
    }
    edges = [
        edge for edge in (control_flow.get("edges", []) if isinstance(control_flow, dict) else [])
        if isinstance(edge, dict) and edge.get("kind") in {"direct_call", "validated_indirect_call"}
    ]
    edges_by_caller: Dict[str, List[Dict[str, Any]]] = {}
    for edge in edges:
        edges_by_caller.setdefault(str(edge.get("caller")), []).append(edge)

    abi_by_function: Dict[str, Optional[str]] = {}
    argument_registers: Dict[str, Tuple[str, ...]] = {}
    summaries: Dict[str, Dict[str, Any]] = {}
    for name, function in functions.items():
        abi_name = _abi(abi or function.get("abi"))
        registers = _ABI_ARGUMENTS.get(abi_name or "")
        if str(function.get("arch") or "").lower() not in {"x64", "amd64", "x86_64"}:
            registers = None
        abi_by_function[name] = abi_name if registers else None
        argument_registers[name] = registers or ()
        summaries[name] = _local_return_summary(function, abi_name if registers else None, registers or ())

    instructions_by_function = {
        name: {
            _addr(row.get("va")): row for row in function.get("instructions", [])
            if isinstance(row, dict) and _addr(row.get("va")) is not None
        }
        for name, function in functions.items()
    }
    flows_by_function = {
        name: [
            row for row in (function.get("cfg_register_dataflow") or {}).get("chains", [])
            if isinstance(row, dict)
        ]
        for name, function in functions.items()
    }

    def compose_call_return(caller: str, site: Dict[str, Any], callee_summary: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        resolved_sites = [item for item in callee_summary.get("return_sites", []) if item.get("status") == "resolved"]
        if not resolved_sites or len(resolved_sites) != len(callee_summary.get("return_sites", [])):
            return None
        kinds = {(item.get("kind"), item.get("parameter_index"), tuple(item.get("parameter_indices", [])), item.get("constant")) for item in resolved_sites}
        if len(kinds) != 1:
            return None
        kind, parameter_index, indices, constant = next(iter(kinds))
        if kind == "constant":
            return {"kind": "constant", "constant": constant, "callee": callee_summary.get("function")}
        if kind == "parameter":
            indices = (parameter_index,)
        if kind not in {"parameter", "derived_from_parameters"}:
            return None
        caller_abi = abi_by_function.get(caller)
        caller_args = argument_registers.get(caller, ())
        callee_abi = abi_by_function.get(str(callee_summary.get("function")))
        callee_args = argument_registers.get(str(callee_summary.get("function")), ())
        if caller_abi != callee_abi:
            return None
        call_va = _addr(site.get("call_site_va"))
        caller_chains = flows_by_function.get(caller, [])
        mapped = set()
        mapping_evidence = []
        for callee_index in indices:
            if callee_index >= len(callee_args) or callee_index >= len(caller_args):
                return None
            expected_reg = caller_args[callee_index]
            matches = [
                row for row in caller_chains
                if _addr(row.get("use_va")) == call_va
                and _reg(row.get("register")) == expected_reg
                and row.get("must_reach") is True
            ]
            param_matches = {
                _entry_parameter_index(row.get("definition_va")) for row in matches
            } - {None}
            if len(param_matches) != 1:
                return None
            mapped_index = next(iter(param_matches))
            mapped.add(mapped_index)
            mapping_evidence.append({
                "callee_parameter_index": callee_index,
                "caller_parameter_index": mapped_index,
                "caller_register": expected_reg,
                "call_site_va": call_va,
            })
        return {
            "kind": "parameter" if len(mapped) == 1 else "derived_from_parameters",
            "parameter_index": next(iter(mapped)) if len(mapped) == 1 else None,
            "parameter_indices": sorted(mapped),
            "callee": callee_summary.get("function"),
            "mapping_evidence": mapping_evidence,
        }

    iterations = 0
    changed = True
    limit = max(1, min(int(max_iterations), 16))
    while changed and iterations < limit:
        changed = False
        iterations += 1
        for caller in sorted(functions):
            summary = summaries[caller]
            for site_summary in summary.get("return_sites", []):
                if site_summary.get("status") != "awaiting_callee_summary":
                    continue
                call_va = _addr(site_summary.get("definition_va"))
                edge = next((
                    item for item in edges_by_caller.get(caller, [])
                    if _addr(item.get("call_site_va")) == call_va
                ), None)
                if edge is None:
                    site_summary["status"] = "unresolved"
                    site_summary["reason"] = "call-return definition has no verified internal call edge"
                    continue
                callee = str(edge.get("callee"))
                callee_summary = summaries.get(callee)
                if callee_summary is None:
                    continue
                composed = compose_call_return(caller, edge, callee_summary)
                if composed is None:
                    continue
                site_summary.update(composed)
                site_summary["status"] = "resolved"
                site_summary["composed_through_verified_call"] = True
                changed = True

    unresolved_recursive = 0
    recursive_components = control_flow.get("recursive_components", []) if isinstance(control_flow, dict) else []
    recursive_members = {name for component in recursive_components for name in component}
    for name, summary in summaries.items():
        for site in summary.get("return_sites", []):
            if site.get("status") == "awaiting_callee_summary":
                site["status"] = "bounded_unresolved" if name in recursive_members else "unresolved"
                site["reason"] = (
                    "recursive summary did not resolve within the deterministic iteration budget"
                    if name in recursive_members else "callee return summary was unavailable"
                )
                unresolved_recursive += int(name in recursive_members)

    for summary in summaries.values():
        sites = summary.get("return_sites", [])
        resolved = [item for item in sites if item.get("status") == "resolved"]
        signatures = {
            (item.get("kind"), item.get("parameter_index"),
             tuple(item.get("parameter_indices", [])), item.get("constant"))
            for item in resolved
        }
        if not sites:
            summary["return_summary"] = {"status": "unresolved", "reason": "no decoded return sites"}
        elif len(resolved) == len(sites) and len(signatures) == 1:
            item = resolved[0]
            summary["return_summary"] = {
                "status": "resolved", "kind": item.get("kind"),
                "parameter_index": item.get("parameter_index"),
                "parameter_indices": item.get("parameter_indices", []),
                "constant": item.get("constant"),
                "evidence_level": "static_cfg_reaching_definition",
            }
        elif resolved:
            summary["return_summary"] = {
                "status": "path_dependent_or_partial",
                "resolved_return_sites": len(resolved), "total_return_sites": len(sites),
                "reason": "return sites disagree or some return paths remain unresolved",
            }
        else:
            summary["return_summary"] = {
                "status": "unresolved",
                "reason": "no return site has a unique supported reaching definition",
            }

    resolved_count = parameter_flows = composed_count = 0
    for summary in summaries.values():
        result = summary.get("return_summary", {})
        if result.get("status") == "resolved":
            resolved_count += 1
            if result.get("kind") in {"parameter", "derived_from_parameters"}:
                parameter_flows += 1
        composed_count += sum(
            1 for site in summary.get("return_sites", [])
            if site.get("status") == "resolved" and site.get("composed_through_verified_call")
        )

    return {
        "schema_version": 1,
        "analysis_mode": "static_evidence_only",
        "function_summaries": [summaries[name] for name in sorted(summaries)],
        "recursive_components": recursive_components,
        "summary": {
            "functions_analyzed": len(summaries),
            "functions_with_resolved_returns": resolved_count,
            "parameter_to_return_flows": parameter_flows,
            "composed_call_return_flows": composed_count,
            "fixed_point_iterations": iterations,
            "iteration_limit": limit,
            "unresolved_recursive_return_sites": unresolved_recursive,
            "verified_internal_call_edges_considered": len(edges),
        },
        "limitations": [
            "Return recovery currently supports x86-64 RAX under explicitly recognized SysV AMD64 or Windows x64 ABI mappings.",
            "Function input parameters are seeded as synthetic entry definitions; only register parameters are represented.",
            "Stack-passed, vector, variadic, hidden structure-return, and custom ABI parameters remain unresolved.",
            "Parameter-to-return summaries are derived from decoded instructions and heuristic CFG reaching-definition evidence.",
            "Only direct and validated indirect calls to recovered function entries are eligible for summary composition.",
            "Composition requires matching caller/callee ABI and a unique must-reaching caller argument definition.",
            "Multiple return paths that disagree are reported as path-dependent rather than collapsed into one value.",
            "Recursive propagation is bounded and deterministic; unresolved recursive summaries remain explicit.",
            "A parameter-to-return relation does not establish taint, caller control, sanitizer behavior, or exploitability.",
            "No dynamic execution or runtime feasibility is inferred.",
        ],
    }
