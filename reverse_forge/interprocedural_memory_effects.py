"""Bounded, evidence-derived interprocedural global-memory effect summaries."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple


MAX_FUNCTIONS = 512
MAX_CALL_SITES = 10000
MAX_MEMORY_ACCESSES_PER_FUNCTION = 100000
MAX_RANGES_PER_FUNCTION_REGION = 4096


def _parse_va(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    token = str(value or "").strip()
    if not token:
        return None
    try:
        result = int(token, 0)
    except ValueError:
        try:
            result = int(token, 16)
        except ValueError:
            return None
    return result if result >= 0 else None


def _merge_ranges(rows: Iterable[Tuple[int, int, Set[str]]]) -> List[Tuple[int, int, Set[str]]]:
    ordered = sorted(
        ((int(start), int(end), set(sites)) for start, end, sites in rows if end > start),
        key=lambda item: (item[0], item[1]),
    )
    merged: List[Tuple[int, int, Set[str]]] = []
    for start, end, sites in ordered:
        if merged and start <= merged[-1][1]:
            old_start, old_end, old_sites = merged[-1]
            merged[-1] = (old_start, max(old_end, end), old_sites | sites)
        else:
            merged.append((start, end, set(sites)))
    return merged


def _serialize_global_ranges(rows: Iterable[Tuple[int, int, Set[str]]]) -> List[Dict[str, Any]]:
    return [
        {
            "start_va": hex(start),
            "end_va_exclusive": hex(end),
            "size_bytes": end - start,
            "evidence_sites": sorted(sites)[:32],
            "evidence_site_count": len(sites),
        }
        for start, end, sites in _merge_ranges(rows)
    ]


def _serialize_stack_ranges(rows: Iterable[Tuple[int, int, Set[str]]]) -> List[Dict[str, Any]]:
    return [
        {
            "start_offset": start,
            "end_offset_exclusive": end,
            "size_bytes": end - start,
            "evidence_sites": sorted(sites)[:32],
            "evidence_site_count": len(sites),
        }
        for start, end, sites in _merge_ranges(rows)
    ]


def summarize_interprocedural_memory_effects(
    function_analyses: List[Dict[str, Any]],
    *,
    validated_value_set_analysis: Optional[Dict[str, Any]] = None,
    max_functions: int = MAX_FUNCTIONS,
    max_call_sites: int = MAX_CALL_SITES,
    max_iterations: int = 512,
) -> Dict[str, Any]:
    """Summarize observed local effects and propagate global may-effects over direct calls.

    Stack-frame effects remain function-local. Unknown memory accesses and calls
    are explicit; no absence-of-evidence is interpreted as a no-effect summary.
    VSA-derived indirect callees are reported separately and never promoted into
    the direct call graph or authoritative transitive effects.
    """
    for name, value, maximum in (
        ("max_functions", max_functions, MAX_FUNCTIONS),
        ("max_call_sites", max_call_sites, MAX_CALL_SITES),
        ("max_iterations", max_iterations, 4096),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
            raise ValueError(f"{name} must be between 1 and {maximum}")
    if not isinstance(function_analyses, list):
        raise TypeError("function_analyses must be a list")

    input_truncated = len(function_analyses) > max_functions
    analyses = [
        item for item in function_analyses[:max_functions]
        if isinstance(item, dict) and item.get("status") != "FAILED"
    ]

    rows_by_va: Dict[int, Dict[str, Any]] = {}
    work: Dict[str, Dict[str, Any]] = {}
    duplicate_function_addresses = 0
    total_call_sites = 0

    for analysis in analyses:
        name = str(analysis.get("name") or "").strip()
        if not name:
            continue
        va = _parse_va(analysis.get("va"))
        if va is not None and va in rows_by_va:
            duplicate_function_addresses += 1
            continue

        memory = analysis.get("memory_dataflow")
        memory = memory if isinstance(memory, dict) else {}
        memory_summary = memory.get("summary") if isinstance(memory.get("summary"), dict) else {}
        accesses = memory.get("accesses") if isinstance(memory.get("accesses"), list) else []
        accesses_truncated = len(accesses) > MAX_MEMORY_ACCESSES_PER_FUNCTION
        accesses = accesses[:MAX_MEMORY_ACCESSES_PER_FUNCTION]

        effects: Dict[str, List[Tuple[int, int, Set[str]]]] = {
            "global_reads": [],
            "global_writes": [],
            "stack_frame_reads": [],
            "stack_frame_writes": [],
        }
        unknown_access_count = 0
        for access in accesses:
            if not isinstance(access, dict):
                unknown_access_count += 1
                continue
            kind = str(access.get("access") or "").lower()
            region = access.get("region")
            resolution = str(access.get("resolution") or "").lower()
            offset = access.get("offset")
            width = access.get("width_bytes")
            site = str(access.get("site_va") or access.get("id") or "")
            if (
                kind not in {"read", "write"}
                or resolution != "resolved"
                or isinstance(offset, bool)
                or not isinstance(offset, int)
                or isinstance(width, bool)
                or not isinstance(width, int)
                or not 1 <= width <= 4096
            ):
                unknown_access_count += 1
                continue
            if region == "global":
                if offset < 0 or offset + width > 0xFFFFFFFFFFFFFFFF:
                    unknown_access_count += 1
                    continue
                key = "global_reads" if kind == "read" else "global_writes"
                effects[key].append((offset, offset + width, {site} if site else set()))
            elif region == "stack_frame":
                if not -0x100000 <= offset <= 0x100000:
                    unknown_access_count += 1
                    continue
                key = "stack_frame_reads" if kind == "read" else "stack_frame_writes"
                effects[key].append((offset, offset + width, {site} if site else set()))
            else:
                unknown_access_count += 1

        for key in effects:
            effects[key] = _merge_ranges(effects[key])[:MAX_RANGES_PER_FUNCTION_REGION]

        memory_converged = bool(memory_summary.get("converged", False))
        pointer_converged = bool(memory_summary.get("pointer_facts_converged", True))
        if not memory or not memory_converged or not pointer_converged or accesses_truncated:
            unknown_access_count += 1

        call_analysis = analysis.get("call_site_analysis")
        call_analysis = call_analysis if isinstance(call_analysis, dict) else {}
        call_sites = call_analysis.get("sites") if isinstance(call_analysis.get("sites"), list) else []
        call_sites_truncated = len(call_sites) > max_call_sites - total_call_sites
        available_call_sites = max(0, max_call_sites - total_call_sites)
        call_sites = call_sites[:available_call_sites]
        total_call_sites += len(call_sites)

        direct_callees: Set[int] = set()
        external_calls = []
        unresolved_calls = []
        for site in call_sites:
            if not isinstance(site, dict):
                unresolved_calls.append({"reason": "malformed_call_site"})
                continue
            target_va = _parse_va(site.get("target_va"))
            resolution = str(site.get("resolution") or "").lower()
            symbol = str(site.get("symbol") or "").strip()
            target_kind = str(site.get("target_kind") or "").lower()
            target_analysis = rows_by_va.get(target_va) if target_va is not None else None
            target_name = str(target_analysis.get("name") or "") if target_analysis else ""
            if target_analysis is None and target_va is not None:
                target_analysis = next(
                    (
                        item for item in analyses
                        if _parse_va(item.get("va")) == target_va
                    ),
                    None,
                )
                target_name = str(target_analysis.get("name") or "") if target_analysis else ""

            if target_analysis is not None and not target_name.lower().endswith("@plt"):
                direct_callees.add(target_va)
            elif (
                symbol
                or target_kind in {"import", "plt", "external"}
                or target_name.lower().endswith("@plt")
                or resolution in {"relocation_resolved_got_symbol", "external_symbol"}
            ):
                external_calls.append({
                    "call_va": site.get("va"),
                    "symbol": symbol or target_name or None,
                    "target_va": hex(target_va) if target_va is not None else None,
                    "resolution": resolution,
                })
            else:
                unresolved_calls.append({
                    "call_va": site.get("va"),
                    "target_va": hex(target_va) if target_va is not None else None,
                    "resolution": resolution or "unknown",
                })

        call_instructions = analysis.get("call_instructions")
        call_instruction_count = len(call_instructions) if isinstance(call_instructions, list) else len(call_sites)
        unmatched_call_count = max(0, call_instruction_count - len(call_sites))
        if call_sites_truncated:
            unresolved_calls.append({"reason": "call_site_budget_exhausted"})
        if unmatched_call_count:
            unresolved_calls.append({
                "reason": "call_instructions_without_call_site_resolution",
                "count": unmatched_call_count,
            })

        candidate_callees: Set[int] = set()
        vsa_candidates = (validated_value_set_analysis or {}).get("candidates", [])
        for candidate in vsa_candidates if isinstance(vsa_candidates, list) else []:
            if not isinstance(candidate, dict):
                continue
            if str(candidate.get("function") or "") != name:
                continue
            target_va = _parse_va(candidate.get("target_va"))
            validation = candidate.get("structural_validation")
            if (
                target_va is not None
                and isinstance(validation, dict)
                and validation.get("classification") == "matches_recovered_function_entry"
            ):
                candidate_callees.add(target_va)

        key = hex(va) if va is not None else f"name:{name}"
        item = {
            "name": name,
            "va": hex(va) if va is not None else None,
            "direct": effects,
            "may_global_reads": list(effects["global_reads"]),
            "may_global_writes": list(effects["global_writes"]),
            "direct_callees": direct_callees,
            "external_calls": external_calls,
            "unresolved_calls": unresolved_calls,
            "candidate_callees": candidate_callees,
            "unknown_memory_access_count": unknown_access_count,
            "unknown_callee_effects": bool(external_calls or unresolved_calls),
            "memory_dataflow_converged": memory_converged and pointer_converged and not accesses_truncated,
            "call_sites_truncated": call_sites_truncated,
            "iterations": 0,
        }
        work[key] = item
        if va is not None:
            rows_by_va[va] = item

    iterations = 0
    converged = False
    for iteration in range(1, max_iterations + 1):
        iterations = iteration
        changed = False
        for key in sorted(work):
            item = work[key]
            next_reads = list(item["direct"]["global_reads"])
            next_writes = list(item["direct"]["global_writes"])
            next_unknown = bool(
                item["unknown_memory_access_count"] or item["external_calls"] or item["unresolved_calls"]
            )
            for callee_va in sorted(item["direct_callees"]):
                callee = rows_by_va.get(callee_va)
                if callee is None:
                    next_unknown = True
                    continue
                next_reads.extend(callee["may_global_reads"])
                next_writes.extend(callee["may_global_writes"])
                next_unknown = next_unknown or callee["unknown_callee_effects"]
            next_reads = _merge_ranges(next_reads)[:MAX_RANGES_PER_FUNCTION_REGION]
            next_writes = _merge_ranges(next_writes)[:MAX_RANGES_PER_FUNCTION_REGION]
            if next_reads != item["may_global_reads"] or next_writes != item["may_global_writes"]:
                item["may_global_reads"] = next_reads
                item["may_global_writes"] = next_writes
                changed = True
            if next_unknown != item["unknown_callee_effects"]:
                item["unknown_callee_effects"] = next_unknown
                changed = True
            item["iterations"] = iteration
        if not changed:
            converged = True
            break

    if not converged:
        for item in work.values():
            item["may_global_reads"] = list(item["direct"]["global_reads"])
            item["may_global_writes"] = list(item["direct"]["global_writes"])
            item["unknown_callee_effects"] = True

    serialized = []
    call_graph = []
    for key in sorted(work, key=lambda item: (work[item]["name"], work[item]["va"] or "")):
        item = work[key]
        for callee_va in sorted(item["direct_callees"]):
            callee = rows_by_va.get(callee_va)
            call_graph.append({
                "caller": item["name"],
                "caller_va": item["va"],
                "callee": callee["name"] if callee else None,
                "callee_va": hex(callee_va),
                "edge_kind": "direct_call",
                "authoritative": False,
                "evidence": "direct call-site target resolved to a recovered function entry",
            })
        serialized.append({
            "name": item["name"],
            "va": item["va"],
            "direct_global_reads": _serialize_global_ranges(item["direct"]["global_reads"]),
            "direct_global_writes": _serialize_global_ranges(item["direct"]["global_writes"]),
            "may_global_reads": _serialize_global_ranges(item["may_global_reads"]),
            "may_global_writes": _serialize_global_ranges(item["may_global_writes"]),
            "stack_frame_local": {
                "reads": _serialize_stack_ranges(item["direct"]["stack_frame_reads"]),
                "writes": _serialize_stack_ranges(item["direct"]["stack_frame_writes"]),
            },
            "direct_internal_callees": [
                hex(value) for value in sorted(item["direct_callees"])
            ],
            "candidate_only_callees": [
                hex(value) for value in sorted(item["candidate_callees"])
            ],
            "external_calls": item["external_calls"],
            "unresolved_calls": item["unresolved_calls"],
            "unknown_memory_access_count": item["unknown_memory_access_count"],
            "unknown_callee_effects": item["unknown_callee_effects"],
            "memory_dataflow_converged": item["memory_dataflow_converged"],
            "iterations": item["iterations"],
        })

    unknown_functions = sum(
        bool(item["unknown_memory_access_count"] or item["unknown_callee_effects"])
        for item in work.values()
    )
    return {
        "schema_version": 1,
        "analysis_mode": "evidence_derived_interprocedural_may_global_effects",
        "status": "partial" if (
            input_truncated or duplicate_function_addresses or not converged or unknown_functions
        ) else "bounded",
        "function_count": len(serialized),
        "functions": serialized,
        "call_graph": call_graph,
        "summary": {
            "internal_call_edges": len(call_graph),
            "external_call_sites": sum(len(item["external_calls"]) for item in work.values()),
            "unresolved_call_sites": sum(len(item["unresolved_calls"]) for item in work.values()),
            "functions_with_unknown_effects": unknown_functions,
            "duplicate_function_addresses": duplicate_function_addresses,
            "input_truncated": input_truncated,
            "call_site_budget": max_call_sites,
            "iterations": iterations,
            "converged": converged,
        },
        "limitations": [
            "Only resolved global memory accesses are propagated interprocedurally; stack-frame effects remain local to the function.",
            "Heap object identity, field-sensitive aliases, and dynamic allocation lifetime are not modeled.",
            "External, unresolved, and indirect calls retain unknown memory effects; no no-side-effect assumption is made.",
            "VSA-derived callees are listed separately as candidate-only and are not promoted to direct call edges.",
            "May-effects are not must-effects; branch feasibility and path-sensitive call execution are not proven.",
            "Only the bounded set of recovered function analyses participates; calls to unanalysed functions remain unknown.",
        ],
    }
