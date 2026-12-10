import pytest

from reverse_forge.interprocedural_memory_effects import (
    summarize_interprocedural_memory_effects,
)


def _access(site, access, region, offset, width=8, resolution="resolved"):
    return {
        "id": f"access:{site}",
        "site_va": site,
        "access": access,
        "region": region,
        "offset": offset,
        "width_bytes": width,
        "resolution": resolution,
    }


def _function(name, va, accesses=(), calls=(), call_instructions=None, unknown=0):
    return {
        "name": name,
        "va": va,
        "memory_dataflow": {
            "accesses": list(accesses),
            "summary": {
                "converged": True,
                "pointer_facts_converged": True,
                "unknown_accesses": unknown,
            },
        },
        "call_site_analysis": {"sites": list(calls)},
        "call_instructions": (
            list(call_instructions)
            if call_instructions is not None
            else [{"va": row.get("va")} for row in calls]
        ),
    }


def _function_summary(report, name):
    return next(row for row in report["functions"] if row["name"] == name)


def test_direct_internal_callee_global_effects_propagate_but_stack_stays_local():
    caller = _function(
        "caller",
        "0x1000",
        accesses=[
            _access("0x1004", "read", "global", 0x5000),
            _access("0x1008", "write", "stack_frame", -8),
        ],
        calls=[{"va": "0x100c", "target_va": "0x2000", "resolution": "direct_address"}],
    )
    callee = _function(
        "callee",
        "0x2000",
        accesses=[
            _access("0x2004", "read", "global", 0x5000),
            _access("0x2008", "write", "global", 0x6000, 4),
            _access("0x200c", "write", "stack_frame", -16),
        ],
    )

    report = summarize_interprocedural_memory_effects([caller, callee])
    result = _function_summary(report, "caller")

    assert report["status"] == "bounded"
    assert result["direct_global_reads"][0]["start_va"] == "0x5000"
    assert result["may_global_reads"][0]["start_va"] == "0x5000"
    assert result["may_global_writes"][0]["start_va"] == "0x6000"
    assert result["stack_frame_local"]["writes"][0]["start_offset"] == -8
    assert all(row["start_offset"] != -16 for row in result["stack_frame_local"]["writes"])
    assert result["unknown_callee_effects"] is False
    assert report["call_graph"][0]["edge_kind"] == "direct_call"


def test_external_and_unresolved_calls_preserve_unknown_effects():
    caller = _function(
        "caller",
        "0x1000",
        accesses=[_access("0x1004", "read", "global", 0x5000)],
        calls=[
            {
                "va": "0x1008",
                "target_va": None,
                "resolution": "relocation_resolved_got_symbol",
                "symbol": "memcpy",
            },
            {
                "va": "0x1010",
                "target_va": None,
                "resolution": "indirect_register_unresolved",
            },
        ],
    )
    report = summarize_interprocedural_memory_effects([caller])
    result = _function_summary(report, "caller")

    assert report["status"] == "partial"
    assert result["unknown_callee_effects"] is True
    assert len(result["external_calls"]) == 1
    assert len(result["unresolved_calls"]) == 1
    assert result["may_global_reads"][0]["start_va"] == "0x5000"


def test_recursive_call_graph_reaches_bounded_global_effect_fixpoint():
    first = _function(
        "first",
        "0x1000",
        calls=[{"va": "0x1010", "target_va": "0x2000", "resolution": "direct_address"}],
    )
    second = _function(
        "second",
        "0x2000",
        accesses=[_access("0x2004", "write", "global", 0x7000)],
        calls=[{"va": "0x2010", "target_va": "0x1000", "resolution": "direct_address"}],
    )
    report = summarize_interprocedural_memory_effects([first, second])
    result = _function_summary(report, "first")

    assert report["summary"]["converged"] is True
    assert result["may_global_writes"][0]["start_va"] == "0x7000"
    assert len(report["call_graph"]) == 2


def test_candidate_only_indirect_callee_is_not_promoted_to_call_graph():
    caller = _function("caller", "0x1000")
    callee = _function(
        "candidate_target",
        "0x2000",
        accesses=[_access("0x2004", "write", "global", 0x8000)],
    )
    vsa = {
        "candidates": [{
            "function": "caller",
            "target_va": "0x2000",
            "structural_validation": {
                "classification": "matches_recovered_function_entry"
            },
        }]
    }
    report = summarize_interprocedural_memory_effects(
        [caller, callee], validated_value_set_analysis=vsa
    )
    result = _function_summary(report, "caller")

    assert result["candidate_only_callees"] == ["0x2000"]
    assert result["may_global_writes"] == []
    assert report["call_graph"] == []


def test_unknown_memory_access_and_nonconverged_memory_analysis_are_not_silent():
    function = _function(
        "unknown_memory",
        "0x1000",
        accesses=[
            _access("0x1004", "read", None, None, resolution="unknown"),
        ],
        unknown=1,
    )
    function["memory_dataflow"]["summary"]["pointer_facts_converged"] = False
    report = summarize_interprocedural_memory_effects([function])
    result = _function_summary(report, "unknown_memory")

    assert report["status"] == "partial"
    assert result["unknown_memory_access_count"] >= 1
    assert result["memory_dataflow_converged"] is False


def test_iteration_budget_exhaustion_discards_transitive_claims():
    first = _function(
        "first",
        "0x1000",
        calls=[{"va": "0x1010", "target_va": "0x2000", "resolution": "direct_address"}],
    )
    second = _function(
        "second",
        "0x2000",
        calls=[{"va": "0x2010", "target_va": "0x3000", "resolution": "direct_address"}],
    )
    third = _function(
        "third",
        "0x3000",
        accesses=[_access("0x3004", "write", "global", 0x9000)],
    )
    report = summarize_interprocedural_memory_effects(
        [first, second, third], max_iterations=1
    )
    first_result = _function_summary(report, "first")

    assert report["summary"]["converged"] is False
    assert report["status"] == "partial"
    assert first_result["may_global_writes"] == []
    assert first_result["unknown_callee_effects"] is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_functions": 0},
        {"max_call_sites": 0},
        {"max_iterations": 0},
        {"max_functions": True},
    ],
)
def test_memory_effect_summary_rejects_invalid_budgets(kwargs):
    with pytest.raises(ValueError):
        summarize_interprocedural_memory_effects([], **kwargs)


def test_registry_runner_and_evidence_graph_expose_memory_effect_provenance():
    from reverse_forge.analysis_orchestrator import (
        AnalysisCommandRegistry,
        AnalysisState,
    )

    caller = _function(
        "caller",
        "0x1000",
        accesses=[_access("0x1004", "read", "global", 0x5000)],
    )
    state = AnalysisState(
        target_path="/tmp/memory-effects.bin",
        sha256="0" * 64,
        size=1,
    )
    state.facts["function_analyses"] = [{
        "name": "caller",
        "va": "0x1000",
        "memory_dataflow": caller["memory_dataflow"],
    }]
    output = AnalysisCommandRegistry._summarize_memory_effects(state)
    assert "interprocedural_memory_effects" in output

    state.facts["interprocedural_memory_effects"] = output["interprocedural_memory_effects"]
    graph = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
    assert any(node["type"] == "global_memory_range" for node in graph["nodes"])
    assert any(edge["kind"] == "may_read_global" for edge in graph["edges"])


def test_interprocedural_memory_summary_marks_unanalysed_internal_target_unknown():
    caller = _function(
        "caller",
        "0x1000",
        calls=[{"va": "0x1004", "target_va": "0x9000", "resolution": "direct_address"}],
    )
    report = summarize_interprocedural_memory_effects([caller])
    result = _function_summary(report, "caller")
    assert result["unknown_callee_effects"] is True
    assert result["unresolved_calls"][0]["target_va"] == "0x9000"


@pytest.mark.skipif(
    __import__("platform").system() != "Linux"
    or not __import__("shutil").which("gcc"),
    reason="requires Linux GCC to compile deterministic ELF fixture",
)
def test_compiled_elf_interprocedural_global_write_propagates_to_caller():
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path

    from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

    source = Path(__file__).parent / "fixtures" / "interproc_memory_effects.S"
    with tempfile.TemporaryDirectory(prefix="morrow-interproc-memory-") as tmp:
        binary = Path(tmp) / "interproc-memory-effects"
        subprocess.run(
            [
                shutil.which("gcc"),
                "-nostdlib",
                "-no-pie",
                "-Wl,-e,_start",
                str(source),
                "-o",
                str(binary),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        state = AnalysisOrchestrator(str(binary)).run(max_steps=100)

    effects = state.facts["interprocedural_memory_effects"]
    caller = _function_summary(effects, "caller")
    callee = _function_summary(effects, "callee")
    assert callee["direct_global_writes"]
    assert caller["may_global_writes"] == callee["direct_global_writes"]
    assert caller["direct_internal_callees"]
    assert caller["unknown_callee_effects"] is False
    assert any(
        edge["kind"] == "may_write_global"
        and edge["source"] == "function:caller"
        for edge in state.facts["evidence_graph"]["edges"]
    )
