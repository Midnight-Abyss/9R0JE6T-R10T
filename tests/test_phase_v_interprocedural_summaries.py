from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry
from reverse_forge.control_flow_recovery import recover_control_flow
from reverse_forge.interprocedural_summaries import recover_interprocedural_summaries


def function(name, va, abi="sysv", instructions=None, return_sites=None, chains=None, sites=None):
    return {
        "name": name, "va": va, "arch": "x64", "abi": abi, "instructions": instructions or [],
        "cfg_register_dataflow": {
            "abi_assumption": abi, "chains": chains or [], "return_sites": return_sites or [],
        },
        "call_site_analysis": {"sites": sites or []},
    }


def ret_site(va, definition, mnemonic="mov", status="must"):
    definitions = [{"register": "rax", "definition_va": definition, "definition_mnemonic": mnemonic}]
    return {
        "return_site_va": va, "return_register": "rax",
        "may_definitions": definitions,
        "must_definitions": definitions if status == "must" else [],
        "status": status, "evidence_level": "heuristic_cfg_reaching_definition",
    }


def chain(register, definition, use):
    return {
        "register": register, "definition_va": definition, "use_va": use,
        "must_reach": True, "reachability": "must_reach", "classification": "must_reach",
    }


def graph_for(*functions):
    return recover_control_flow(list(functions))


def test_cfg_dataflow_emits_return_site_and_entry_parameter_provenance():
    instructions = [
        {"va": "0x1000", "mnem": "mov", "ops": "rax, rdi"},
        {"va": "0x1003", "mnem": "ret", "ops": "", "is_return": True},
    ]
    cfg = [{"addr": "0x1000", "id": 0, "is_entry": True, "successors": [], "insns": instructions}]
    result = AnalysisCommandRegistry._trace_cfg_register_dataflow(cfg, instructions, "x64", "sysv")
    assert result["return_sites"][0]["status"] == "must"
    assert result["return_sites"][0]["must_definitions"][0]["definition_va"] == "0x1000"
    assert any(
        row["definition_va"] == "entry:parameter:0" and row["use_va"] == "0x1000"
        for row in result["chains"]
    )


def test_direct_parameter_to_return_summary():
    callee = function("identity", "0x2000", instructions=[
        {"va": "0x2000", "mnem": "mov", "ops": "rax, rdi"},
        {"va": "0x2003", "mnem": "ret", "is_return": True},
    ], return_sites=[ret_site("0x2003", "0x2000")],
       chains=[chain("rdi", "entry:parameter:0", "0x2000")])
    result = recover_interprocedural_summaries([callee], graph_for(callee))
    summary = result["function_summaries"][0]["return_summary"]
    assert summary["status"] == "resolved"
    assert summary["kind"] == "derived_from_parameters"
    assert summary["parameter_indices"] == [0]


def test_constant_return_summary():
    callee = function("constant", "0x2000", instructions=[
        {"va": "0x2000", "mnem": "mov", "ops": "rax, 0x2a"},
        {"va": "0x2003", "mnem": "ret", "is_return": True},
    ], return_sites=[ret_site("0x2003", "0x2000")])
    result = recover_interprocedural_summaries([callee], graph_for(callee))
    summary = result["function_summaries"][0]["return_summary"]
    assert summary["status"] == "resolved" and summary["kind"] == "constant"
    assert summary["constant"] == "0x2a"


def test_nested_call_composes_callee_parameter_to_caller_parameter():
    callee = function("identity", "0x2000", instructions=[
        {"va": "0x2000", "mnem": "mov", "ops": "rax, rdi"},
        {"va": "0x2003", "mnem": "ret", "is_return": True},
    ], return_sites=[ret_site("0x2003", "0x2000")],
       chains=[chain("rdi", "entry:parameter:0", "0x2000")])
    caller = function("wrapper", "0x1000", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rdi, rsi"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
        {"va": "0x100a", "mnem": "ret", "is_return": True},
    ], return_sites=[ret_site("0x100a", "0x1005", "call_return")],
       chains=[
           chain("rsi", "entry:parameter:1", "0x1000"),
           chain("rdi", "entry:parameter:1", "0x1005"),
       ], sites=[{"va": "0x1005", "resolution": "direct_address", "target_va": "0x2000"}])
    graph = graph_for(caller, callee)
    result = recover_interprocedural_summaries([caller, callee], graph)
    wrapper = next(item for item in result["function_summaries"] if item["function"] == "wrapper")
    assert wrapper["return_summary"]["status"] == "resolved"
    assert wrapper["return_summary"]["kind"] == "parameter"
    assert wrapper["return_summary"]["parameter_index"] == 1
    assert result["summary"]["composed_call_return_flows"] == 1


def test_unverified_indirect_call_does_not_compose():
    caller = function("wrapper", "0x1000", instructions=[
        {"va": "0x1005", "mnem": "call", "ops": "rax"},
        {"va": "0x100a", "mnem": "ret", "is_return": True},
    ], return_sites=[ret_site("0x100a", "0x1005", "call_return")],
       sites=[{"va": "0x1005", "resolution": "executable_address_not_verified_function_entry",
               "target_va": "0x2000"}])
    callee = function("identity", "0x2000", return_sites=[ret_site("0x2003", "entry:parameter:0")])
    result = recover_interprocedural_summaries([caller, callee], graph_for(caller, callee))
    wrapper = next(item for item in result["function_summaries"] if item["function"] == "wrapper")
    assert wrapper["return_summary"]["status"] == "unresolved"


def test_unknown_abi_does_not_seed_or_summarize_parameters():
    callee = function("identity", "0x2000", abi=None,
        instructions=[{"va": "0x2000", "mnem": "mov", "ops": "rax, rdi"}],
        return_sites=[ret_site("0x2003", "0x2000")],
        chains=[chain("rdi", "entry:parameter:0", "0x2000")])
    result = recover_interprocedural_summaries([callee], graph_for(callee), abi=None)
    summary = result["function_summaries"][0]["return_summary"]
    assert summary["status"] == "unresolved"


def test_ambiguous_return_definition_stays_ambiguous():
    callee = function("ambiguous", "0x2000", return_sites=[
        ret_site("0x2003", "0x2000", status="ambiguous")
    ])
    result = recover_interprocedural_summaries([callee], graph_for(callee))
    assert result["function_summaries"][0]["return_sites"][0]["status"] == "ambiguous"


def test_recursive_summary_iteration_is_bounded():
    a = function("a", "0x1000", return_sites=[ret_site("0x1005", "0x1002", "call_return")],
        sites=[{"va": "0x1002", "resolution": "direct_address", "target_va": "0x2000"}])
    b = function("b", "0x2000", return_sites=[ret_site("0x2005", "0x2002", "call_return")],
        sites=[{"va": "0x2002", "resolution": "direct_address", "target_va": "0x1000"}])
    result = recover_interprocedural_summaries([a, b], graph_for(a, b), max_iterations=3)
    assert result["summary"]["fixed_point_iterations"] <= 3
    assert result["summary"]["unresolved_recursive_return_sites"] == 2
    assert all(item["return_summary"]["status"] == "unresolved" for item in result["function_summaries"])


def test_disagreeing_return_sites_are_not_collapsed():
    callee = function("multi", "0x2000", return_sites=[
        ret_site("0x2003", "0x2000"),
        ret_site("0x2010", "0x2010"),
    ], instructions=[
        {"va": "0x2000", "mnem": "mov", "ops": "rax, 1"},
        {"va": "0x2010", "mnem": "mov", "ops": "rax, 2"},
    ])
    result = recover_interprocedural_summaries([callee], graph_for(callee))
    assert result["function_summaries"][0]["return_summary"]["status"] == "path_dependent_or_partial"
