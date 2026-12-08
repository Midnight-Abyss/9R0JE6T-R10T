from reverse_forge.control_flow_recovery import recover_control_flow
from reverse_forge.interprocedural_dataflow import recover_interprocedural_dataflow


def fn(name, va, abi="sysv", instructions=None, chains=None, sites=None):
    return {
        "name": name, "va": va, "size": 0x40, "arch": "x64", "abi": abi,
        "instructions": instructions or [], "cfg": [],
        "cfg_register_dataflow": {"chains": chains or []},
        "call_site_analysis": {"sites": sites or []},
    }


def call_site(target="0x2000", resolution="direct_address"):
    return {"va": "0x1005", "resolution": resolution, "target_va": target}


def chain(register="rdi", definition="0x1000", use="0x1005", must=True):
    label = "must_reach" if must else "may_reach"
    return {"register": register, "definition_va": definition, "use_va": use,
            "definition_mnemonic": "mov", "must_reach": must,
            "reachability": label, "classification": label}


def analyze(caller, callee):
    graph = recover_control_flow([caller, callee])
    return recover_interprocedural_dataflow([caller, callee], graph)


def test_sysv_constant_argument_has_instruction_provenance():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rdi, 0x41"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain()], sites=[call_site()])
    arg = analyze(caller, fn("callee", "0x2000"))["argument_flows"][0]["argument_flows"][0]
    assert arg["status"] == "must_propagate"
    assert arg["value_kind"] == "constant" and arg["source_operand"] == "0x41"
    assert arg["provenance"]["instruction_va"] == "0x1000"


def test_windows_x64_uses_rcx_not_sysv_rdi():
    caller = fn("caller", "0x1000", abi="win64", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rcx, rbx"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain("rcx")], sites=[call_site()])
    arg = analyze(caller, fn("callee", "0x2000", abi="win64"))["argument_flows"][0]["argument_flows"][0]
    assert arg["register"] == "rcx" and arg["status"] == "must_propagate"
    assert arg["callee_parameter_register"] == "rcx"


def test_aapcs64_uses_x0():
    caller = fn("caller", "0x1000", abi="aapcs64", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "x0, x1"},
        {"va": "0x1005", "mnem": "bl", "ops": "0x2000"},
    ], chains=[chain("x0")], sites=[call_site()])
    arg = analyze(caller, fn("callee", "0x2000", abi="aapcs64"))["argument_flows"][0]["argument_flows"][0]
    assert arg["register"] == "x0"


def test_unknown_abi_does_not_guess_registers():
    caller = fn("caller", "0x1000", abi=None, instructions=[
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain()], sites=[call_site()])
    result = analyze(caller, fn("callee", "0x2000"))
    assert result["argument_flows"][0]["status"] == "unknown_abi"
    assert result["summary"]["must_propagated_arguments"] == 0


def test_unverified_indirect_target_is_not_propagated():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1005", "mnem": "call", "ops": "rax"},
    ], chains=[chain()], sites=[call_site("0x2000", "executable_address_not_verified_function_entry")])
    graph = recover_control_flow([caller, fn("callee", "0x2000")])
    result = recover_interprocedural_dataflow([caller, fn("callee", "0x2000")], graph)
    assert result["argument_flows"] == []
    assert result["summary"]["verified_internal_call_edges_analyzed"] == 0


def test_multiple_reaching_definitions_are_ambiguous():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rdi, rbx"},
        {"va": "0x1002", "mnem": "mov", "ops": "rdi, rcx"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain(definition="0x1000"), chain(definition="0x1002")], sites=[call_site()])
    result = analyze(caller, fn("callee", "0x2000"))
    assert result["argument_flows"][0]["argument_flows"][0]["status"] == "ambiguous"
    assert result["summary"]["must_propagated_arguments"] == 0


def test_missing_callsite_definition_is_unresolved():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], sites=[call_site()])
    result = analyze(caller, fn("callee", "0x2000"))
    assert result["argument_flows"][0]["argument_flows"][0]["status"] == "unresolved"


def test_stack_memory_provenance_is_not_mislabeled_as_constant():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rdi, qword ptr [rbp - 0x8]"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain()], sites=[call_site()])
    arg = analyze(caller, fn("callee", "0x2000"))["argument_flows"][0]["argument_flows"][0]
    assert arg["value_kind"] == "stack_slot"
    assert arg["binding_status"] == "must_propagate_to_formal_parameter"


def test_validated_indirect_call_can_propagate():
    caller = fn("caller", "0x1000", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rdi, rbx"},
        {"va": "0x1005", "mnem": "call", "ops": "rax"},
    ], chains=[chain()], sites=[call_site("0x2000", "validated_function_entry")])
    result = analyze(caller, fn("callee", "0x2000"))
    assert result["argument_flows"][0]["call_kind"] == "validated_indirect_call"
    assert result["summary"]["must_propagated_arguments"] == 1


def test_recursive_scc_is_reported_without_unbounded_iteration():
    a = fn("a", "0x1000", sites=[
        {"va": "0x1005", "resolution": "direct_address", "target_va": "0x2000"}])
    b = fn("b", "0x2000", sites=[
        {"va": "0x2005", "resolution": "direct_address", "target_va": "0x1000"}])
    graph = recover_control_flow([a, b])
    result = recover_interprocedural_dataflow([a, b], graph)
    assert result["recursive_components"] == [["a", "b"]]
    assert result["summary"]["recursive_component_count"] == 1
    assert result["summary"]["return_value_flows_proven"] == 0



def test_caller_and_callee_abi_must_match():
    caller = fn("caller", "0x1000", abi="win64", instructions=[
        {"va": "0x1000", "mnem": "mov", "ops": "rcx, rbx"},
        {"va": "0x1005", "mnem": "call", "ops": "0x2000"},
    ], chains=[chain("rcx")], sites=[call_site()])
    result = analyze(caller, fn("callee", "0x2000", abi="sysv"))
    assert result["argument_flows"][0]["status"] == "unknown_or_mismatched_abi"
    assert result["summary"]["must_propagated_arguments"] == 0
