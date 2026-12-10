from reverse_forge.memory_dataflow import analyze_memory_dataflow
from reverse_forge.stack_delta_analysis import analyze_cfg_stack_deltas


def _row(va, mnemonic, operands):
    return {"va": hex(va), "mnem": mnemonic, "ops": operands, "arch": "x64"}


def _function(rows, blocks=None, va=0x1000):
    if blocks is None:
        blocks = [{
            "addr": hex(va),
            "is_entry": True,
            "successors": [],
            "insns": rows,
        }]
    return {
        "name": "stack_fixture",
        "va": hex(va),
        "arch": "x64",
        "instructions": rows,
        "cfg": blocks,
    }


def test_rsp_access_is_normalized_to_frame_pointer_coordinate_and_aliases_rbp():
    rows = [
        _row(0x1000, "push", "rbp"),
        _row(0x1001, "mov", "rbp, rsp"),
        _row(0x1004, "sub", "rsp, 0x20"),
        _row(0x1008, "mov", "qword ptr [rsp+0x10], rax"),
        _row(0x100C, "mov", "rbx, qword ptr [rbp-0x10]"),
        _row(0x1010, "leave", ""),
        _row(0x1011, "ret", ""),
    ]
    function = _function(rows)
    report = analyze_cfg_stack_deltas(function)
    access_state = report["instruction_states"]["0x1008"]
    assert access_state["rsp_delta"] == -40
    assert access_state["rbp_delta"] == -8

    memory = analyze_memory_dataflow(function)
    rsp_store = next(row for row in memory["accesses"] if row["site_va"] == "0x1008")
    rbp_load = next(row for row in memory["accesses"] if row["site_va"] == "0x100c")
    assert rsp_store["resolution"] == "resolved"
    assert rsp_store["offset"] == -16
    assert rsp_store["stack_base"] == "rbp"
    assert rbp_load["resolution"] == "resolved"
    assert rbp_load["offset"] == -16
    assert any(
        row["left_access"] == rsp_store["id"] and row["right_access"] == rbp_load["id"]
        for row in memory["aliases"]
    )


def test_rsp_without_frame_pointer_uses_entry_rsp_coordinate():
    rows = [
        _row(0x1000, "sub", "rsp, 0x20"),
        _row(0x1004, "mov", "qword ptr [rsp+0x8], rax"),
    ]
    memory = analyze_memory_dataflow(_function(rows))
    access = next(row for row in memory["accesses"] if row["site_va"] == "0x1004")
    assert access["resolution"] == "resolved"
    assert access["offset"] == -24
    assert access["stack_base"] == "entry_rsp"


def test_cfg_join_preserves_identical_stack_delta():
    rows = [
        _row(0x1000, "test", "edi, edi"),
        _row(0x1010, "sub", "rsp, 0x20"),
        _row(0x1014, "jmp", "0x1030"),
        _row(0x1020, "sub", "rsp, 0x20"),
        _row(0x1024, "jmp", "0x1030"),
        _row(0x1030, "mov", "qword ptr [rsp+0x8], rax"),
    ]
    blocks = [
        {"addr": "0x1000", "is_entry": True, "successors": ["0x1010", "0x1020"], "insns": [rows[0]]},
        {"addr": "0x1010", "successors": ["0x1030"], "insns": rows[1:3]},
        {"addr": "0x1020", "successors": ["0x1030"], "insns": rows[3:5]},
        {"addr": "0x1030", "successors": [], "insns": [rows[5]]},
    ]
    report = analyze_cfg_stack_deltas(_function(rows, blocks))
    assert report["summary"]["converged"] is True
    assert report["instruction_states"]["0x1030"]["rsp_delta"] == -32


def test_cfg_join_with_different_stack_deltas_fails_closed():
    rows = [
        _row(0x1000, "test", "edi, edi"),
        _row(0x1010, "sub", "rsp, 0x20"),
        _row(0x1014, "jmp", "0x1030"),
        _row(0x1020, "sub", "rsp, 0x28"),
        _row(0x1024, "jmp", "0x1030"),
        _row(0x1030, "mov", "qword ptr [rsp+0x8], rax"),
    ]
    blocks = [
        {"addr": "0x1000", "is_entry": True, "successors": ["0x1010", "0x1020"], "insns": [rows[0]]},
        {"addr": "0x1010", "successors": ["0x1030"], "insns": rows[1:3]},
        {"addr": "0x1020", "successors": ["0x1030"], "insns": rows[3:5]},
        {"addr": "0x1030", "successors": [], "insns": [rows[5]]},
    ]
    function = _function(rows, blocks)
    report = analyze_cfg_stack_deltas(function)
    assert report["instruction_states"]["0x1030"]["rsp_known"] is False
    memory = analyze_memory_dataflow(function)
    access = next(row for row in memory["accesses"] if row["site_va"] == "0x1030")
    assert access["resolution"] == "unknown"
    assert access["location_kind"] == "stack_pointer_unstable"


def test_dynamic_stack_allocation_invalidates_rsp_delta():
    rows = [
        _row(0x1000, "sub", "rsp, rax"),
        _row(0x1004, "mov", "qword ptr [rsp+0x8], rbx"),
    ]
    report = analyze_cfg_stack_deltas(_function(rows))
    assert report["instruction_states"]["0x1004"]["rsp_known"] is False


def test_loop_stack_imbalance_invalidates_loop_and_exit_delta():
    rows = [
        _row(0x1000, "jmp", "0x1010"),
        _row(0x1010, "push", "rax"),
        _row(0x1011, "test", "edi, edi"),
        _row(0x1012, "jne", "0x1010"),
        _row(0x1020, "mov", "qword ptr [rsp+0x8], rbx"),
    ]
    blocks = [
        {"addr": "0x1000", "is_entry": True, "successors": ["0x1010"], "insns": [rows[0]]},
        {"addr": "0x1010", "successors": ["0x1010", "0x1020"], "insns": rows[1:4]},
        {"addr": "0x1020", "successors": [], "insns": [rows[4]]},
    ]
    report = analyze_cfg_stack_deltas(_function(rows, blocks))
    assert report["instruction_states"]["0x1010"]["rsp_known"] is False
    assert report["instruction_states"]["0x1020"]["rsp_known"] is False


def test_malformed_cfg_successor_and_iteration_budget_discard_stack_deltas():
    rows = [_row(0x1000, "sub", "rsp, 0x20")]
    malformed = _function(rows, [{
        "addr": "0x1000", "is_entry": True, "successors": ["0x9999"], "insns": rows,
    }])
    assert analyze_cfg_stack_deltas(malformed)["status"] == "invalid_cfg"

    two_blocks = _function(rows + [_row(0x1010, "mov", "qword ptr [rsp+0x8], rax")], [
        {"addr": "0x1000", "is_entry": True, "successors": ["0x1010"], "insns": rows},
        {"addr": "0x1010", "successors": [], "insns": [_row(0x1010, "mov", "qword ptr [rsp+0x8], rax")]},
    ])
    report = analyze_cfg_stack_deltas(two_blocks, max_iterations=1)
    assert report["status"] == "non_converged"
    assert report["instruction_states"] == {}


def test_partial_esp_write_in_x64_invalidates_stack_delta():
    rows = [
        _row(0x1000, "mov", "esp, 0x1000"),
        _row(0x1004, "mov", "qword ptr [rsp+0x8], rax"),
    ]
    report = analyze_cfg_stack_deltas(_function(rows))
    assert report["instruction_states"]["0x1004"]["rsp_known"] is False


def test_compiled_elf_rsp_relative_accesses_are_normalized_in_unified_pipeline():
    import platform
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path

    import pytest

    if platform.system() != "Linux" or not shutil.which("gcc"):
        pytest.skip("requires Linux GCC to compile deterministic ELF fixture")

    from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

    source = Path(__file__).parent / "fixtures" / "rsp_relative_memory.S"
    with tempfile.TemporaryDirectory(prefix="morrow-rsp-frame-") as tmp:
        binary = Path(tmp) / "rsp-relative-memory"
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

    function = next(
        row for row in state.facts["function_analyses"]
        if row.get("memory_dataflow", {}).get("summary", {}).get("rsp_relative_resolved_accesses", 0) > 0
    )
    memory = function["memory_dataflow"]
    rsp_store = next(
        row for row in memory["accesses"]
        if row.get("addressing_register") == "rsp"
    )
    rbp_load = next(
        row for row in memory["accesses"]
        if row.get("site_va") != rsp_store["site_va"]
        and row.get("region") == "stack_frame"
        and row.get("access") == "read"
    )
    assert memory["stack_delta_analysis"]["status"] == "converged"
    assert rsp_store["resolution"] == "resolved"
    assert rsp_store["offset"] == rbp_load["offset"]
    assert rsp_store["stack_base"] == "rbp"
    assert any(
        row["left_access"] == rsp_store["id"] and row["right_access"] == rbp_load["id"]
        for row in memory["aliases"]
    )


def test_duplicate_cfg_block_addresses_discard_stack_deltas():
    rows = [_row(0x1000, "sub", "rsp, 0x20")]
    report = analyze_cfg_stack_deltas(_function(rows, [
        {"addr": "0x1000", "is_entry": True, "successors": [], "insns": rows},
        {"addr": "0x1000", "successors": [], "insns": rows},
    ]))
    assert report["status"] == "invalid_cfg"
    assert report["instruction_states"] == {}


def test_x86_esp_relative_access_uses_four_byte_stack_delta():
    rows = [
        {"va": "0x1000", "mnem": "push", "ops": "ebp", "arch": "x86"},
        {"va": "0x1001", "mnem": "mov", "ops": "ebp, esp", "arch": "x86"},
        {"va": "0x1003", "mnem": "sub", "ops": "esp, 0x10", "arch": "x86"},
        {"va": "0x1006", "mnem": "mov", "ops": "dword ptr [esp+0x4], eax", "arch": "x86"},
    ]
    function = _function(rows)
    function["arch"] = "x86"
    memory = analyze_memory_dataflow(function)
    access = next(row for row in memory["accesses"] if row["site_va"] == "0x1006")
    assert access["resolution"] == "resolved"
    assert access["offset"] == -12
    assert access["stack_base"] == "rbp"


def test_x64_eip_relative_address_size_override_is_exactly_normalized():
    row = {
        "va": "0x100001000",
        "bytes": "678b0500000000",
        "mnem": "mov",
        "ops": "eax, dword ptr [eip + 0x100]",
        "arch": "x64",
    }
    memory = analyze_memory_dataflow(_function([row], va=0x100001000))
    access = memory["accesses"][0]
    assert access["resolution"] == "resolved"
    assert access["location_kind"] == "global_eip_relative"
    assert access["offset"] == 0x1107
    assert access["addressing_register"] == "eip"
    assert access["address_size"] == 32


def test_eip_relative_without_67_prefix_or_exact_instruction_bytes_stays_unknown():
    no_prefix = {
        "va": "0x401000", "bytes": "8b0500000000", "mnem": "mov",
        "ops": "eax, dword ptr [eip + 0x100]", "arch": "x64",
    }
    no_size = {
        "va": "0x401000", "mnem": "mov",
        "ops": "eax, dword ptr [eip + 0x100]", "arch": "x64",
    }
    for row in (no_prefix, no_size):
        memory = analyze_memory_dataflow(_function([row]))
        assert memory["accesses"][0]["resolution"] == "unknown"


def test_compiled_elf_eip_relative_address_size_override_resolves_global():
    import platform
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path

    import pytest

    if platform.system() != "Linux" or not shutil.which("gcc") or not shutil.which("nm"):
        pytest.skip("requires Linux GCC and nm to compile deterministic ELF fixture")

    from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

    source = Path(__file__).parent / "fixtures" / "eip_relative_address32.S"
    with tempfile.TemporaryDirectory(prefix="morrow-eip-rel32-") as tmp:
        binary = Path(tmp) / "eip-relative-address32"
        subprocess.run(
            [
                shutil.which("gcc"), "-nostdlib", "-no-pie", "-Wl,-e,_start",
                str(source), "-o", str(binary),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        nm = subprocess.check_output([shutil.which("nm"), "-n", str(binary)], text=True)
        symbol_line = next(line for line in nm.splitlines() if line.rstrip().endswith(" shared_state"))
        expected_va = int(symbol_line.split()[0], 16)
        state = AnalysisOrchestrator(str(binary)).run(max_steps=100)

    function = next(
        row for row in state.facts["function_analyses"]
        if any(
            access.get("addressing_register") == "eip"
            for access in row.get("memory_dataflow", {}).get("accesses", [])
        )
    )
    access = next(
        row for row in function["memory_dataflow"]["accesses"]
        if row.get("addressing_register") == "eip"
    )
    assert access["resolution"] == "resolved"
    assert access["offset"] == expected_va
    assert access["address_size"] == 32
    assert function["memory_dataflow"]["summary"]["eip_relative_resolved_accesses"] == 1
