import platform
import shutil
import subprocess
import tempfile
import unittest

import pytest
from pathlib import Path

from reverse_forge.analysis_orchestrator import (
    AnalysisCommandRegistry, AnalysisState, ResourceBudgetExceeded,
)
from reverse_forge.datalog_vsa_engine import DatalogVSAEngine


class TestDatalogVSASoundness(unittest.TestCase):
    def test_unknown_index_register_does_not_receive_invented_bounds(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [(0x401000, "jmp", "[0x402000 + rax*8]")],
            memory_table={0x402000: 0x401100, 0x402008: 0x401120},
        )
        self.assertEqual(report.indirect_call_targets, {})
        self.assertEqual(
            report.unresolved_indirect_targets[0x401000][0]["reason"],
            "unbounded_index_register",
        )

    def test_missing_jump_table_contents_are_not_reported_as_code_targets(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "and", "rax, 3"),
                (0x401004, "jmp", "[0x402000 + rax*8]"),
            ]
        )
        self.assertEqual(report.indirect_call_targets, {})
        unresolved = report.unresolved_indirect_targets[0x401004]
        self.assertEqual(len(unresolved), 4)
        self.assertTrue(all(item["reason"] == "memory_value_unavailable" for item in unresolved))
        self.assertNotIn(0x402000, report.discovered_functions)

    def test_explicit_jump_table_values_resolve_and_subregister_aliases_match(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "and", "eax, 3"),
                (0x401004, "jmp", "[0x402000 + rax*8]"),
            ],
            initial_bounds={"rax": (0, 15)},
            memory_table={
                0x402000: 0x401100,
                0x402008: 0x401120,
                0x402010: 0x401140,
                0x402018: 0x401160,
            },
        )
        self.assertEqual(
            report.indirect_call_targets[0x401004],
            [0x401100, 0x401120, 0x401140, 0x401160],
        )

    def test_unsupported_memory_load_kills_stale_pointer_value(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "mov", "rax, 0x401200"),
                (0x401005, "mov", "rcx, [0x402000 + rax*8]"),
                (0x40100C, "call", "rcx"),
            ]
        )
        self.assertEqual(report.indirect_call_targets, {})
        self.assertFalse(any(target == 0x401200
                             for targets in report.indirect_call_targets.values()
                             for target in targets))

    def test_unresolved_indexed_memory_write_kills_stale_destination(self):
        report = DatalogVSAEngine().analyze_instruction_facts([
            (0x401000, "mov", "rax, 0x401234"),
            (0x401005, "mov", "rax, [rbx + rcx*8]"),
            (0x40100C, "call", "rax"),
        ])
        self.assertEqual(report.indirect_call_targets, {})
        self.assertTrue(any(
            item.get("reason") == "unknown_or_non_singleton_base_register"
            for rows in report.unresolved_indirect_targets.values()
            for item in rows
        ))

    def test_register_indirect_call_does_not_dereference_the_register_value(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "mov", "rax, 0x402000"),
                (0x401005, "call", "rax"),
            ],
            memory_table={0x402000: 0x401234},
        )
        self.assertEqual(report.indirect_call_targets[0x401005], [0x402000])

    def test_unknown_indirect_register_is_reported_unresolved(self):
        report = DatalogVSAEngine().analyze_instruction_facts([
            (0x401000, "call", "rax"),
        ])
        self.assertEqual(report.indirect_call_targets, {})
        self.assertEqual(
            report.unresolved_indirect_targets[0x401000][0]["reason"],
            "indirect_target_register_value_unknown",
        )

    def test_partial_register_writes_do_not_preserve_full_width_pointer_facts(self):
        cases = [
            [
                (0x401000, "mov", "rax, 0x401234"),
                (0x401005, "mov", "ax, 0x40"),
                (0x401008, "call", "rax"),
            ],
            [
                (0x401000, "mov", "rax, 0x401234"),
                (0x401005, "xor", "al, al"),
                (0x401008, "call", "rax"),
            ],
            [
                (0x401000, "mov", "rax, 0x401234"),
                (0x401005, "mov", "rbx, al"),
                (0x401008, "call", "rbx"),
            ],
        ]
        for instructions in cases:
            with self.subTest(instructions=instructions):
                report = DatalogVSAEngine().analyze_instruction_facts(instructions)
                self.assertEqual(report.indirect_call_targets, {})

    def test_32bit_arithmetic_wraparound_does_not_emit_unbounded_pointer(self):
        report = DatalogVSAEngine().analyze_instruction_facts([
            (0x401000, "mov", "eax, 0xffffffff"),
            (0x401005, "add", "eax, 1"),
            (0x401008, "call", "rax"),
        ])
        self.assertEqual(report.indirect_call_targets, {})
        self.assertTrue(any(
            item.get("reason") == "32bit_register_wraparound_not_modeled"
            for rows in report.unresolved_indirect_targets.values()
            for item in rows
        ))

    def test_32bit_register_source_is_not_copied_from_wide_value(self):
        report = DatalogVSAEngine().analyze_instruction_facts([
            (0x401000, "mov", "rax, 0x100000000"),
            (0x401005, "mov", "rbx, eax"),
            (0x401008, "call", "rbx"),
        ])
        self.assertEqual(report.indirect_call_targets, {})
        self.assertTrue(any(
            item.get("reason") == "32bit_source_projection_not_modeled"
            for rows in report.unresolved_indirect_targets.values()
            for item in rows
        ))

    def test_32bit_scaled_index_does_not_reuse_wide_register_value(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "mov", "rax, 0x100000000"),
                (0x401005, "jmp", "[0x402000 + eax*8]"),
            ],
            memory_table={0x402000: 0x401200},
        )
        self.assertEqual(report.indirect_call_targets, {})
        self.assertEqual(
            report.unresolved_indirect_targets[0x401005][0]["reason"],
            "unbounded_index_register",
        )

    def test_scaled_jump_table_enumeration_budget_does_not_emit_partial_targets(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [(0x401000, "jmp", "[0x402000 + rax*8]")],
            initial_bounds={"rax": (0, 100)},
        )
        self.assertEqual(report.indirect_call_targets, {})
        self.assertEqual(
            report.unresolved_indirect_targets[0x401000][0]["reason"],
            "value_set_enumeration_budget_exceeded",
        )

    def test_target_enumeration_budget_does_not_emit_partial_targets(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [(0x401000, "call", "rax")],
            initial_bounds={"rax": (0, 100)},
        )
        self.assertEqual(report.indirect_call_targets, {})
        self.assertEqual(
            report.unresolved_indirect_targets[0x401000][0]["reason"],
            "value_set_enumeration_budget_exceeded",
        )

    def test_nonzeroing_xor_kills_stale_pointer_value(self):
        report = DatalogVSAEngine().analyze_instruction_facts(
            [
                (0x401000, "mov", "rax, 0x401200"),
                (0x401005, "xor", "rax, rbx"),
                (0x401008, "call", "rax"),
            ]
        )
        self.assertEqual(report.indirect_call_targets, {})

    @unittest.skipUnless(
        platform.system() == "Linux" and shutil.which("gcc"),
        "requires Linux GCC to build the deterministic ELF fixture",
    )
    def test_compiled_elf_register_indirect_call_reaches_investigation_queue(self):
        from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

        fixture_source = Path(__file__).parent / "fixtures" / "vsa_indirect_call.S"
        with tempfile.TemporaryDirectory(prefix="morrow-vsa-") as tmp:
            binary = Path(tmp) / "vsa-indirect-call"
            subprocess.run(
                [
                    shutil.which("gcc"),
                    "-nostdlib",
                    "-no-pie",
                    "-Wl,-e,_start",
                    str(fixture_source),
                    "-o",
                    str(binary),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            # Static-only qualification: the generated executable is read by the
            # analysis pipeline and is never launched as a process.
            state = AnalysisOrchestrator(str(binary)).run()

        self.assertIn("analyze_value_sets", state.completed_commands)
        self.assertIn("validate_value_set_targets", state.completed_commands)
        candidates = state.facts["validated_value_set_analysis"]["candidates"]
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        self.assertEqual(candidate["flow_kind"], "indirect_call_candidate")
        self.assertEqual(
            candidate["structural_validation"]["classification"],
            "matches_recovered_function_entry",
        )
        self.assertFalse(candidate["authoritative_cfg_edge"])
        self.assertEqual(
            state.facts["investigation_focus"]["selected_target"]["kind"],
            "indirect_control_flow_candidate",
        )
        self.assertEqual(
            state.facts["investigation_focus"]["selected_target"]["metadata"]["target_va"],
            candidate["target_va"],
        )

    def test_indirect_call_through_register_is_reported_as_candidate(self):
        state = AnalysisState(target_path="fixture", sha256="abc", size=1)
        state.facts["metadata"] = {"sections": [{
            "name": ".text", "virtual_address": "0x401000",
            "size": 0x2000, "executable": True,
        }]}
        state.facts["function_analyses"] = [{
            "name": "dispatch",
            "va": "0x401000",
            "arch": "x64",
            "instructions": [
                {"va": "0x401000", "mnem": "mov", "ops": "eax, 0x401234"},
                {"va": "0x401005", "mnem": "call", "ops": "rax"},
                {"va": "0x40100A", "mnem": "ret", "ops": ""},
            ],
        }]
        result = AnalysisCommandRegistry._analyze_value_sets(state)["value_set_analysis"]
        self.assertEqual(result["status"], "analyzed")
        self.assertEqual(result["candidate_count"], 1)
        candidate = result["candidates"][0]
        self.assertEqual(candidate["target_va"], "0x401234")
        self.assertEqual(candidate["flow_kind"], "indirect_call_candidate")
        self.assertEqual(candidate["target_region_check"], "inside_recovered_executable_section")
        self.assertEqual(candidate["executable_section"], ".text")
        self.assertFalse(candidate["authoritative_cfg_edge"])
        self.assertEqual(
            candidate["validation_status"],
            "candidate_requires_code_range_and_control_flow_validation",
        )

        state.facts["value_set_analysis"] = result
        state.facts["functions"] = [{"name": "target_fn", "va": "0x401234", "size": 32}]
        validated = AnalysisCommandRegistry._validate_value_set_targets(state)["validated_value_set_analysis"]
        self.assertEqual(
            validated["candidates"][0]["structural_validation"]["classification"],
            "matches_recovered_function_entry",
        )
        self.assertFalse(validated["candidates"][0]["authoritative_cfg_edge"])
        state.facts["validated_value_set_analysis"] = validated
        state.facts["strings"] = {}
        state.facts["xrefs"] = []
        graph = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        self.assertTrue(any(
            edge["kind"] == "candidate_indirect_target"
            and edge["provenance"]["authoritative_cfg_edge"] is False
            for edge in graph["edges"]
        ))
        self.assertFalse(any(
            edge["kind"] == "calls" and edge["target"] == "function:0x401234"
            for edge in graph["edges"]
        ))

        state.facts["evidence_graph"] = graph
        query = AnalysisCommandRegistry._query_evidence_graph(state)["evidence_queries"]
        state.facts["evidence_queries"] = query
        self.assertEqual(query["summary"]["indirect_target_candidates"], 1)
        self.assertEqual(query["indirect_target_candidates"][0]["target_va"], "0x401234")
        self.assertEqual(
            query["indirect_target_candidates"][0]["structural_validation"]["classification"],
            "matches_recovered_function_entry",
        )
        queue = AnalysisCommandRegistry._prioritize_investigations(state)["investigation_targets"]
        self.assertEqual(queue["targets"][0]["kind"], "indirect_control_flow_candidate")
        self.assertEqual(queue["targets"][0]["metadata"]["target_va"], "0x401234")
        state.facts["investigation_targets"] = queue
        focus = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(focus["selected_target"]["kind"], "indirect_control_flow_candidate")
        self.assertIn("STATIC VALUE-SET ANALYSIS", state.context_packet())


if __name__ == "__main__":
    unittest.main()


def _branch_join_cfg():
    return [
        {
            "addr": "0x1000",
            "successors": ["0x1010", "0x1020"],
            "insns": [
                {"va": "0x1000", "mnem": "test", "ops": "edi, edi"},
                {"va": "0x1002", "mnem": "je", "ops": "0x1020"},
            ],
        },
        {
            "addr": "0x1010",
            "successors": ["0x1030"],
            "insns": [
                {"va": "0x1010", "mnem": "mov", "ops": "rax, 0x401100"},
                {"va": "0x1017", "mnem": "jmp", "ops": "0x1030"},
            ],
        },
        {
            "addr": "0x1020",
            "successors": ["0x1030"],
            "insns": [
                {"va": "0x1020", "mnem": "mov", "ops": "rax, 0x401200"},
            ],
        },
        {
            "addr": "0x1030",
            "successors": [],
            "insns": [
                {"va": "0x1030", "mnem": "call", "ops": "rax"},
            ],
        },
    ]


def test_cfg_vsa_joins_branch_values_and_resolves_complete_target_set():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    report = DatalogVSAEngine().analyze_cfg_facts(
        _branch_join_cfg(), entry_va=0x1000
    )

    assert report.cfg_analysis["enabled"] is True
    assert report.cfg_analysis["converged"] is True
    assert report.indirect_call_targets[0x1030] == [0x401100, 0x401200]
    assert report.unresolved_indirect_targets == {}


def test_cfg_vsa_drops_register_missing_on_one_predecessor():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    blocks = _branch_join_cfg()
    blocks[2]["insns"] = [
        {"va": "0x1020", "mnem": "nop", "ops": ""},
    ]
    report = DatalogVSAEngine().analyze_cfg_facts(blocks, entry_va=0x1000)

    assert 0x1030 not in report.indirect_call_targets
    assert report.unresolved_indirect_targets[0x1030][0]["reason"] == (
        "indirect_target_register_value_unknown"
    )


def test_cfg_vsa_loop_growth_widens_register_to_unknown():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    blocks = [
        {
            "addr": "0x2000",
            "successors": ["0x2010"],
            "insns": [{"va": "0x2000", "mnem": "mov", "ops": "rax, 0x401000"}],
        },
        {
            "addr": "0x2010",
            "successors": ["0x2010", "0x2020"],
            "insns": [
                {"va": "0x2010", "mnem": "add", "ops": "rax, 8"},
                {"va": "0x2014", "mnem": "jne", "ops": "0x2010"},
            ],
        },
        {
            "addr": "0x2020",
            "successors": [],
            "insns": [{"va": "0x2020", "mnem": "call", "ops": "rax"}],
        },
    ]
    report = DatalogVSAEngine().analyze_cfg_facts(blocks, entry_va=0x2000)

    assert report.cfg_analysis["converged"] is True
    assert report.cfg_analysis["loop_block_count"] >= 1
    assert "rax" in report.cfg_analysis["widened_registers"]["0x2010"]
    assert 0x2020 not in report.indirect_call_targets
    assert report.unresolved_indirect_targets[0x2020][0]["reason"] == (
        "indirect_target_register_value_unknown"
    )


def test_cfg_vsa_iteration_budget_exhaustion_fails_closed():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    report = DatalogVSAEngine().analyze_cfg_facts(
        _branch_join_cfg(), entry_va=0x1000, max_iterations=1
    )

    assert report.cfg_analysis["converged"] is False
    assert report.indirect_call_targets == {}
    assert report.unresolved_indirect_targets[0x1030][0]["reason"] == (
        "cfg_vsa_non_convergence"
    )


def test_cfg_vsa_rejects_unknown_entry_and_malformed_blocks():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    engine = DatalogVSAEngine()
    with pytest.raises(ValueError, match="entry address"):
        engine.analyze_cfg_facts(_branch_join_cfg(), entry_va=0x9999)
    with pytest.raises(ValueError, match="duplicated"):
        engine.analyze_cfg_facts([_branch_join_cfg()[0], _branch_join_cfg()[0]])


def test_vsa_runtime_adapter_uses_recovered_cfg_for_function():
    state = AnalysisState(
        target_path="/tmp/vsa-cfg-fixture.bin",
        sha256="0" * 64,
        size=1,
    )
    instructions = [
        {"va": "0x1000", "mnem": "test", "ops": "edi, edi"},
        {"va": "0x1002", "mnem": "je", "ops": "0x1020"},
        {"va": "0x1010", "mnem": "mov", "ops": "rax, 0x401100"},
        {"va": "0x1017", "mnem": "jmp", "ops": "0x1030"},
        {"va": "0x1020", "mnem": "mov", "ops": "rax, 0x401200"},
        {"va": "0x1030", "mnem": "call", "ops": "rax"},
    ]
    state.facts["function_analyses"] = [{
        "name": "branch_dispatch",
        "va": "0x1000",
        "arch": "x64",
        "instructions": instructions,
        "cfg": _branch_join_cfg(),
    }]
    state.facts["metadata"] = {
        "sections": [{
            "name": ".text",
            "virtual_address": "0x401000",
            "virtual_size": 0x1000,
            "executable": True,
        }]
    }

    result = AnalysisCommandRegistry._analyze_value_sets(state)

    result = result["value_set_analysis"]
    assert result["analysis_mode"] == "bounded_cfg_aware_x64_vsa_candidate_analysis"
    assert result["cfg_function_count"] == 1
    assert result["candidate_count"] == 2
    assert {row["target_value"] for row in result["candidates"]} == {
        0x401100, 0x401200
    }
    assert all(row["authoritative_cfg_edge"] is False for row in result["candidates"])


@pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("gcc"),
    reason="requires Linux GCC to compile deterministic ELF fixture",
)
def test_compiled_elf_cfg_join_recovers_both_indirect_call_candidates():
    from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

    fixture_source = Path(__file__).parent / "fixtures" / "vsa_cfg_join.S"
    with tempfile.TemporaryDirectory(prefix="morrow-vsa-cfg-") as tmp:
        binary = Path(tmp) / "vsa-cfg-join"
        subprocess.run(
            [
                shutil.which("gcc"),
                "-nostdlib",
                "-no-pie",
                "-Wl,-e,_start",
                str(fixture_source),
                "-o",
                str(binary),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        # Static-only qualification: compile and inspect; never execute target.
        state = AnalysisOrchestrator(str(binary)).run()

    assert "analyze_value_sets" in state.completed_commands
    value_sets = state.facts["value_set_analysis"]
    assert value_sets["analysis_mode"] == "bounded_cfg_aware_x64_vsa_candidate_analysis"
    assert value_sets["cfg_function_count"] >= 1
    candidates = [
        row for row in value_sets["candidates"]
        if row["mnemonic"] in {"call", "callq"}
    ]
    assert len(candidates) == 2
    validated = state.facts["validated_value_set_analysis"]["candidates"]
    assert {
        row["structural_validation"]["matched_function"] for row in validated
    } == {"target_a", "target_b"}
    assert all(row["authoritative_cfg_edge"] is False for row in candidates)
    assert all(row["authoritative_cfg_edge"] is False for row in validated)


def test_cfg_vsa_records_invalid_and_unknown_successor_edges():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    blocks = _branch_join_cfg()
    blocks[0]["successors"] = ["malformed-address", "0x9999"]
    report = DatalogVSAEngine().analyze_cfg_facts(blocks, entry_va=0x1000)
    assert report.cfg_analysis["invalid_successor_count"] == 1
    assert report.cfg_analysis["unknown_successor_count"] == 2


def test_cfg_vsa_rejects_instruction_address_reuse_across_blocks():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    blocks = _branch_join_cfg()
    blocks[1]["insns"][0]["va"] = "0x1000"
    with pytest.raises(ValueError, match="instruction address is duplicated"):
        DatalogVSAEngine().analyze_cfg_facts(blocks, entry_va=0x1000)


def test_strided_interval_rejects_invalid_or_non_finite_domain_shapes():
    from reverse_forge.datalog_vsa_engine import StridedInterval

    with pytest.raises(ValueError, match="zero-stride"):
        StridedInterval(0, 1, 3)
    with pytest.raises(ValueError, match="non-negative"):
        StridedInterval(-1, 0, 4)
    with pytest.raises(TypeError, match="integers"):
        StridedInterval(1, 0, True)


def test_indirect_jump_table_does_not_emit_partial_targets_when_slot_missing():
    report = DatalogVSAEngine().analyze_instruction_facts(
        [(0x401000, "and", "rax, 1"), (0x401004, "jmp", "[0x402000 + rax*8]")],
        memory_table={0x402000: 0x401100},
    )
    assert report.indirect_call_targets == {}
    assert report.unresolved_indirect_targets[0x401004][0]["reason"] == (
        "memory_value_unavailable"
    )


@pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("gcc"),
    reason="requires Linux GCC to compile deterministic ELF relocation fixture",
)
def test_runtime_vsa_uses_elf_relro_relocations_for_indirect_jump_table(monkeypatch):
    import hashlib
    import reverse_forge.analysis_orchestrator as orchestrator_module

    # Force the verified mmap path even for this small fixture so the runtime
    # integration exercises buffer-protocol compatibility without a 257 MiB
    # allocation-heavy fixture.
    monkeypatch.setattr(orchestrator_module, "MAX_TARGET_CACHE_BYTES", 0)

    from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer

    source = Path(__file__).parent / "fixtures" / "vsa_relocated_jump_table.S"
    with tempfile.TemporaryDirectory(prefix="morrow-vsa-relro-") as tmp:
        binary = Path(tmp) / "vsa-relocated-jump-table"
        subprocess.run(
            [
                shutil.which("gcc"),
                "-nostdlib",
                "-pie",
                "-Wl,-z,relro",
                "-Wl,-e,_start",
                str(source),
                "-o",
                str(binary),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        raw = binary.read_bytes()
        indexer = WholeBinaryFunctionIndexer(raw, {})
        symbols = {name: va for va, name in indexer.symtab_symbols.items()}
        jump_table_va = symbols["jump_table"]
        entry = indexer.entry_va
        text_offset, text_size, text_va = indexer.text_range
        instructions = [
            {"va": hex(entry), "mnem": "mov", "ops": "rax, 0"},
            {"va": hex(entry + 4), "mnem": "and", "ops": "rax, 1"},
            {
                "va": hex(entry + 8),
                "mnem": "jmp",
                "ops": f"[{hex(jump_table_va)} + rax*8]",
            },
        ]
        state = AnalysisState(
            target_path=str(binary),
            sha256=hashlib.sha256(raw).hexdigest(),
            size=len(raw),
        )
        state.facts["metadata"] = {
            "sections": [{
                "name": ".text",
                "virtual_address": hex(text_va),
                "virtual_size": text_size,
                "executable": True,
            }]
        }
        state.facts["function_analyses"] = [{
            "name": "_start",
            "va": hex(entry),
            "arch": "x64",
            "instructions": instructions,
            "cfg": [{
                "addr": hex(entry),
                "successors": [],
                "insns": instructions,
            }],
        }]

        result = AnalysisCommandRegistry._analyze_value_sets(state)["value_set_analysis"]

    assert result["immutable_memory_image"]["status"] == "parsed"
    assert result["immutable_memory_image"]["resolved_relocation_count"] == 2
    assert result["limits"]["memory_table_supplied"] is True
    assert result["candidate_count"] == 2
    assert {row["target_value"] for row in result["candidates"]} == {
        symbols["target_a"], symbols["target_b"]
    }
    assert all(row["flow_kind"] == "indirect_jump_candidate" for row in result["candidates"])
    assert all(row["authoritative_cfg_edge"] is False for row in result["candidates"])


def test_vsa_propagates_resource_budget_exhaustion(tmp_path, monkeypatch):
    target = tmp_path / "budget-exhausted.bin"
    target.write_bytes(b"not-an-elf")
    state = AnalysisState(
        target_path=str(target),
        sha256="0" * 64,
        size=target.stat().st_size,
    )

    def exhaust_budget(*_args, **_kwargs):
        raise ResourceBudgetExceeded("target_read_bytes budget exceeded")

    monkeypatch.setattr(state, "read_target_range", exhaust_budget)
    with pytest.raises(ResourceBudgetExceeded):
        AnalysisCommandRegistry._analyze_value_sets(state)


def test_vsa_instruction_budget_rejects_oversized_instruction_stream():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine, VSABudgetExceeded

    with pytest.raises(VSABudgetExceeded, match="instruction_budget_exceeded"):
        DatalogVSAEngine().analyze_instruction_facts(
            [(0x1000 + i, "nop", "") for i in range(5)],
            max_instructions=4,
        )


def test_vsa_instruction_analysis_checks_cooperative_cancellation():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    calls = {"count": 0}

    def cancel():
        calls["count"] += 1
        if calls["count"] >= 2:
            raise RuntimeError("cancelled_for_test")

    instructions = [(0x1000 + i, "nop", "") for i in range(130)]
    with pytest.raises(RuntimeError, match="cancelled_for_test"):
        DatalogVSAEngine().analyze_instruction_facts(
            instructions, cancel_check=cancel
        )


def test_vsa_cfg_analysis_checks_cooperative_cancellation():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    calls = {"count": 0}

    def cancel():
        calls["count"] += 1
        if calls["count"] >= 2:
            raise RuntimeError("cfg_cancelled_for_test")

    blocks = [
        {"addr": hex(0x1000 + i * 0x10), "insns": [
            {"va": hex(0x1000 + i * 0x10), "mnem": "nop", "ops": ""}
        ], "successors": [hex(0x1010 + i * 0x10)] if i < 9 else []}
        for i in range(10)
    ]
    with pytest.raises(RuntimeError, match="cfg_cancelled_for_test"):
        DatalogVSAEngine().analyze_cfg_facts(
            blocks, entry_va=0x1000, cancel_check=cancel
        )


def test_vsa_reports_explicit_resource_metrics():
    from reverse_forge.datalog_vsa_engine import DatalogVSAEngine

    report = DatalogVSAEngine().analyze_instruction_facts([
        (0x1000, "mov", "rax, 0x2000"),
        (0x1005, "call", "rax"),
    ])
    assert report.resource_metrics["instructions_processed"] == 2
    assert report.resource_metrics["relation_facts"] >= 0
    assert report.resource_metrics["datalog_iterations"] >= 1
