import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from reverse_forge.memory_dataflow import analyze_memory_dataflow


def fn(instructions, cfg=None, arch="x64", name="fixture"):
    return {
        "name": name,
        "arch": arch,
        "instructions": instructions,
        "cfg": cfg if cfg is not None else [{"addr": "0x1000", "successors": [], "insns": instructions}],
    }


class TestPhaseWMemoryDataflow(unittest.TestCase):
    def test_frame_store_reaches_exact_load(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["reaching_status"], "must_reach")
        self.assertEqual(load["must_reaching_definition"], "fixture:0x1000")
        self.assertTrue(result["summary"]["converged"])

    def test_overlapping_partial_store_kills_prior_bytes(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "dword ptr [rbp - 0x4], ebx"},
            {"va": "0x1008", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["reaching_status"], "ambiguous_may_reach")
        self.assertEqual(set(load["reaching_definitions"]), {"fixture:0x1000", "fixture:0x1004"})

    def test_cfg_join_reports_may_not_must(self):
        blocks = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"], "insns": []},
            {"addr": "0x1010", "successors": ["0x1030"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": ["0x1030"], "insns": [{"va": "0x1020"}]},
            {"addr": "0x1030", "successors": [], "insns": [{"va": "0x1030"}]},
        ]
        instructions = [
            {"va": "0x1010", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1020", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rbx"},
            {"va": "0x1030", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions, blocks))
        load = next(item for item in result["accesses"] if item["site_va"] == "0x1030" and item["access"] == "read")
        self.assertEqual(load["reaching_status"], "ambiguous_may_reach")
        self.assertEqual(set(load["reaching_definitions"]), {"fixture:0x1010", "fixture:0x1020"})
        self.assertIsNone(load["must_reaching_definition"])

    def test_partial_initialization_is_not_full_definition(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "dword ptr [rbp - 0x8], eax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["reaching_status"], "partially_defined")

    def test_unknown_pointer_store_clobbers_must_evidence(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "qword ptr [rdi], rbx"},
            {"va": "0x1008", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["site_va"] == "0x1008" and item["access"] == "read")
        self.assertEqual(load["reaching_status"], "ambiguous_may_reach")
        self.assertIsNone(load["must_reaching_definition"])

    def test_rsp_relative_memory_uses_entry_rsp_delta_when_stable(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rsp + 0x20], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rbx, qword ptr [rsp + 0x20]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        self.assertEqual(result["summary"]["unknown_accesses"], 0)
        self.assertEqual(result["summary"]["rsp_relative_resolved_accesses"], 2)
        self.assertEqual(
            {row["offset"] for row in result["accesses"]},
            {0x20},
        )
        self.assertTrue(all(item["location_kind"] == "stack_frame" for item in result["accesses"]))
        self.assertTrue(all(item["stack_base"] == "entry_rsp" for item in result["accesses"]))

    def test_same_block_lea_and_copy_resolve_stack_pointer(self):
        instructions = [
            {"va": "0x1000", "mnem": "lea", "ops": "rdi, [rbp - 0x20]"},
            {"va": "0x1004", "mnem": "mov", "ops": "rbx, rdi"},
            {"va": "0x1008", "mnem": "mov", "ops": "dword ptr [rbx + 0x4], eax"},
            {"va": "0x100c", "mnem": "mov", "ops": "ecx, dword ptr [rbp - 0x1c]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["reaching_status"], "must_reach")
        self.assertEqual(load["offset"], -28)

    def test_absolute_global_reference_is_tracked(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "dword ptr [0x404000], eax"},
            {"va": "0x1004", "mnem": "mov", "ops": "ebx, dword ptr [0x404000]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["region"], "global")
        self.assertEqual(load["offset"], 0x404000)
        self.assertEqual(load["reaching_status"], "must_reach")

    def test_layout_candidates_report_widths_without_inventing_types(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "dword ptr [rbp - 0x10], eax"},
            {"va": "0x1004", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rbx"},
            {"va": "0x1008", "mnem": "mov", "ops": "ecx, dword ptr [rbp - 0x10]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        self.assertEqual({item["offset"] for item in result["layout_candidates"]}, {-16, -8})
        self.assertTrue(all(item["type_inference"] == "not_asserted" for item in result["layout_candidates"]))

    def test_unknown_width_store_does_not_claim_must_definition(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "[rbp - 0x8], 1"},
            {"va": "0x1008", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = next(item for item in result["accesses"] if item["site_va"] == "0x1008" and item["access"] == "read")
        self.assertEqual(load["reaching_status"], "ambiguous_may_reach")
        self.assertIsNone(load["must_reaching_definition"])

    def test_rip_relative_load_resolves_exact_effective_global_address(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 8b 05 f9 2f 00 00",
                "mnem": "mov", "ops": "rax, qword ptr [rip + 0x2ff9]",
            },
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = result["accesses"][0]
        self.assertEqual(load["resolution"], "resolved")
        self.assertEqual(load["location_kind"], "global_rip_relative")
        self.assertEqual(load["region"], "global")
        self.assertEqual(load["offset"], 0x4000)

    def test_rip_relative_store_and_load_share_reaching_definition(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 89 05 f9 2f 00 00",
                "mnem": "mov", "ops": "qword ptr [rip + 0x2ff9], rax",
            },
            {
                "va": "0x1007", "bytes": "48 8b 0d f2 2f 00 00",
                "mnem": "mov", "ops": "rcx, qword ptr [rip + 0x2ff2]",
            },
        ]
        result = analyze_memory_dataflow(fn(instructions))
        store = next(item for item in result["accesses"] if item["access"] == "write")
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(store["offset"], 0x4000)
        self.assertEqual(load["offset"], 0x4000)
        self.assertEqual(load["reaching_status"], "must_reach")
        self.assertEqual(load["must_reaching_definition"], f"fixture:{store['site_va']}")

    def test_rip_relative_lea_copy_and_displacement_preserve_global_alias(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 8d 05 f9 2f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x2ff9]",
            },
            {"va": "0x1007", "bytes": "48 89 c3", "mnem": "mov", "ops": "rbx, rax"},
            {"va": "0x100a", "bytes": "48 83 c3 08", "mnem": "add", "ops": "rbx, 8"},
            {"va": "0x100e", "bytes": "48 89 1b", "mnem": "mov", "ops": "qword ptr [rbx], rbx"},
            {
                "va": "0x1011", "bytes": "48 8b 15 f0 2f 00 00",
                "mnem": "mov", "ops": "rdx, qword ptr [rip + 0x2ff0]",
            },
        ]
        result = analyze_memory_dataflow(fn(instructions))
        store = next(item for item in result["accesses"] if item["access"] == "write")
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(store["offset"], 0x4008)
        self.assertEqual(load["offset"], 0x4008)
        self.assertEqual(load["reaching_status"], "must_reach")

    def test_cfg_join_preserves_identical_global_pointer_facts(self):
        instructions = [
            {"va": "0x1000", "mnem": "cmp", "ops": "eax, 0"},
            {
                "va": "0x1010", "bytes": "48 8d 05 e9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1fe9]",
            },
            {
                "va": "0x1020", "bytes": "48 8d 05 d9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1fd9]",
            },
            {"va": "0x1030", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1030"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": ["0x1030"], "insns": [{"va": "0x1020"}]},
            {"addr": "0x1030", "successors": [], "insns": [{"va": "0x1030"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg))
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "resolved")
        self.assertEqual(access["region"], "global")
        self.assertEqual(access["offset"], 0x3000)
        self.assertTrue(result["summary"]["pointer_facts_converged"])

    def test_cfg_join_discards_divergent_global_pointer_facts(self):
        instructions = [
            {"va": "0x1000", "mnem": "cmp", "ops": "eax, 0"},
            {
                "va": "0x1010", "bytes": "48 8d 05 e9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1fe9]",
            },
            {
                "va": "0x1020", "bytes": "48 8d 05 d9 2f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x2fd9]",
            },
            {"va": "0x1030", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1030"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": ["0x1030"], "insns": [{"va": "0x1020"}]},
            {"addr": "0x1030", "successors": [], "insns": [{"va": "0x1030"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg))
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "unknown")
        self.assertEqual(access["location_kind"], "unknown_pointer")
        self.assertEqual(result["summary"]["unknown_accesses"], 1)

    def test_cfg_join_discards_pointer_missing_on_one_predecessor(self):
        instructions = [
            {"va": "0x1000", "mnem": "cmp", "ops": "eax, 0"},
            {
                "va": "0x1010", "bytes": "48 8d 05 e9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1fe9]",
            },
            {"va": "0x1020", "mnem": "nop", "ops": ""},
            {"va": "0x1030", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1030"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": ["0x1030"], "insns": [{"va": "0x1020"}]},
            {"addr": "0x1030", "successors": [], "insns": [{"va": "0x1030"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg))
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "unknown")

    def test_cfg_loop_backedge_preserves_stable_pointer_fact(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 8d 05 f9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1ff9]",
            },
            {"va": "0x1010", "mnem": "nop", "ops": ""},
            {"va": "0x1020", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1010", "0x1020"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": [], "insns": [{"va": "0x1020"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg))
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "resolved")
        self.assertEqual(access["offset"], 0x3000)
        self.assertTrue(result["summary"]["pointer_facts_converged"])

    def test_cfg_loop_that_modifies_pointer_invalidates_loop_exit_alias(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 8d 05 f9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1ff9]",
            },
            {"va": "0x1010", "bytes": "48 83 c0 08", "mnem": "add", "ops": "rax, 8"},
            {"va": "0x1020", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1010", "0x1020"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": [], "insns": [{"va": "0x1020"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg))
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "unknown")
        self.assertTrue(result["summary"]["pointer_facts_converged"])

    def test_pointer_fact_budget_exhaustion_fails_closed(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "48 8d 05 f9 1f 00 00",
                "mnem": "lea", "ops": "rax, [rip + 0x1ff9]",
            },
            {"va": "0x1010", "mnem": "nop", "ops": ""},
            {"va": "0x1020", "bytes": "48 89 18", "mnem": "mov", "ops": "qword ptr [rax], rbx"},
        ]
        cfg = [
            {"addr": "0x1000", "successors": ["0x1010"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1020"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": [], "insns": [{"va": "0x1020"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, cfg=cfg), max_iterations=1)
        access = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(access["resolution"], "unknown")
        self.assertFalse(result["summary"]["pointer_facts_converged"])

    def test_rip_relative_without_exact_instruction_length_stays_unknown(self):
        instructions = [
            {
                "va": "0x1000",
                "mnem": "mov", "ops": "rax, qword ptr [rip + 0x20]",
            },
        ]
        result = analyze_memory_dataflow(fn(instructions))
        load = result["accesses"][0]
        self.assertEqual(load["resolution"], "unknown")
        self.assertEqual(load["location_kind"], "global_candidate")

    def test_eip_relative_is_not_misread_as_x64_rip_relative(self):
        instructions = [
            {
                "va": "0x1000", "bytes": "8b 05 20 00 00 00",
                "mnem": "mov", "ops": "eax, dword ptr [eip + 0x20]",
            },
        ]
        result = analyze_memory_dataflow(fn(instructions, arch="x86"))
        self.assertEqual(result["accesses"][0]["resolution"], "unknown")

    @unittest.skipUnless(
        platform.system() == "Linux" and shutil.which("gcc"),
        "requires Linux GCC to build the deterministic ELF fixture",
    )
    def test_compiled_elf_rip_relative_global_store_reaches_load(self):
        from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

        fixture_source = Path(__file__).parent / "fixtures" / "memory_rip_relative_global.c"
        with tempfile.TemporaryDirectory(prefix="morrow-rip-memory-") as tmp:
            binary = Path(tmp) / "rip-relative-global"
            subprocess.run(
                [
                    shutil.which("gcc"),
                    "-O0",
                    "-g",
                    "-fno-pie",
                    "-no-pie",
                    str(fixture_source),
                    "-o",
                    str(binary),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            # The generated executable is never launched; only static analysis
            # reads its ELF bytes and recovered instruction encodings.
            state = AnalysisOrchestrator(str(binary)).run()

        function = next(
            item for item in state.facts["function_analyses"]
            if item.get("name") == "touch_global"
        )
        memory = function["memory_dataflow"]
        stores = [item for item in memory["accesses"] if item["access"] == "write"]
        loads = [item for item in memory["accesses"] if item["access"] == "read"]
        self.assertEqual(len(stores), 1)
        self.assertEqual(len(loads), 1)
        self.assertEqual(stores[0]["resolution"], "resolved")
        self.assertEqual(loads[0]["resolution"], "resolved")
        self.assertEqual(stores[0]["location_kind"], "global_rip_relative")
        self.assertEqual(loads[0]["location_kind"], "global_rip_relative")
        self.assertEqual(stores[0]["region"], "global")
        self.assertEqual(loads[0]["region"], "global")
        self.assertEqual(stores[0]["offset"], loads[0]["offset"])
        self.assertEqual(loads[0]["reaching_status"], "must_reach")
        self.assertEqual(memory["summary"]["must_reaching_loads"], 1)
        self.assertEqual(memory["summary"]["unknown_accesses"], 0)

    def test_cooperative_cancellation_interrupts_memory_dataflow_traversal(self):
        class StopAnalysis(Exception):
            pass

        checks = {"count": 0}

        def cancel_check():
            checks["count"] += 1
            if checks["count"] >= 8:
                raise StopAnalysis("cancelled")

        instructions = [
            {"va": hex(0x1000 + index * 4), "mnem": "mov",
             "ops": "qword ptr [rbp - 0x8], rax" if index % 2 == 0
             else "rbx, qword ptr [rbp - 0x8]"}
            for index in range(20)
        ]
        with self.assertRaisesRegex(StopAnalysis, "cancelled"):
            analyze_memory_dataflow(fn(instructions), cancel_check=cancel_check)
        self.assertEqual(checks["count"], 8)

    def test_unsupported_architecture_is_explicit(self):
        result = analyze_memory_dataflow(fn([], arch="arm64"))
        self.assertIn("supports x86/x64", result["limitations"][0])

    def test_no_cfg_falls_back_to_single_block(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "dword ptr [rbp - 4], eax"},
            {"va": "0x1004", "mnem": "mov", "ops": "ebx, dword ptr [rbp - 4]"},
        ]
        result = analyze_memory_dataflow({"name": "linear", "arch": "x64", "instructions": instructions})
        self.assertEqual(result["summary"]["must_reaching_loads"], 1)



    def test_alias_relations_distinguish_exact_and_partial_overlap(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rcx, qword ptr [rbp - 0x8]"},
            {"va": "0x1008", "mnem": "mov", "ops": "dword ptr [rbp - 0x4], ebx"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        relations = {item["relation"] for item in result["aliases"]}
        self.assertIn("must_alias", relations)
        self.assertIn("may_alias", relations)

    def test_call_boundary_invalidates_local_pointer_facts(self):
        instructions = [
            {"va": "0x1000", "mnem": "lea", "ops": "rdi, [rbp - 0x20]"},
            {"va": "0x1004", "mnem": "call", "ops": "unknown_target"},
            {"va": "0x1008", "mnem": "mov", "ops": "dword ptr [rdi + 0x4], eax"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        store = next(item for item in result["accesses"] if item["access"] == "write")
        self.assertEqual(store["resolution"], "unknown")
        self.assertEqual(store["location_kind"], "unknown_pointer")

    def test_loop_backedge_is_bounded_and_converges(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1010", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"},
        ]
        blocks = [
            {"addr": "0x1000", "successors": ["0x1010"], "insns": [{"va": "0x1000"}]},
            {"addr": "0x1010", "successors": ["0x1010"], "insns": [{"va": "0x1010"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, blocks))
        self.assertTrue(result["summary"]["converged"])
        self.assertGreaterEqual(result["summary"]["iterations"], 1)

    def test_branch_with_missing_definition_is_not_must_reach(self):
        instructions = [
            {"va": "0x1010", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1030", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"},
        ]
        blocks = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"], "insns": []},
            {"addr": "0x1010", "successors": ["0x1030"], "insns": [{"va": "0x1010"}]},
            {"addr": "0x1020", "successors": ["0x1030"], "insns": []},
            {"addr": "0x1030", "successors": [], "insns": [{"va": "0x1030"}]},
        ]
        result = analyze_memory_dataflow(fn(instructions, blocks))
        load = next(item for item in result["accesses"] if item["access"] == "read")
        self.assertEqual(load["reaching_status"], "ambiguous_may_reach")
        self.assertIsNone(load["must_reaching_definition"])

if __name__ == "__main__":
    unittest.main()
