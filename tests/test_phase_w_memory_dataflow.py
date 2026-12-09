import unittest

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

    def test_rsp_relative_memory_remains_unresolved(self):
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rsp + 0x20], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rbx, qword ptr [rsp + 0x20]"},
        ]
        result = analyze_memory_dataflow(fn(instructions))
        self.assertEqual(result["summary"]["unknown_accesses"], 2)
        self.assertTrue(all(item["location_kind"] == "stack_pointer_unstable" for item in result["accesses"]))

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
