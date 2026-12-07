import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


class TestPhase13CFGDataflow(unittest.TestCase):
    def test_join_unions_reaching_definitions_from_both_predecessors(self):
        blocks = [
            {"addr": "0x1000", "successors": ["0x1010", "0x1020"]},
            {"addr": "0x1010", "successors": ["0x1030"]},
            {"addr": "0x1020", "successors": ["0x1030"]},
            {"addr": "0x1030", "successors": []},
        ]
        instructions = [
            {"va": "0x1000", "mnem": "test", "ops": "rcx, rcx"},
            {"va": "0x1010", "mnem": "mov", "ops": "rax, 1"},
            {"va": "0x1020", "mnem": "mov", "ops": "rax, 2"},
            {"va": "0x1030", "mnem": "test", "ops": "rax, rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        reaching = {
            chain["definition_va"] for chain in result["chains"]
            if chain["use_va"] == "0x1030" and chain["register"] == "rax"
        }
        self.assertEqual(reaching, {"0x1010", "0x1020"})
        self.assertEqual(result["reachable_blocks"], 4)
        self.assertTrue(result["converged"])

    def test_unreachable_blocks_do_not_contribute_definitions(self):
        blocks = [
            {"addr": "0x2000", "successors": ["0x2020"]},
            {"addr": "0x2010", "successors": ["0x2020"]},
            {"addr": "0x2020", "successors": []},
        ]
        instructions = [
            {"va": "0x2010", "mnem": "mov", "ops": "rbx, 1"},
            {"va": "0x2020", "mnem": "test", "ops": "rbx, rbx"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        self.assertEqual(result["reachable_blocks"], 2)
        self.assertFalse(any(chain["definition_va"] == "0x2010" for chain in result["chains"]))

    def test_call_kills_volatile_definitions_across_block(self):
        blocks = [
            {"addr": "0x3000", "successors": ["0x3010"]},
            {"addr": "0x3010", "successors": []},
        ]
        instructions = [
            {"va": "0x3000", "mnem": "mov", "ops": "rax, rbx"},
            {"va": "0x3005", "mnem": "call", "ops": "external_api", "is_call": True},
            {"va": "0x3010", "mnem": "test", "ops": "rax, rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        self.assertFalse(any(
            chain["register"] == "rax" and chain["definition_mnemonic"] != "call_return"
            for chain in result["chains"]
        ))
        self.assertTrue(any(
            chain["register"] == "rax" and chain["definition_mnemonic"] == "call_return"
            for chain in result["chains"]
        ))


    def test_join_marks_distinct_branch_definitions_ambiguous(self):
        blocks = [
            {"addr": "0x5000", "successors": ["0x5010", "0x5020"]},
            {"addr": "0x5010", "successors": ["0x5030"]},
            {"addr": "0x5020", "successors": ["0x5030"]},
            {"addr": "0x5030", "successors": []},
        ]
        instructions = [
            {"va": "0x5010", "mnem": "mov", "ops": "rax, 1"},
            {"va": "0x5020", "mnem": "mov", "ops": "rax, 2"},
            {"va": "0x5030", "mnem": "test", "ops": "rax, rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        at_join = [c for c in result["chains"] if c["use_va"] == "0x5030" and c["register"] == "rax"]
        self.assertEqual({c["classification"] for c in at_join}, {"ambiguous"})
        self.assertTrue(all(c["may_reach"] and not c["must_reach"] for c in at_join))

    def test_common_definition_is_must_reaching_across_join(self):
        blocks = [
            {"addr": "0x6000", "successors": ["0x6010", "0x6020"]},
            {"addr": "0x6010", "successors": ["0x6030"]},
            {"addr": "0x6020", "successors": ["0x6030"]},
            {"addr": "0x6030", "successors": []},
        ]
        instructions = [
            {"va": "0x6000", "mnem": "mov", "ops": "rax, 1"},
            {"va": "0x6030", "mnem": "test", "ops": "rax, rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        chain = next(c for c in result["chains"] if c["use_va"] == "0x6030" and c["register"] == "rax")
        self.assertEqual(chain["classification"], "must_reach")
        self.assertTrue(chain["must_reach"])

    def test_sysv_call_consumes_argument_registers_and_defines_return(self):
        blocks = [{"addr": "0x7000", "successors": []}]
        instructions = [
            {"va": "0x7000", "mnem": "mov", "ops": "rbx, 7"},
            {"va": "0x7004", "mnem": "mov", "ops": "rdi, rbx"},
            {"va": "0x7008", "mnem": "call", "ops": "external_api", "is_call": True},
            {"va": "0x700d", "mnem": "mov", "ops": "r12, rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions, abi="sysv")
        self.assertTrue([c for c in result["chains"] if c["use_va"] == "0x7008" and c["register"] == "rdi"])
        self.assertTrue([c for c in result["chains"] if c["use_va"] == "0x700d" and c["definition_mnemonic"] == "call_return"])
        self.assertEqual(result["call_argument_registers"], ["rdi", "rsi", "rdx", "rcx", "r8", "r9"])

    def test_win64_nonvolatile_rsi_survives_call(self):
        blocks = [{"addr": "0x8000", "successors": []}]
        instructions = [
            {"va": "0x8000", "mnem": "mov", "ops": "rsi, 9"},
            {"va": "0x8004", "mnem": "call", "ops": "external_api", "is_call": True},
            {"va": "0x8009", "mnem": "test", "ops": "rsi, rsi"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions, abi="win64")
        self.assertTrue(any(c["register"] == "rsi" and c["use_va"] == "0x8009" for c in result["chains"]))


    def test_embedded_cfg_membership_and_declared_entry_override_address_order(self):
        blocks = [
            {"id": 0, "addr": "0x9000", "insns": [
                {"va": "0x9100", "mnem": "test", "ops": "rax, rax"}
            ], "successors": []},
            {"id": 1, "addr": "0x8000", "insns": [
                {"va": "0x8000", "mnem": "mov", "ops": "rax, 1"}
            ], "successors": []},
        ]
        instructions = [
            {"va": "0x9100", "mnem": "test", "ops": "rax, rax"},
            {"va": "0x8000", "mnem": "mov", "ops": "rax, 1"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_register_dataflow(blocks, instructions)
        self.assertEqual(result["reachable_blocks"], 1)
        self.assertFalse(any(c["definition_va"] == "0x8000" for c in result["chains"]))

    def test_call_site_classifier_distinguishes_direct_and_indirect(self):
        rows = [
            {"va": "0x1", "mnem": "call", "ops": "target (0x401234)", "is_call": True},
            {"va": "0x2", "mnem": "call", "ops": "rax", "is_call": True},
            {"va": "0x3", "mnem": "call", "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(rows)
        self.assertEqual(result["resolution_counts"], {
            "direct_address": 1, "unresolved_indirect": 2
        })
        self.assertEqual(result["sites"][0]["target_va"], "0x401234")
        self.assertIsNone(result["sites"][1]["target_va"])

    def test_indirect_register_call_resolves_same_block_immediate_target(self):
        rows = [
            {"va": "0x1000", "mnem": "mov", "ops": "rax, 0x401000"},
            {"va": "0x1005", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        blocks = [{"addr": "0x1000", "insns": rows, "successors": []}]
        result = AnalysisCommandRegistry._classify_call_sites(rows, blocks)
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "constant_register_target_unvalidated")
        self.assertEqual(site["target_va"], "0x401000")
        self.assertEqual(site["confidence"], "medium")

    def test_rip_relative_indirect_call_resolves_relocation_backed_got_symbol(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            got_symbols={0x400126: "puts"},
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "relocation_resolved_got_symbol")
        self.assertEqual(site["symbol"], "puts")
        self.assertEqual(site["got_slot_va"], "0x400126")
        self.assertIsNone(site["target_va"])

    def test_rip_relative_call_reads_bounded_file_backed_pointer(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        image = bytearray(0x200)
        image[0x126:0x12e] = (0x401000).to_bytes(8, "little")
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            executable_ranges=[(0, 0x100, 0x401000)],
            function_starts={0x401000},
            binary_data=bytes(image),
            load_segments=[(0x400000, 0x400200, 0)],
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "validated_function_entry")
        self.assertEqual(site["target_va"], "0x401000")
        self.assertEqual(site["pointer_source"], "file_backed_image")
        self.assertEqual(site["got_slot_va"], "0x400126")

    def test_relative_relocation_is_not_misread_as_static_absolute_pointer(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        image = bytearray(0x200)
        image[0x126:0x12e] = (0x401000).to_bytes(8, "little")
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            binary_data=bytes(image),
            load_segments=[(0x400000, 0x400200, 0)],
            relocation_info={0x400126: {"type": 8, "addend": 0x401000}},
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "relocation_relative_base_dependent")
        self.assertEqual(site["relocation_kind"], "R_X86_64_RELATIVE")
        self.assertIsNone(site["target_va"])

    def test_unsupported_relocation_type_blocks_raw_pointer_guess(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        image = bytearray(0x200)
        image[0x126:0x12e] = (0x401000).to_bytes(8, "little")
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            binary_data=bytes(image),
            load_segments=[(0x400000, 0x400200, 0)],
            relocation_info={0x400126: {"type": 99, "addend": 0}},
        )
        self.assertEqual(result["sites"][0]["resolution"], "relocation_type_unsupported")
        self.assertIsNone(result["sites"][0]["target_va"])

    def test_rip_relative_pointer_read_rejects_non_file_backed_slot(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        image = bytearray(0x100)
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            binary_data=bytes(image),
            load_segments=[(0x400000, 0x400120, 0)],
        )
        self.assertEqual(result["sites"][0]["resolution"], "unresolved_indirect")
        self.assertIsNone(result["sites"][0]["target_va"])

    def test_rip_relative_indirect_call_requires_exact_got_relocation(self):
        rows = [
            {"va": "0x400100", "bytes": "ff 15 20 00 00 00", "mnem": "call",
             "ops": "qword ptr [rip + 0x20]", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x400100", "insns": rows}],
            got_symbols={0x400128: "puts"},
        )
        self.assertEqual(result["sites"][0]["resolution"], "unresolved_indirect")
        self.assertIsNone(result["sites"][0]["symbol"])

    def test_call_target_validation_accepts_known_executable_function_entry(self):
        rows = [
            {"va": "0x1000", "mnem": "mov", "ops": "rax, 0x401000"},
            {"va": "0x1005", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x1000", "insns": rows}],
            executable_ranges=[(0x1000, 0x2000, 0x400000)],
            function_starts={0x401000},
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "validated_function_entry")
        self.assertEqual(site["target_kind"], "function_entry")
        self.assertEqual(site["confidence"], "high")

    def test_call_target_validation_rejects_non_executable_address(self):
        rows = [
            {"va": "0x2000", "mnem": "mov", "ops": "rax, 0x500000"},
            {"va": "0x2005", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x2000", "insns": rows}],
            executable_ranges=[(0x1000, 0x2000, 0x400000)],
            function_starts={0x401000},
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "non_executable_or_unmapped_target")
        self.assertEqual(site["target_validation"], "rejected_not_in_executable_range")

    def test_executable_target_without_known_function_start_is_not_promoted(self):
        rows = [
            {"va": "0x3000", "mnem": "mov", "ops": "rax, 0x401080"},
            {"va": "0x3005", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x3000", "insns": rows}],
            executable_ranges=[(0x1000, 0x2000, 0x400000)],
            function_starts={0x401000},
        )
        site = result["sites"][0]
        self.assertEqual(site["resolution"], "executable_address_not_verified_function_entry")
        self.assertEqual(site["target_kind"], "executable_code_address")

    def test_indirect_register_call_does_not_resolve_across_blocks_or_clobber(self):
        first = [
            {"va": "0x1000", "mnem": "mov", "ops": "rax, 0x401000"},
        ]
        second = [
            {"va": "0x2000", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        split = AnalysisCommandRegistry._classify_call_sites(
            first + second,
            [{"addr": "0x1000", "insns": first}, {"addr": "0x2000", "insns": second}],
        )
        self.assertEqual(split["sites"][0]["resolution"], "unresolved_indirect")
        clobbered = [
            {"va": "0x3000", "mnem": "mov", "ops": "rax, 0x401000"},
            {"va": "0x3005", "mnem": "xor", "ops": "rax, rax"},
            {"va": "0x3007", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            clobbered, [{"addr": "0x3000", "insns": clobbered}]
        )
        self.assertEqual(result["sites"][0]["resolution"], "unresolved_indirect")

    def test_stack_slot_function_pointer_resolves_indirect_call(self):
        rows = [
            {"va": "0x4000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], 0x401000"},
            {"va": "0x4008", "mnem": "mov", "ops": "rax, qword ptr [rbp - 0x8]"},
            {"va": "0x4010", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x4000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["resolution"], "constant_register_target_unvalidated")
        self.assertEqual(result["sites"][0]["target_va"], "0x401000")

    def test_stack_slot_pointer_propagates_register_value_and_respects_overwrite(self):
        rows = [
            {"va": "0x5000", "mnem": "mov", "ops": "rbx, 0x402000"},
            {"va": "0x5008", "mnem": "mov", "ops": "qword ptr [rsp + 0x20], rbx"},
            {"va": "0x5010", "mnem": "mov", "ops": "rax, qword ptr [rsp + 0x20]"},
            {"va": "0x5018", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x5000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["target_va"], "0x402000")
        rows[2]["ops"] = "rax, qword ptr [rsp + 0x28]"
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x5000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["resolution"], "unresolved_indirect")

    def test_rsp_relative_slots_normalize_across_stack_adjustments(self):
        rows = [
            {"va": "0x6000", "mnem": "sub", "ops": "rsp, 0x20"},
            {"va": "0x6004", "mnem": "mov", "ops": "qword ptr [rsp + 0x20], 0x403000"},
            {"va": "0x600c", "mnem": "add", "ops": "rsp, 0x10"},
            {"va": "0x6010", "mnem": "mov", "ops": "rax, qword ptr [rsp + 0x10]"},
            {"va": "0x6018", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x6000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["target_va"], "0x403000")

    def test_rsp_relative_slots_normalize_across_push_and_pop(self):
        rows = [
            {"va": "0x7000", "mnem": "push", "ops": "rbx"},
            {"va": "0x7001", "mnem": "mov", "ops": "qword ptr [rsp + 0x8], 0x404000"},
            {"va": "0x7009", "mnem": "pop", "ops": "rbx"},
            {"va": "0x700a", "mnem": "mov", "ops": "rax, qword ptr [rsp]"},
            {"va": "0x7012", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x7000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["target_va"], "0x404000")

    def test_unknown_rsp_write_invalidates_rsp_slot_recovery(self):
        rows = [
            {"va": "0x8000", "mnem": "mov", "ops": "qword ptr [rsp + 0x8], 0x405000"},
            {"va": "0x8008", "mnem": "mov", "ops": "rsp, rbx"},
            {"va": "0x8010", "mnem": "mov", "ops": "rax, qword ptr [rsp + 0x8]"},
            {"va": "0x8018", "mnem": "call", "ops": "rax", "is_call": True},
        ]
        result = AnalysisCommandRegistry._classify_call_sites(
            rows, [{"addr": "0x8000", "insns": rows}]
        )
        self.assertEqual(result["sites"][0]["resolution"], "unresolved_indirect")

    def test_architecture_and_missing_cfg_fail_explicitly(self):
        unsupported = AnalysisCommandRegistry._trace_cfg_register_dataflow(
            [{"addr": "0x4000", "successors": []}], [], arch="arm64"
        )
        missing = AnalysisCommandRegistry._trace_cfg_register_dataflow([], [])
        self.assertIn("x86/x64", unsupported["limitations"][0])
        self.assertIn("No CFG", missing["limitations"][0])


if __name__ == "__main__":
    unittest.main()
