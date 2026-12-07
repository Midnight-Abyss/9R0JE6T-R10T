import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


class TestPhase14StackDataflow(unittest.TestCase):
    def test_frame_relative_store_reaches_later_load(self):
        blocks = [{"addr": "0x1000", "successors": []}]
        instructions = [
            {"va": "0x1000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
            {"va": "0x1004", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_stack_dataflow(blocks, instructions)
        self.assertEqual(result["chain_count"], 1)
        self.assertEqual(result["chains"][0]["slot"], "rbp:-0x8")
        self.assertEqual(result["chains"][0]["definition_va"], "0x1000")
        self.assertEqual(result["chains"][0]["use_va"], "0x1004")
        self.assertTrue(result["converged"])

    def test_rsp_relative_slot_is_reported_as_heuristic(self):
        blocks = [{"addr": "0x2000", "successors": []}]
        instructions = [
            {"va": "0x2000", "mnem": "mov", "ops": "dword ptr [rsp + 0x20], eax"},
            {"va": "0x2004", "mnem": "cmp", "ops": "dword ptr [rsp + 0x20], 0"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_stack_dataflow(blocks, instructions)
        self.assertEqual(result["chain_count"], 1)
        self.assertEqual(result["chains"][0]["slot"], "rsp:+0x20")
        self.assertTrue(any("not normalized" in item for item in result["limitations"]))

    def test_join_unions_stack_definitions_from_both_predecessors(self):
        blocks = [
            {"addr": "0x3000", "successors": ["0x3010", "0x3020"]},
            {"addr": "0x3010", "successors": ["0x3030"]},
            {"addr": "0x3020", "successors": ["0x3030"]},
            {"addr": "0x3030", "successors": []},
        ]
        instructions = [
            {"va": "0x3010", "mnem": "mov", "ops": "dword ptr [rbp - 0x4], eax"},
            {"va": "0x3020", "mnem": "mov", "ops": "dword ptr [rbp - 0x4], ebx"},
            {"va": "0x3030", "mnem": "mov", "ops": "ecx, dword ptr [rbp - 0x4]"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_stack_dataflow(blocks, instructions)
        definitions = {item["definition_va"] for item in result["chains"]}
        self.assertEqual(definitions, {"0x3010", "0x3020"})
        self.assertEqual({item["classification"] for item in result["chains"]}, {"ambiguous"})
        self.assertTrue(all(item["may_reach"] and not item["must_reach"] for item in result["chains"]))


    def test_embedded_cfg_instruction_membership_is_preferred(self):
        blocks = [
            {"id": 0, "addr": "0x9000", "insns": [
                {"va": "0x9100", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"}
            ], "successors": []},
            {"id": 1, "addr": "0x8000", "insns": [
                {"va": "0x8000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"}
            ], "successors": []},
        ]
        instructions = [
            {"va": "0x9100", "mnem": "mov", "ops": "rbx, qword ptr [rbp - 0x8]"},
            {"va": "0x8000", "mnem": "mov", "ops": "qword ptr [rbp - 0x8], rax"},
        ]
        result = AnalysisCommandRegistry._trace_cfg_stack_dataflow(blocks, instructions)
        self.assertEqual(result["reachable_blocks"], 1)
        self.assertEqual(result["chain_count"], 0)

    def test_unsupported_architecture_and_missing_cfg_are_explicit(self):
        unsupported = AnalysisCommandRegistry._trace_cfg_stack_dataflow(
            [{"addr": "0x4000", "successors": []}], [], arch="arm64"
        )
        missing = AnalysisCommandRegistry._trace_cfg_stack_dataflow([], [])
        self.assertIn("x86/x64", unsupported["limitations"][0])
        self.assertIn("No CFG", missing["limitations"][0])


if __name__ == "__main__":
    unittest.main()
