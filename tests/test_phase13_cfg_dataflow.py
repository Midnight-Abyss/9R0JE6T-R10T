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
        self.assertFalse(any(chain["register"] == "rax" for chain in result["chains"]))

    def test_architecture_and_missing_cfg_fail_explicitly(self):
        unsupported = AnalysisCommandRegistry._trace_cfg_register_dataflow(
            [{"addr": "0x4000", "successors": []}], [], arch="arm64"
        )
        missing = AnalysisCommandRegistry._trace_cfg_register_dataflow([], [])
        self.assertIn("x86/x64", unsupported["limitations"][0])
        self.assertIn("No CFG", missing["limitations"][0])


if __name__ == "__main__":
    unittest.main()
