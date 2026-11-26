import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry


class TestPhase12RegisterDataflow(unittest.TestCase):
    def test_tracks_register_definition_to_later_use(self):
        result = AnalysisCommandRegistry._trace_register_dataflow([
            {"va": "0x1000", "mnem": "mov", "ops": "rax, rbx"},
            {"va": "0x1003", "mnem": "add", "ops": "rax, rcx"},
        ])
        self.assertEqual(result["chain_count"], 1)
        chain = result["chains"][0]
        self.assertEqual(chain["register"], "rax")
        self.assertEqual(chain["definition_va"], "0x1000")
        self.assertEqual(chain["use_va"], "0x1003")
        self.assertEqual(chain["confidence"], "heuristic")

    def test_call_invalidates_volatile_register_definitions(self):
        result = AnalysisCommandRegistry._trace_register_dataflow([
            {"va": "0x1000", "mnem": "mov", "ops": "rax, rbx"},
            {"va": "0x1003", "mnem": "call", "ops": "external_api", "is_call": True},
            {"va": "0x1008", "mnem": "mov", "ops": "rdx, rax"},
        ])
        self.assertEqual(result["chain_count"], 0)

    def test_non_x86_architecture_is_not_misinterpreted(self):
        result = AnalysisCommandRegistry._trace_register_dataflow([
            {"va": "0x1000", "mnem": "mov", "ops": "x0, x1"},
        ], arch="arm64")
        self.assertEqual(result["chain_count"], 0)
        self.assertIn("x86/x64", result["limitations"][0])

    def test_reports_path_sensitivity_and_memory_limitations(self):
        result = AnalysisCommandRegistry._trace_register_dataflow([])
        self.assertTrue(any("path-sensitive" in item for item in result["limitations"]))
        self.assertTrue(any("Memory/stack" in item for item in result["limitations"]))


if __name__ == "__main__":
    unittest.main()
