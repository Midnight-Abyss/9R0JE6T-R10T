import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestInterproceduralEvidence(unittest.TestCase):
    def _state(self):
        state = AnalysisState(
            target_path="sample",
            sha256="0" * 64,
            size=2048,
            objective="vulnerability-research",
        )
        state.add_facts({
            "analysis_targets": [
                {"name": "input_handler", "va": 0x1000, "addr": "0x1000"},
                {"name": "dispatch", "va": 0x1100, "addr": "0x1100"},
                {"name": "copy_worker", "va": 0x1200, "addr": "0x1200"},
            ],
            "function_analyses": [
                {
                    "name": "input_handler", "va": 0x1000,
                    "called_functions": ["dispatch", "WinHttpReadData"],
                    "referenced_strings": [{"va": "0x3000", "value": "/api/v1"}],
                },
                {
                    "name": "dispatch", "va": 0x1100,
                    "called_functions": ["copy_worker"],
                    "referenced_strings": [],
                },
                {
                    "name": "copy_worker", "va": 0x1200,
                    "called_functions": ["memcpy"],
                    "referenced_strings": [],
                },
            ],
        })
        return state

    def test_builds_internal_call_edges_and_candidate_path(self):
        state = self._state()
        facts = AnalysisCommandRegistry._correlate_function_flows(state)
        edges = facts["function_relationships"]
        internal = [edge for edge in edges if edge["kind"] == "direct_or_resolved_call"]
        self.assertEqual(
            {(edge["caller"], edge["callee"]) for edge in internal},
            {("input_handler", "dispatch"), ("dispatch", "copy_worker")},
        )
        self.assertEqual(len(facts["source_sink_paths"]), 1)
        path = facts["source_sink_paths"][0]
        self.assertEqual(path["function_path"], ["input_handler", "dispatch", "copy_worker"])
        self.assertEqual(path["confidence"], "heuristic")
        self.assertIn("does not prove", path["interpretation"])

    def test_strings_are_context_not_taint_proof(self):
        facts = AnalysisCommandRegistry._correlate_function_flows(self._state())
        self.assertEqual(facts["function_string_context"][0]["value"], "/api/v1")
        self.assertEqual(facts["function_string_context"][0]["evidence"], "RIP-relative string reference")

    def test_registry_requires_deep_analysis_before_flow_correlation(self):
        registry = AnalysisCommandRegistry()
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({"analysis_targets": []})
        self.assertNotIn("correlate_function_flows", [c.command_id for c in registry.runnable(state)])
        state.add_facts({"function_analyses": []})
        self.assertIn("correlate_function_flows", [c.command_id for c in registry.runnable(state)])


if __name__ == "__main__":
    unittest.main()
