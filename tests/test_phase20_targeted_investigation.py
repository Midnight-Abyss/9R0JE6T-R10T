import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase20TargetedInvestigation(unittest.TestCase):
    def test_expands_top_target_with_matching_graph_evidence(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "investigation_targets": {
                "targets": [{
                    "rank": 1,
                    "kind": "object_api_path",
                    "score": 90,
                    "path": ["object:buf", "instruction:0x10", "api:memcpy"],
                    "metadata": {"api": "memcpy"},
                }]
            },
            "evidence_graph": {
                "nodes": [
                    {"id": "object:buf", "type": "object", "label": "buf"},
                    {"id": "instruction:0x10", "type": "instruction", "label": "0x10"},
                    {"id": "api:memcpy", "type": "api", "label": "memcpy"},
                ],
                "edges": [
                    {"source": "object:buf", "kind": "aliases", "target": "instruction:0x10"},
                    {"source": "instruction:0x10", "kind": "calls", "target": "api:memcpy"},
                    {"source": "unrelated", "kind": "calls", "target": "other"},
                ],
            },
            "function_analyses": [],
        })
        result = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(result["status"], "RESOLVED")
        self.assertEqual(len(result["nodes"]), 3)
        self.assertEqual(len(result["edges"]), 2)
        self.assertEqual(result["selected_target"]["rank"], 1)

    def test_empty_queue_returns_explicit_empty_state(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({"investigation_targets": {"targets": []}, "evidence_graph": {"nodes": [], "edges": []}})
        result = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(result["status"], "NO_TARGETS")
        self.assertIsNone(result["selected_target"])


if __name__ == "__main__":
    unittest.main()
