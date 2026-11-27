import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase21AnalystTargetSelection(unittest.TestCase):
    def _state(self, requested_rank=None):
        state = AnalysisState(
            target_path="sample",
            sha256="abc",
            size=1,
            investigation_target_rank=requested_rank,
        )
        state.add_facts({
            "investigation_targets": {
                "targets": [
                    {"rank": 1, "kind": "object_api_path", "score": 90,
                     "path": ["object:first", "api:memcpy"], "metadata": {}},
                    {"rank": 2, "kind": "object_api_path", "score": 80,
                     "path": ["object:second", "api:strcpy"], "metadata": {}},
                ]
            },
            "evidence_graph": {
                "nodes": [
                    {"id": "object:first", "type": "object"},
                    {"id": "api:memcpy", "type": "api"},
                    {"id": "object:second", "type": "object"},
                    {"id": "api:strcpy", "type": "api"},
                ],
                "edges": [
                    {"source": "object:second", "kind": "passes_to", "target": "api:strcpy"}
                ],
            },
            "function_analyses": [],
        })
        return state

    def test_expands_analyst_selected_rank_instead_of_top_rank(self):
        state = self._state(requested_rank=2)
        focus = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(focus["status"], "RESOLVED")
        self.assertEqual(focus["selected_target"]["rank"], 2)
        self.assertEqual(
            {node["id"] for node in focus["nodes"]},
            {"object:second", "api:strcpy"},
        )

    def test_invalid_rank_fails_closed_without_fallback(self):
        state = self._state(requested_rank=99)
        focus = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(focus["status"], "INVALID_SELECTION")
        self.assertIsNone(focus["selected_target"])
        self.assertEqual(focus["requested_rank"], 99)
        self.assertEqual(focus["available_ranks"], [1, 2])
        self.assertEqual(focus["nodes"], [])

    def test_no_requested_rank_preserves_top_rank_default(self):
        state = self._state()
        focus = AnalysisCommandRegistry._expand_investigation(state)["investigation_focus"]
        self.assertEqual(focus["selected_target"]["rank"], 1)


if __name__ == "__main__":
    unittest.main()
