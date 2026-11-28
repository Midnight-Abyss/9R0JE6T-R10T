import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase22EvidenceGapStrategy(unittest.TestCase):
    def _state(self, target_kind="object_capacity", status="RESOLVED"):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "investigation_focus": {
                "version": 1,
                "status": status,
                "selected_target": {
                    "rank": 1,
                    "kind": target_kind,
                    "metadata": {
                        "status": "UNKNOWN_CAPACITY" if target_kind == "object_capacity" else ""
                    },
                },
                "nodes": [
                    {"id": "object:buf", "type": "object"},
                    {"id": "instruction:0x10", "type": "instruction"},
                    {"id": "api:memcpy", "type": "api"},
                ],
                "edges": [],
                "function_evidence": [],
            },
            "evidence_graph": {"nodes": [], "edges": []},
        })
        return state

    def test_unknown_capacity_selects_capacity_resolution(self):
        result = AnalysisCommandRegistry._plan_investigation_strategy(self._state())
        strategy = result["investigation_strategy"]
        self.assertEqual(strategy["status"], "PLANNED")
        self.assertIn("UNKNOWN_CAPACITY", strategy["evidence_gaps"][0])
        self.assertEqual(strategy["strategies"][0]["strategy_id"], "capacity_resolution")

    def test_instruction_without_dataflow_selects_dataflow_strategy(self):
        result = AnalysisCommandRegistry._plan_investigation_strategy(
            self._state(target_kind="object_api_path")
        )
        ids = [item["strategy_id"] for item in result["investigation_strategy"]["strategies"]]
        self.assertIn("instruction_dataflow", ids)

    def test_invalid_selection_is_blocked(self):
        result = AnalysisCommandRegistry._plan_investigation_strategy(
            self._state(status="INVALID_SELECTION")
        )
        strategy = result["investigation_strategy"]
        self.assertEqual(strategy["status"], "BLOCKED")
        self.assertEqual(strategy["strategies"][0]["strategy_id"], "refresh_investigation_queue")


if __name__ == "__main__":
    unittest.main()
