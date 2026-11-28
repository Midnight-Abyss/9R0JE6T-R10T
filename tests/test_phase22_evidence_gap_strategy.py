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
        self.assertTrue(any("UNKNOWN_CAPACITY" in gap for gap in strategy["evidence_gaps"]))
        ids = [item["strategy_id"] for item in strategy["strategies"]]
        self.assertEqual(ids[0], "capacity_resolution")

    def test_instruction_without_dataflow_selects_dataflow_strategy(self):
        result = AnalysisCommandRegistry._plan_investigation_strategy(
            self._state(target_kind="object_api_path")
        )
        ids = [item["strategy_id"] for item in result["investigation_strategy"]["strategies"]]
        self.assertIn("instruction_dataflow", ids)

    def test_strategy_execution_is_bounded_and_records_provenance(self):
        state = self._state(target_kind="object_capacity")
        state.add_facts({
            "investigation_strategy": {
                "version": 1,
                "status": "PLANNED",
                "target_rank": 1,
                "target_kind": "object_capacity",
                "evidence_gap_count": 1,
                "evidence_gaps": ["Capacity triage remains unresolved: UNKNOWN_CAPACITY."],
                "strategies": [{
                    "strategy_id": "static_evidence_review",
                    "priority": 5,
                    "reason": "Fallback review.",
                    "analysis_commands": ["correlate_function_flows"],
                }],
            },
            "metadata": {},
            "functions": [],
            "analysis_targets": [],
        })
        result = AnalysisCommandRegistry._execute_investigation_strategy(state)
        execution = result["strategy_execution"]
        self.assertEqual(execution["status"], "COMPLETED")
        self.assertEqual(execution["strategy_id"], "static_evidence_review")
        self.assertIn("evidence_changed", execution)
        self.assertIn("preserve_evidence", execution["actions"][0]["action"])

    def test_invalid_selection_is_blocked(self):
        result = AnalysisCommandRegistry._plan_investigation_strategy(
            self._state(status="INVALID_SELECTION")
        )
        strategy = result["investigation_strategy"]
        self.assertEqual(strategy["status"], "BLOCKED")
        self.assertEqual(strategy["strategies"][0]["strategy_id"], "refresh_investigation_queue")


if __name__ == "__main__":
    unittest.main()
