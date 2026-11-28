import unittest
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase25AdaptiveStrategyExecution(unittest.TestCase):
    def _state(self, max_iterations=3):
        state = AnalysisState(
            target_path="sample",
            sha256="abc",
            size=1,
            investigation_max_iterations=max_iterations,
        )
        target = {
            "rank": 1,
            "kind": "object_api_path",
            "path": ["object:buf", "api:memcpy"],
            "metadata": {"function": "copy_data"},
        }
        strategies = [
            {"strategy_id": "initial_strategy", "priority": 1},
            {"strategy_id": "targeted_dataflow", "priority": 2},
            {"strategy_id": "alternate_context", "priority": 3},
        ]
        state.add_facts({
            "strategy_execution": {"status": "COMPLETED", "strategy_id": "initial_strategy"},
            "investigation_focus": {
                "status": "RESOLVED",
                "selected_target": target,
                "nodes": [],
                "edges": [],
                "function_evidence": [],
            },
            "investigation_targets": {
                "targets": [target],
                "summary": {"returned_count": 1},
            },
            "investigation_strategy": {
                "status": "PLANNED",
                "strategies": strategies,
            },
            "evidence_graph": {"nodes": [], "edges": []},
            "evidence_queries": {},
            "function_analyses": [],
            "analysis_targets": [{"name": "copy_data", "addr": "0x401000"}],
            "metadata": {},
            "functions": [],
        })
        return state, target, strategies

    def _stable_refresh_patches(self, target, strategies):
        return [
            patch.object(
                AnalysisCommandRegistry, "_build_evidence_graph",
                return_value={"evidence_graph": {"nodes": [], "edges": []}},
            ),
            patch.object(
                AnalysisCommandRegistry, "_query_evidence_graph",
                return_value={"evidence_queries": {}},
            ),
            patch.object(
                AnalysisCommandRegistry, "_prioritize_investigations",
                return_value={"investigation_targets": {
                    "targets": [target], "summary": {"returned_count": 1},
                }},
            ),
            patch.object(
                AnalysisCommandRegistry, "_expand_investigation",
                return_value={"investigation_focus": {
                    "status": "RESOLVED", "selected_target": target,
                    "nodes": [], "edges": [], "function_evidence": [],
                }},
            ),
            patch.object(
                AnalysisCommandRegistry, "_plan_investigation_strategy",
                return_value={"investigation_strategy": {
                    "status": "PLANNED", "strategies": strategies,
                }},
            ),
        ]

    def test_executes_distinct_strategies_and_stops_on_convergence(self):
        state, target, strategies = self._state()
        executed = []

        def execute(current_state):
            strategy_id = current_state.facts["investigation_strategy"]["strategies"][0]["strategy_id"]
            executed.append(strategy_id)
            changed = strategy_id == "targeted_dataflow"
            if changed:
                current_state.facts["function_analyses"] = [{"name": "copy_data", "instruction_count": 12}]
            return {"strategy_execution": {
                "status": "COMPLETED",
                "strategy_id": strategy_id,
                "evidence_changed": changed,
                "actions": [{"action": strategy_id}],
            }}

        patches = self._stable_refresh_patches(target, strategies)
        with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
            AnalysisCommandRegistry, "_execute_investigation_strategy", side_effect=execute
        ):
            result = AnalysisCommandRegistry._iterate_investigation(state)["investigation_iteration"]

        self.assertEqual(executed, ["targeted_dataflow", "alternate_context"])
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["iteration_count"], 2)
        self.assertEqual(result["stop_reason"], "NO_EVIDENCE_CHANGE")
        self.assertEqual(
            [item["strategy_id"] for item in result["iterations"]],
            ["targeted_dataflow", "alternate_context"],
        )

    def test_iteration_policy_is_hard_bounded(self):
        state, target, strategies = self._state(max_iterations=1)

        def execute(current_state):
            current_state.facts["function_analyses"] = [{"name": "copy_data", "instruction_count": 1}]
            return {"strategy_execution": {
                "status": "COMPLETED", "strategy_id": "targeted_dataflow",
                "evidence_changed": True, "actions": [{"action": "refresh"}],
            }}

        patches = self._stable_refresh_patches(target, strategies)
        with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
            AnalysisCommandRegistry, "_execute_investigation_strategy", side_effect=execute
        ):
            result = AnalysisCommandRegistry._iterate_investigation(state)["investigation_iteration"]

        self.assertEqual(result["iteration_count"], 1)
        self.assertEqual(result["max_iterations"], 1)
        self.assertEqual(result["stop_reason"], "MAX_ITERATIONS")

    def test_invalid_iteration_policy_fails_closed(self):
        state, _, _ = self._state()
        state.investigation_max_iterations = 6
        result = AnalysisCommandRegistry._iterate_investigation(state)["investigation_iteration"]
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["stop_reason"], "INVALID_LOOP_POLICY")


if __name__ == "__main__":
    unittest.main()
