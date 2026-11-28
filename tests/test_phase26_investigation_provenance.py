import unittest
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase26InvestigationProvenance(unittest.TestCase):
    def _state(self):
        state = AnalysisState(
            target_path="sample.bin",
            sha256="a" * 64,
            size=128,
            investigation_max_iterations=3,
        )
        target = {
            "rank": 1,
            "kind": "object_api_path",
            "path": ["object:buffer-1", "api:memcpy"],
            "score": 80,
            "metadata": {"function": "copy_data", "mutable_note": "first"},
        }
        strategies = [
            {"strategy_id": "initial_strategy", "priority": 1},
            {"strategy_id": "targeted_dataflow", "priority": 2},
            {"strategy_id": "alternate_context", "priority": 3},
        ]
        state.add_facts({
            "strategy_execution": {
                "status": "COMPLETED",
                "strategy_id": "initial_strategy",
                "actions": [{"action": "initial_action", "detail": "retained"}],
            },
            "investigation_focus": {
                "status": "RESOLVED", "selected_target": target,
                "nodes": [], "edges": [], "function_evidence": [],
            },
            "investigation_targets": {
                "targets": [target], "summary": {"returned_count": 1},
            },
            "investigation_strategy": {
                "status": "PLANNED", "strategies": strategies,
            },
            "evidence_graph": {"nodes": [], "edges": []},
            "evidence_queries": {},
            "function_analyses": [],
            "analysis_targets": [],
        })
        return state, target, strategies

    def _refresh_patches(self, target, strategies, focus_override=None):
        focus = focus_override or {
            "status": "RESOLVED", "selected_target": target,
            "nodes": [], "edges": [], "function_evidence": [],
        }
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
                return_value={"investigation_focus": focus},
            ),
            patch.object(
                AnalysisCommandRegistry, "_plan_investigation_strategy",
                return_value={"investigation_strategy": {
                    "status": "PLANNED", "strategies": strategies,
                }},
            ),
        ]

    def test_target_identity_ignores_mutable_rank_score_and_metadata(self):
        state, target, _ = self._state()
        baseline = AnalysisCommandRegistry._investigation_target_identity(state, target)
        changed = {
            **target,
            "rank": 9,
            "score": 2,
            "confidence": "low",
            "metadata": {"function": "renamed", "capacity": 999},
        }
        self.assertEqual(
            baseline,
            AnalysisCommandRegistry._investigation_target_identity(state, changed),
        )
        changed_path = {**changed, "path": ["object:buffer-2", "api:memcpy"]}
        self.assertNotEqual(
            baseline,
            AnalysisCommandRegistry._investigation_target_identity(state, changed_path),
        )

    def test_execution_history_retains_initial_and_each_adaptive_result(self):
        state, target, strategies = self._state()
        executed = []

        def execute(current_state):
            strategy = current_state.facts["investigation_strategy"]["strategies"][0]
            strategy_id = strategy["strategy_id"]
            executed.append(strategy_id)
            changed = strategy_id == "targeted_dataflow"
            if changed:
                current_state.facts["function_analyses"] = [
                    {"name": "copy_data", "instruction_count": 12}
                ]
            return {"strategy_execution": {
                "status": "COMPLETED",
                "strategy_id": strategy_id,
                "evidence_changed": changed,
                "actions": [{"action": strategy_id, "result": "retained"}],
                "refreshed_commands": ["targeted_function_analysis"],
            }}

        patches = self._refresh_patches(target, strategies)
        with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
            AnalysisCommandRegistry, "_execute_investigation_strategy", side_effect=execute
        ):
            result = AnalysisCommandRegistry._iterate_investigation(state)[
                "investigation_iteration"
            ]

        records = result["execution_history"]
        self.assertEqual(executed, ["targeted_dataflow", "alternate_context"])
        self.assertEqual(result["version"], 3)
        self.assertEqual(result["execution_history_count"], 3)
        self.assertEqual([item["phase"] for item in records], [
            "initial", "adaptive", "adaptive"
        ])
        self.assertEqual(
            records[0]["execution_result"]["actions"][0]["action"],
            "initial_action",
        )
        self.assertEqual(
            [item["execution_result"]["strategy_id"] for item in records[1:]],
            ["targeted_dataflow", "alternate_context"],
        )
        self.assertTrue(records[1]["evidence_delta"]["function_analyses"]["changed"])
        self.assertIn("target_id", records[1])
        self.assertIn("evidence_before", records[1])
        self.assertIn("evidence_after", records[1])

        # Later executor calls must not mutate previously retained results.
        self.assertEqual(
            records[1]["execution_result"]["actions"][0]["action"],
            "targeted_dataflow",
        )

    def test_rank_and_metadata_changes_do_not_reexecute_same_target_strategy(self):
        state, target, _ = self._state()
        changed_target = {
            **target,
            "rank": 7,
            "score": 3,
            "metadata": {"function": "different-label"},
        }
        only_initial = [{"strategy_id": "initial_strategy", "priority": 1}]
        patches = self._refresh_patches(
            target,
            only_initial,
            focus_override={
                "status": "RESOLVED", "selected_target": changed_target,
                "nodes": [], "edges": [], "function_evidence": [],
            },
        )
        with patches[0], patches[1], patches[2], patches[3], patches[4], patch.object(
            AnalysisCommandRegistry, "_execute_investigation_strategy"
        ) as execute:
            result = AnalysisCommandRegistry._iterate_investigation(state)[
                "investigation_iteration"
            ]

        execute.assert_not_called()
        self.assertEqual(result["stop_reason"], "STRATEGIES_EXHAUSTED")
        self.assertEqual(result["execution_history_count"], 1)


if __name__ == "__main__":
    unittest.main()
