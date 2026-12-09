import unittest
from unittest.mock import patch

from reverse_forge.analysis_orchestrator import (
    AnalysisCommandRegistry,
    AnalysisPlanner,
    AnalysisState,
)


class TestPhase24InvestigationIteration(unittest.TestCase):
    def test_planner_places_iteration_after_execution(self):
        planner = AnalysisPlanner(AnalysisCommandRegistry())
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "metadata": {}, "strings": [], "functions": [], "capabilities": [], "xrefs": [],
            "analysis_targets": [], "function_analyses": [], "evidence_graph": {},
            "evidence_queries": {}, "investigation_targets": {}, "investigation_focus": {},
            "investigation_strategy": {}, "strategy_execution": {},
        })
        state.completed_commands.extend([
            "identify_binary", "extract_strings", "index_functions", "detect_capabilities",
            "extract_xrefs", "prioritize_functions", "deep_analyze_functions",
            "analyze_value_sets", "validate_value_set_targets", "analyze_taint_flows", "build_evidence_graph", "query_evidence_graph", "prioritize_investigations",
            "expand_investigation", "plan_investigation_strategy", "execute_investigation_strategy",
        ])
        self.assertEqual(
            planner.plan(state, max_steps=3),
            ["iterate_investigation", "correlate_function_flows", "build_context"],
        )

    def test_blocked_strategy_does_not_enter_refresh_loop(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({"strategy_execution": {"status": "BLOCKED"}})
        result = AnalysisCommandRegistry._iterate_investigation(state)["investigation_iteration"]
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["stop_reason"], "STRATEGY_NOT_COMPLETED")
        self.assertEqual(result["iteration_count"] if "iteration_count" in result else 0, 0)

    def test_loop_stops_on_convergence(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "strategy_execution": {"status": "COMPLETED"},
            "investigation_focus": {"selected_target": {"rank": 1, "kind": "object_api_path", "path": ["object:a", "api:b"]}},
            "investigation_targets": {"targets": [{"rank": 1, "kind": "object_api_path", "path": ["object:a", "api:b"]}], "summary": {"returned_count": 1}},
            "investigation_strategy": {"status": "PLANNED", "strategies": [{"strategy_id": "initial_strategy"}]},
            "evidence_graph": {"nodes": [], "edges": []},
            "evidence_queries": {},
        })
        stable = {
            "investigation_targets": state.facts["investigation_targets"],
            "investigation_focus": state.facts["investigation_focus"],
            "investigation_strategy": state.facts["investigation_strategy"],
            "evidence_graph": state.facts["evidence_graph"],
            "evidence_queries": state.facts["evidence_queries"],
        }
        stable["investigation_strategy"] = {
            "status": "PLANNED",
            "strategies": [{"strategy_id": "static_evidence_review"}],
        }
        with patch.object(AnalysisCommandRegistry, "_build_evidence_graph", return_value={"evidence_graph": {"nodes": [], "edges": []}}), \
             patch.object(AnalysisCommandRegistry, "_query_evidence_graph", return_value={"evidence_queries": {}}), \
             patch.object(AnalysisCommandRegistry, "_prioritize_investigations", return_value={"investigation_targets": stable["investigation_targets"]}), \
             patch.object(AnalysisCommandRegistry, "_expand_investigation", return_value={"investigation_focus": stable["investigation_focus"]}), \
             patch.object(AnalysisCommandRegistry, "_plan_investigation_strategy", return_value={"investigation_strategy": stable["investigation_strategy"]}):
            result = AnalysisCommandRegistry._iterate_investigation(state)["investigation_iteration"]
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["iteration_count"], 1)
        self.assertEqual(result["stop_reason"], "NO_EVIDENCE_CHANGE")


if __name__ == "__main__":
    unittest.main()
