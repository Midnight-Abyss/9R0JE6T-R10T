import os
import unittest

from reverse_forge.analysis_orchestrator import AnalysisOrchestrator, AnalysisPlanner, AnalysisState


class TestAdaptiveFunctionAnalysis(unittest.TestCase):
    def test_planner_reaches_adaptive_analysis(self):
        planner = AnalysisPlanner()
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "metadata": {}, "strings": {}, "functions": [],
            "capabilities": [], "xrefs": [],
        })
        state.completed_commands.extend([
            "identify_binary", "extract_strings", "index_functions",
            "detect_capabilities", "extract_xrefs",
        ])
        self.assertEqual(
            planner.plan(state, max_steps=13),
            ["prioritize_functions", "deep_analyze_functions",
             "analyze_value_sets", "validate_value_set_targets", "analyze_taint_flows", "build_evidence_graph", "query_evidence_graph", "prioritize_investigations",
             "expand_investigation", "plan_investigation_strategy",
             "execute_investigation_strategy", "iterate_investigation",
             "correlate_function_flows"],
        )

    def test_fixture_runs_adaptive_analysis(self):
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf"
        )
        if not os.path.exists(fixture):
            self.skipTest("deterministic ELF fixture unavailable")
        state = AnalysisOrchestrator(fixture).run()
        self.assertEqual(state.failed_commands, [])
        self.assertIn("strategy_execution", state.facts)
        self.assertIn("analysis_targets", state.facts)
        self.assertIn("function_analyses", state.facts)
        self.assertGreater(len(state.facts["analysis_targets"]), 0)
        self.assertGreater(len(state.facts["function_analyses"]), 0)


if __name__ == "__main__":
    unittest.main()
