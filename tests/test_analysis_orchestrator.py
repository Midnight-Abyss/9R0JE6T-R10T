import os
import tempfile
import unittest

from reverse_forge.analysis_orchestrator import (
    AnalysisCommandRegistry,
    AnalysisOrchestrator,
    AnalysisPlanner,
    AnalysisState,
)


class TestAnalysisOrchestrator(unittest.TestCase):
    def test_registry_is_dependency_driven(self):
        registry = AnalysisCommandRegistry()
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        self.assertEqual(registry.runnable(state)[0].command_id, "identify_binary")
        state.add_facts({"metadata": {}})
        ids = [x.command_id for x in registry.runnable(state)]
        self.assertIn("extract_strings", ids)
        self.assertIn("index_functions", ids)

    def test_planner_orders_reconnaissance_before_correlation(self):
        registry = AnalysisCommandRegistry()
        planner = AnalysisPlanner(registry)
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        self.assertEqual(planner.plan(state, max_steps=1), ["identify_binary"])

        state.add_facts({"metadata": {}})
        state.completed_commands.append("identify_binary")
        plan = planner.plan(state, max_steps=18)
        self.assertEqual(
            plan,
            ["extract_strings", "index_functions", "detect_capabilities",
             "extract_xrefs", "prioritize_functions", "deep_analyze_functions",
             "analyze_value_sets", "validate_value_set_targets", "analyze_taint_flows",
             "correlate_function_flows", "build_dossier", "summarize_memory_effects",
             "build_evidence_graph", "query_evidence_graph", "prioritize_investigations",
             "expand_investigation", "plan_investigation_strategy",
             "execute_investigation_strategy"],
        )

    def test_end_to_end_fixture(self):
        fixture = os.path.join(
            os.path.dirname(__file__), "fixtures", "known_control_flow_unstripped.elf"
        )
        if not os.path.exists(fixture):
            self.skipTest("deterministic ELF fixture unavailable")
        state = AnalysisOrchestrator(fixture).run()
        self.assertEqual(state.completed_commands, [
            "identify_binary", "extract_strings", "index_functions",
            "detect_capabilities", "extract_xrefs", "prioritize_functions",
            "deep_analyze_functions", "analyze_value_sets", "validate_value_set_targets",
            "analyze_taint_flows", "correlate_function_flows", "build_dossier",
            "summarize_memory_effects", "build_evidence_graph", "query_evidence_graph",
            "prioritize_investigations", "expand_investigation",
            "plan_investigation_strategy", "execute_investigation_strategy",
            "iterate_investigation", "build_context",
        ])
        self.assertEqual(state.failed_commands, [])
        self.assertIn("analyze_value_sets", state.completed_commands)
        self.assertIn("validate_value_set_targets", state.completed_commands)
        self.assertIn("analyze_taint_flows", state.completed_commands)
        self.assertEqual(state.facts["value_set_analysis"]["status"], "analyzed")
        self.assertEqual(
            state.facts["validated_value_set_analysis"]["validation_mode"],
            "static_recovered_structure_cross_check",
        )
        self.assertIn("STATIC VALUE-SET ANALYSIS", state.facts["context"])
        self.assertEqual(state.facts["value_set_analysis"]["engine"], "DatalogVSAEngine")
        self.assertTrue(all(candidate["authoritative_cfg_edge"] is False
                            for candidate in state.facts["value_set_analysis"]["candidates"]))
        self.assertEqual(state.facts["taint_analysis"]["status"], "analyzed")
        self.assertGreater(state.facts["taint_analysis"]["cfg_function_count"], 0)
        self.assertTrue(all(item["converged"]
                            for item in state.facts["taint_analysis"]["cfg_telemetry"]
                            if item["cfg_available"]))
        self.assertTrue(any("taint candidates" in item.lower()
                            for item in state.facts["evidence_graph"]["limitations"]))
        self.assertGreater(len(state.facts["functions"]), 0)
        self.assertIn("TARGET", state.facts["context"])


if __name__ == "__main__":
    unittest.main()
