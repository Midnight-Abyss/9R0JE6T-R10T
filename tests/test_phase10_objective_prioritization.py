import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestObjectiveAwarePrioritization(unittest.TestCase):
    def _state(self, objective):
        state = AnalysisState(
            target_path="sample",
            sha256="0" * 64,
            size=4096,
            objective=objective,
        )
        state.add_facts({
            "metadata": {},
            "functions": [
                {"name": "network_worker", "addr": "0x1000", "va": 0x1000,
                 "size": 0x100, "kind": "sub", "call_count": 0},
                {"name": "registry_worker", "addr": "0x2000", "va": 0x2000,
                 "size": 0x100, "kind": "sub", "call_count": 0},
            ],
            "xrefs": [
                {"from_va": "0x1010", "to_va": "0x3000",
                 "xref_type": "CALL_REL32", "instruction": "call 0x3000",
                 "resolved_target_preview": "WinHttpSendRequest"},
                {"from_va": "0x2010", "to_va": "0x4000",
                 "xref_type": "CALL_REL32", "instruction": "call 0x4000",
                 "resolved_target_preview": "RegSetValueExW"},
            ],
            "capabilities": [],
        })
        return state

    def test_network_objective_ranks_network_callsite(self):
        state = self._state("network")
        facts = AnalysisCommandRegistry._prioritize_functions(state)
        self.assertEqual(facts["analysis_targets"][0]["name"], "network_worker")
        self.assertTrue(facts["analysis_targets"][0]["objective_evidence"])

    def test_persistence_objective_ranks_registry_callsite(self):
        state = self._state("persistence")
        facts = AnalysisCommandRegistry._prioritize_functions(state)
        self.assertEqual(facts["analysis_targets"][0]["name"], "registry_worker")
        self.assertTrue(facts["analysis_targets"][0]["objective_evidence"])

    def test_objective_is_recorded_in_context_and_serialization(self):
        state = self._state("network")
        self.assertIn("- objective: network", state.context_packet())
        self.assertEqual(state.to_dict()["objective"], "network")


if __Test__ == "__main__":
    unittest.main()
