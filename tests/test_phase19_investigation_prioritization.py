import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase19InvestigationPrioritization(unittest.TestCase):
    def test_mismatch_out_ranks_benign_bounded_copy(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "evidence_queries": {
                "object_api_paths": [
                    {
                        "path": ["object:f:0x1", "instruction:0x10", "api:memcpy"],
                        "confidence": "high",
                    },
                    {
                        "path": ["object:f:0x2", "instruction:0x20", "api:memcpy"],
                        "confidence": "medium",
                    },
                ]
            },
            "function_analyses": [
                {
                    "name": "copy_buf",
                    "object_capacity_correlation": {
                        "correlations": [
                            {
                                "api": "memcpy",
                                "call_va": "0x30",
                                "status": "POTENTIAL_CAPACITY_MISMATCH",
                                "capacity": 16,
                                "copy_length": 64,
                                "triage": "review",
                                "heuristic_confidence": "high",
                            }
                        ]
                    },
                }
            ],
        })
        result = AnalysisCommandRegistry._prioritize_investigations(state)["investigation_targets"]
        self.assertEqual(result["targets"][0]["kind"], "object_capacity")
        self.assertEqual(result["targets"][0]["metadata"]["status"], "POTENTIAL_CAPACITY_MISMATCH")

    def test_ranking_is_deterministic_and_deduplicated(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "evidence_queries": {
                "object_api_paths": [
                    {"path": ["object:f:0x2", "api:strcpy"], "confidence": "medium"},
                    {"path": ["object:f:0x2", "api:strcpy"], "confidence": "medium"},
                ]
            }
        })
        first = AnalysisCommandRegistry._prioritize_investigations(state)["investigation_targets"]
        second = AnalysisCommandRegistry._prioritize_investigations(state)["investigation_targets"]
        self.assertEqual(first, second)
        self.assertEqual(first["summary"]["candidate_count"], 1)
        self.assertEqual(first["targets"][0]["rank"], 1)

    def test_unknown_evidence_remains_in_queue(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "evidence_queries": {
                "object_api_paths": [
                    {"path": ["object:f:0x3", "api:unknown_api"], "confidence": "unknown"}
                ]
            }
        })
        result = AnalysisCommandRegistry._prioritize_investigations(state)["investigation_targets"]
        self.assertEqual(result["summary"]["returned_count"], 1)
        self.assertEqual(result["targets"][0]["confidence"], "unknown")


if __name__ == "__main__":
    unittest.main()
