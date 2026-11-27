import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase18EvidenceQueries(unittest.TestCase):
    def test_queries_explicit_object_to_api_path(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({"evidence_graph": {
            "nodes": [
                {"id": "object:f:0x1000", "type": "object", "label": "malloc@0x1000"},
                {"id": "register:rbx", "type": "register", "label": "rbx"},
                {"id": "instruction:0x1010", "type": "instruction", "label": "0x1010"},
                {"id": "api:memcpy", "type": "api", "label": "memcpy"},
            ],
            "edges": [
                {"source": "object:f:0x1000", "kind": "passes_to", "target": "register:rbx", "confidence": "high"},
                {"source": "register:rbx", "kind": "aliases", "target": "instruction:0x1010", "confidence": "medium"},
                {"source": "instruction:0x1010", "kind": "calls", "target": "api:memcpy", "confidence": "medium"},
            ],
        }})
        result = AnalysisCommandRegistry._query_evidence_graph(state)["evidence_queries"]
        self.assertEqual(result["summary"]["object_api_paths"], 1)
        self.assertEqual(result["object_api_paths"][0]["path"], [
            "object:f:0x1000", "register:rbx", "instruction:0x1010", "api:memcpy"
        ])

    def test_queries_are_bounded_and_deterministic(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({"evidence_graph": {
            "nodes": [
                {"id": "object:f:0x1", "type": "object", "label": "o"},
                {"id": "object:f:0x2", "type": "object", "label": "o2"},
            ],
            "edges": [
                {"source": "object:f:0x1", "kind": "aliases", "target": "object:f:0x2", "confidence": "heuristic"},
                {"source": "object:f:0x2", "kind": "aliases", "target": "object:f:0x1", "confidence": "heuristic"},
            ],
        }})
        first = AnalysisCommandRegistry._query_evidence_graph(state)["evidence_queries"]
        second = AnalysisCommandRegistry._query_evidence_graph(state)["evidence_queries"]
        self.assertEqual(first, second)
        self.assertEqual(first["summary"]["alias_chains"], 2)


if __name__ == "__main__":
    unittest.main()