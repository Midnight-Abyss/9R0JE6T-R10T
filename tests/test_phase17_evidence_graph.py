import unittest

from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState


class TestPhase17EvidenceGraph(unittest.TestCase):
    def _state(self):
        state = AnalysisState(target_path="sample", sha256="abc", size=1)
        state.add_facts({
            "strings": {"ascii": ["hello"]},
            "xrefs": [{"source_va": "0x1000", "target_va": "0x2000", "kind": "call", "confidence": "high"}],
            "function_analyses": [{
                "name": "sub_1000", "va": "0x1000",
                "register_dataflow": {"chains": [{"register": "rdi", "definition_va": "0x1004", "use_va": "0x1010", "confidence": "heuristic"}]},
                "cfg_register_dataflow": {"chains": []},
                "cfg_stack_dataflow": {"chains": [{"slot": "rbp:-0x20", "definition_va": "0x1008", "use_va": "0x1014", "confidence": "heuristic"}]},
                "memory_api_call_sites": {"call_sites": [{"call_va": "0x1018", "api": "memcpy", "confidence": "medium", "constant_length": 32}]},
                "object_capacity_correlation": {
                    "allocations": [{"allocator": "malloc", "call_va": "0x1000", "constant_size": 64, "size_expression": "64", "capacity_confidence": "high", "pointer_aliases": [{"register": "rbx", "definition_va": "0x1008"}]}],
                    "correlations": [{"call_va": "0x1018", "allocation_va": "0x1000", "status": "WITHIN_RECOVERED_CAPACITY", "confidence": "medium"}],
                },
                "called_functions": ["sub_2000"],
                "referenced_strings": [{"va": "0x3000", "value": "hello"}],
            }],
        })
        return state

    def test_graph_normalizes_existing_evidence(self):
        graph = AnalysisCommandRegistry._build_evidence_graph(self._state())["evidence_graph"]
        self.assertGreater(graph["node_count"], 0)
        self.assertGreater(graph["edge_count"], 0)
        self.assertEqual(graph["node_counts"]["function"], 2)
        self.assertTrue(any(edge["kind"] == "allocates" for edge in graph["edges"]))
        self.assertTrue(any(edge["kind"] == "passes_to" for edge in graph["edges"]))
        self.assertTrue(any(edge["kind"] == "defines" for edge in graph["edges"]))
        self.assertTrue(any(edge["kind"] == "references" for edge in graph["edges"]))

    def test_graph_is_deterministic_and_deduplicates_edges(self):
        state = self._state()
        first = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        second = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        self.assertEqual(first["nodes"], second["nodes"])
        self.assertEqual(first["edges"], second["edges"])
        duplicate_edges = [e for e in first["edges"] if e["source"] == "object:sub_1000:0x1000" and e["kind"] == "passes_to"]
        self.assertEqual(len(duplicate_edges), 1)

    def test_graph_preserves_unknowns_without_inventing_capacity(self):
        state = self._state()
        state.facts["function_analyses"][0]["object_capacity_correlation"] = {"allocations": [], "correlations": [{"call_va": "0x1018", "status": "UNKNOWN_CAPACITY", "confidence": "low"}]}
        graph = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        self.assertFalse(any(e["kind"] == "passes_to" and e["target"] == "instruction:0x1018" for e in graph["edges"]))


    def test_graph_query_reports_taint_candidates_without_confirming_them(self):
        from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState
        state = AnalysisState(target_path="fixture", sha256="abc", size=1)
        state.facts["function_analyses"] = [{"name": "handle_packet", "va": "0x401000"}]
        state.facts["taint_analysis"] = {"candidates": [{
            "candidate_id": "handle_packet:0x401000:0",
            "function": "handle_packet",
            "function_va": "0x401000",
            "sink": "memcpy",
            "cwe_id": "CWE-119",
            "taint_source": "recv",
            "taint_tag": "TAINTED_INPUT",
            "violation_type": "TAINTED_LENGTH_ARGUMENT",
            "validation_status": "candidate_requires_path_feasibility_manual_validation",
        }]}
        state.facts["evidence_graph"] = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        queried = AnalysisCommandRegistry._query_evidence_graph(state)["evidence_queries"]
        self.assertEqual(queried["summary"]["taint_candidates"], 1)
        self.assertEqual(queried["taint_candidates"][0]["validation_status"],
                         "candidate_requires_path_feasibility_manual_validation")

    def test_taint_candidates_are_preserved_as_heuristic_graph_edges(self):
        from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState
        state = AnalysisState(target_path="fixture", sha256="abc", size=1)
        state.facts["function_analyses"] = [{"name": "handle_packet", "va": "0x401000"}]
        state.facts["taint_analysis"] = {"candidates": [{
            "candidate_id": "handle_packet:0x401000:0",
            "function": "handle_packet",
            "function_va": "0x401000",
            "sink": "memcpy",
            "cwe_id": "CWE-119",
            "taint_source": "recv",
            "taint_tag": "TAINTED_INPUT",
            "violation_type": "TAINTED_LENGTH_ARGUMENT",
            "validation_status": "candidate_requires_path_feasibility_manual_validation",
        }]}
        graph = AnalysisCommandRegistry._build_evidence_graph(state)["evidence_graph"]
        candidate_nodes = [node for node in graph["nodes"] if node["type"] == "taint_candidate"]
        self.assertEqual(len(candidate_nodes), 1)
        self.assertEqual(candidate_nodes[0]["confidence"], "heuristic")
        self.assertTrue(any(edge["kind"] == "candidate_tainted_flow" for edge in graph["edges"]))
        self.assertTrue(any(edge["kind"] == "candidate_sink" for edge in graph["edges"]))


if __name__ == "__main__":
    unittest.main()