import copy

import pytest

from reverse_forge.investigation_hypotheses import (
    enrich_report,
    generate_hypotheses,
)


def make_report(paths=None, edges=None):
    # These fixtures represent explicit instruction-level evidence paths.
    # Call-graph-only and API-name-only records are tested separately.
    proven_paths = []
    for item in paths or []:
        record = dict(item)
        record.setdefault("evidence_level", "instruction_level_def_use")
        record.setdefault("dataflow_status", "must_reach")
        record.setdefault("evidence_refs", ["test-source-evidence", "test-sink-evidence"])
        record.setdefault("confidence_score", 0.62)
        proven_paths.append(record)
    return {
        "execution": {
            "facts": {
                "source_sink_paths": proven_paths,
                "evidence_graph": {
                    "nodes": [],
                    "edges": edges or [],
                },
                "function_api_evidence": [],
            }
        },
        "security": {
            "target_integrity_verified": True,
            "dynamic_actions_blocked": True,
        },
    }


def test_explicit_source_sink_path_generates_candidate():
    report = make_report([{
        "source": "recv",
        "sink": "system",
        "function": "handle_request",
        "address": "0x401200",
        "artifact": "sample.elf",
        "evidence": "Static analyzer reported an argument flow.",
        "path": ["handle_request", "recv", "system"],
    }])

    result = generate_hypotheses(report)

    assert result["summary"]["hypothesis_count"] == 1
    assert result["summary"]["evidence_count"] == 1

    hypothesis = result["hypotheses"][0]
    evidence = result["evidence"][0]

    assert hypothesis["status"] == "proposed"
    assert hypothesis["evidence_refs"] == [evidence["id"], "test-sink-evidence", "test-source-evidence"]
    assert hypothesis["candidate_type"] == "potential_unvalidated_data_flow"
    assert hypothesis["falsification_conditions"]
    assert hypothesis["limitations"]


def test_candidate_is_not_confirmed_by_generator():
    result = generate_hypotheses(make_report([{
        "source": "input_source",
        "sink": "command_sink",
    }]))

    hypothesis = result["hypotheses"][0]
    assert hypothesis["status"] == "proposed"
    assert hypothesis["confidence"] is None
    assert result["generation_policy"]["automatic_vulnerability_confirmation"] is False


def test_generic_call_graph_does_not_generate_hypotheses():
    edges = [
        {
            "source": "function:recv",
            "target": "function:system",
            "kind": "calls",
            "confidence": "heuristic",
        }
    ]

    result = generate_hypotheses(make_report(edges=edges))

    assert result["summary"]["hypothesis_count"] == 0
    assert result["summary"]["evidence_count"] == 0


def test_api_names_without_explicit_path_do_not_generate_hypotheses():
    report = make_report()
    report["execution"]["facts"]["function_api_evidence"] = [
        {"function": "main", "api": "recv"},
        {"function": "main", "api": "system"},
    ]

    result = generate_hypotheses(report)
    assert result["summary"]["hypothesis_count"] == 0


def test_missing_source_or_sink_is_rejected():
    result = generate_hypotheses(make_report([
        {"source": "recv"},
        {"sink": "system"},
        {"source": "", "sink": "system"},
    ]))

    assert result["summary"]["rejected_path_count"] == 3
    assert result["summary"]["hypothesis_count"] == 0


def test_identical_source_and_sink_is_rejected():
    result = generate_hypotheses(make_report([
        {"source": "recv", "sink": "recv"},
    ]))

    assert result["summary"]["rejected_path_count"] == 1
    assert result["summary"]["hypothesis_count"] == 0


def test_duplicate_paths_are_deduplicated():
    path = {
        "source": "recv",
        "sink": "system",
        "function": "handler",
        "evidence": "Explicit path evidence.",
    }

    result = generate_hypotheses(make_report([path, copy.deepcopy(path)]))

    assert result["summary"]["input_path_count"] == 2
    assert result["summary"]["hypothesis_count"] == 1
    assert result["summary"]["evidence_count"] == 1


def test_generation_is_deterministic():
    report = make_report([{
        "source": "recv",
        "sink": "system",
        "function": "handler",
    }])

    first = generate_hypotheses(report)
    second = generate_hypotheses(report)

    assert first == second


def test_input_report_is_not_modified():
    report = make_report([{
        "source": "recv",
        "sink": "system",
    }])
    original = copy.deepcopy(report)

    enrich_report(report)

    assert report == original


def test_enriched_report_preserves_phase_d_sections():
    report = make_report([{
        "source": "recv",
        "sink": "system",
    }])

    result = enrich_report(report)

    assert result["execution"] == report["execution"]
    assert result["security"] == report["security"]
    assert "phase_g" in result


def test_empty_paths_produce_explicit_zero_candidate_result():
    result = generate_hypotheses(make_report())

    assert result["summary"] == {
        "input_path_count": 0,
        "rejected_path_count": 0,
        "evidence_count": 0,
        "hypothesis_count": 0,
    }


def test_non_object_input_is_rejected():
    with pytest.raises(TypeError):
        generate_hypotheses([])


def test_non_object_facts_are_handled_safely():
    result = generate_hypotheses({"execution": {"facts": None}})
    assert result["summary"]["hypothesis_count"] == 0
