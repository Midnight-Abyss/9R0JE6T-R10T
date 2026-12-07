import json

import pytest

from reverse_forge.evidence_reasoning import (
    enrich_report,
    _assess_hypothesis,
)


def evidence(eid, function, polarity, text="input validation checks user data"):
    return {
        "id": eid,
        "text": text,
        "function": function,
        "address": hex(0x401000 + len(eid)),
        "artifact": "sample.elf",
        "source": "static-analysis",
        "polarity": polarity,
    }


def test_provenance_is_preserved():
    result = enrich_report({
        "evidence": [evidence("e1", "validate_input", "supports")]
    })
    item = result["evidence"][0]
    assert item["id"] == "e1"
    assert item["provenance"]["function"] == "validate_input"
    assert item["provenance"]["artifact"] == "sample.elf"
    assert item["provenance"]["address"]


def test_cross_function_lexical_correlation_is_candidate_only():
    result = enrich_report({
        "evidence": [
            evidence("e1", "validate_input", "neutral",
                     "input validation checks user supplied network data"),
            evidence("e2", "process_request", "neutral",
                     "input validation checks user supplied network data"),
        ]
    })
    assert result["correlation_count"] == 1
    assert "requires analyst validation" in (
        result["cross_function_correlations"][0]["interpretation"]
    )


def test_same_function_does_not_create_cross_function_link():
    result = enrich_report({
        "evidence": [
            evidence("e1", "same_function", "neutral"),
            evidence("e2", "same_function", "neutral"),
        ]
    })
    assert result["correlation_count"] == 0


def test_two_independent_support_sources_support_hypothesis():
    report = {
        "evidence": [
            evidence("e1", "function_a", "supports"),
            evidence("e2", "function_b", "supports"),
        ],
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Input validation may be incomplete",
            "confidence": 0.8,
            "evidence_refs": ["e1", "e2"],
        }],
    }
    assessment = enrich_report(report)["hypothesis_assessments"][0]
    assert assessment["status"] == "supported"
    assert assessment["independent_support_sources"] == 2
    assert assessment["calibrated_evidence_confidence"] <= 0.90


def test_two_independent_refutation_sources_refute_hypothesis():
    report = {
        "evidence": [
            evidence("e1", "function_a", "refutes"),
            evidence("e2", "function_b", "refutes"),
        ],
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Input validation is absent",
            "evidence_refs": ["e1", "e2"],
        }],
    }
    assessment = enrich_report(report)["hypothesis_assessments"][0]
    assert assessment["status"] == "refuted"


def test_conflicting_evidence_is_inconclusive():
    report = {
        "evidence": [
            evidence("e1", "function_a", "supports"),
            evidence("e2", "function_b", "refutes"),
        ],
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Input validation is incomplete",
            "evidence_refs": ["e1", "e2"],
        }],
    }
    assessment = enrich_report(report)["hypothesis_assessments"][0]
    assert assessment["status"] == "inconclusive"
    assert "Conflicting" in assessment["reason"]


def test_unlinked_hypothesis_remains_proposed():
    result = enrich_report({
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Potential unsafe input handling",
            "confidence": 0.75,
        }]
    })
    assessment = result["hypothesis_assessments"][0]
    assert assessment["status"] == "proposed"
    assert assessment["calibrated_evidence_confidence"] == 0.0


def test_single_source_cannot_confirm_hypothesis():
    report = {
        "evidence": [evidence("e1", "function_a", "supports")],
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Potential input issue",
            "evidence_refs": ["e1"],
        }],
    }
    assessment = enrich_report(report)["hypothesis_assessments"][0]
    assert assessment["status"] == "inconclusive"


def test_unknown_evidence_reference_is_not_trusted():
    report = {
        "evidence": [evidence("e1", "function_a", "supports")],
        "hypotheses": [{
            "id": "h1",
            "hypothesis": "Potential input issue",
            "evidence_refs": ["e1", "missing"],
        }],
    }
    assessment = enrich_report(report)["hypothesis_assessments"][0]
    assert assessment["status"] == "inconclusive"
    assert assessment["supporting_evidence_ids"] == ["e1"]


def test_invalid_report_type_rejected():
    with pytest.raises(TypeError):
        enrich_report([])


def test_output_is_json_serializable_and_does_not_mutate_input():
    source = {
        "execution_status": "completed",
        "evidence": [evidence("e1", "function_a", "neutral")],
    }
    before = json.dumps(source, sort_keys=True)
    result = enrich_report(source)
    assert json.dumps(result)
    assert json.dumps(source, sort_keys=True) == before


def test_policy_disables_dynamic_execution_and_auto_confirmation():
    result = enrich_report({})
    assert result["assessment_policy"]["dynamic_execution"] is False
    assert result["assessment_policy"]["automatic_vulnerability_confirmation"] is False


def test_empty_report_is_valid():
    result = enrich_report({})
    assert result["evidence_count"] == 0
    assert result["hypothesis_count"] == 0
    assert result["correlation_count"] == 0


def test_phase_d_security_integrity_is_propagated():
    result = enrich_report({
        "execution_status": "completed",
        "security": {"target_integrity_verified": True},
    })
    assert result["source_report_summary"]["target_integrity"] is True


def test_phase_e_does_not_coerce_malformed_integrity():
    result = enrich_report({
        "security": {"target_integrity_verified": "true"},
    })
    assert result["source_report_summary"]["target_integrity"] is None


def test_phase_e_marks_absent_hypotheses_explicitly():
    result = enrich_report({})
    assert result["hypothesis_count"] == 0
    assert (
        result["source_report_summary"]["hypothesis_extraction_status"]
        == "none_found_in_source_report"
    )
