import copy
import json

import pytest

from reverse_forge.investigation_validation import (
    assemble_report,
    canonical_json,
    validate_reports,
)


def evidence(eid="e1"):
    return {
        "id": eid,
        "description": "Input validation evidence",
        "polarity": "supports",
        "provenance": {
            "function": "validate_input",
            "address": "0x401000",
            "artifact": "sample.elf",
            "source": "static-analysis",
        },
    }


def assessment(status="supported", refs=None):
    return {
        "hypothesis_id": "h1",
        "claim": "Input validation may be incomplete",
        "status": status,
        "reason": "Test assessment",
        "calibrated_evidence_confidence": 0.7,
        "supporting_evidence_ids": refs if refs is not None else ["e1"],
        "refuting_evidence_ids": [],
        "neutral_or_unspecified_evidence_ids": [],
        "limitations": ["Heuristic assessment"],
    }


def reports():
    return (
        {
            "execution_status": "completed",
            "objective": "general",
            "target_integrity": True,
        },
        {
            "evidence": [evidence()],
            "evidence_count": 1,
            "cross_function_correlations": [],
            "hypothesis_assessments": [assessment()],
            "hypothesis_count": 1,
        },
    )


def test_supported_candidate_requires_integrity_and_resolved_evidence():
    d, e = reports()
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "supported_candidate"


def test_missing_target_integrity_never_qualifies():
    d, e = reports()
    d["target_integrity"] = None
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "proposed"


def test_false_target_integrity_never_qualifies():
    d, e = reports()
    d["target_integrity"] = False
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "proposed"


def test_dangling_evidence_reference_is_reported():
    d, e = reports()
    e["hypothesis_assessments"][0]["supporting_evidence_ids"] = ["missing"]
    result = validate_reports(d, e)
    finding = result["findings"][0]
    assert finding["disposition"] == "proposed"
    assert finding["unresolved_evidence_ids"] == ["missing"]
    assert result["validation"]["issue_count"] > 0


def test_duplicate_evidence_ids_are_reported():
    d, e = reports()
    e["evidence"].append(evidence())
    result = validate_reports(d, e)
    assert any(
        x["type"] == "duplicate_evidence_id"
        for x in result["validation"]["issues"]
    )


def test_refuted_hypothesis_remains_visible():
    d, e = reports()
    e["hypothesis_assessments"] = [assessment("refuted")]
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "refuted_candidate"


def test_inconclusive_hypothesis_remains_visible():
    d, e = reports()
    e["hypothesis_assessments"] = [assessment("inconclusive")]
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "inconclusive"


def test_proposed_hypothesis_remains_visible():
    d, e = reports()
    e["hypothesis_assessments"] = [assessment("proposed")]
    result = validate_reports(d, e)
    assert result["findings"][0]["disposition"] == "proposed"


def test_dangling_correlation_is_rejected():
    d, e = reports()
    e["cross_function_correlations"] = [{
        "left_evidence_id": "e1",
        "right_evidence_id": "missing",
    }]
    result = validate_reports(d, e)
    assert result["correlations"]["count"] == 0
    assert any(
        x["type"] == "dangling_correlation_reference"
        for x in result["validation"]["issues"]
    )


def test_duplicate_hypothesis_ids_are_reported():
    d, e = reports()
    e["hypothesis_assessments"].append(assessment())
    result = validate_reports(d, e)
    assert any(
        x["type"] == "duplicate_hypothesis_id"
        for x in result["validation"]["issues"]
    )


def test_invalid_confidence_is_not_propagated():
    d, e = reports()
    e["hypothesis_assessments"][0]["calibrated_evidence_confidence"] = 4.2
    result = validate_reports(d, e)
    assert result["findings"][0]["calibrated_evidence_confidence"] is None


def test_deterministic_report_hash():
    d, e = reports()
    first = assemble_report(d, e)
    second = assemble_report(d, e)
    assert first == second
    assert first["report_sha256"]


def test_source_hashes_are_retained():
    d, e = reports()
    result = assemble_report(d, e, "d-hash", "e-hash")
    assert result["source_hashes"] == {
        "phase_d_sha256": "d-hash",
        "phase_e_sha256": "e-hash",
    }


def test_inputs_are_not_mutated():
    d, e = reports()
    d_before = copy.deepcopy(d)
    e_before = copy.deepcopy(e)
    validate_reports(d, e)
    assert d == d_before
    assert e == e_before


def test_malformed_top_level_report_rejected():
    with pytest.raises(TypeError):
        validate_reports([], {})


def test_invalid_json_canonical_nan_rejected():
    with pytest.raises(ValueError):
        canonical_json({"invalid": float("nan")})


def test_policy_does_not_assign_severity_or_confirm_vulnerability():
    d, e = reports()
    result = validate_reports(d, e)
    assert result["validation_policy"]["severity_assignment"] == "not_performed"
    assert result["validation_policy"]["vulnerability_confirmation"] == "not_performed"
    assert result["validation_policy"]["dynamic_execution"] is False


def test_empty_reports_are_valid_but_not_findings():
    result = validate_reports({}, {})
    assert result["findings"] == []
    assert result["target_integrity"]["verified"] is False


def test_invalid_status_is_not_accepted_as_assessment():
    d, e = reports()
    e["hypothesis_assessments"][0]["status"] = "confirmed_vulnerability"
    result = validate_reports(d, e)
    assert result["findings"] == []
    assert any(
        x["type"] == "invalid_hypothesis_status"
        for x in result["validation"]["issues"]
    )


def test_nested_true_target_integrity_is_accepted():
    d, e = reports()
    d["security"] = {"target_integrity_verified": True}
    d["target_integrity"] = False
    result = validate_reports(d, e)
    assert result["target_integrity"]["value"] is True
    assert result["target_integrity"]["verified"] is True
    assert result["findings"][0]["disposition"] == "supported_candidate"


def test_nested_false_target_integrity_overrides_legacy_true():
    d, e = reports()
    d["security"] = {"target_integrity_verified": False}
    result = validate_reports(d, e)
    assert result["target_integrity"]["value"] is False
    assert result["target_integrity"]["verified"] is False
    assert result["findings"][0]["disposition"] == "proposed"


def test_malformed_nested_integrity_is_unverified():
    d, e = reports()
    d["security"] = {"target_integrity_verified": "true"}
    result = validate_reports(d, e)
    assert result["target_integrity"]["value"] is None
    assert result["target_integrity"]["verified"] is False
    assert result["findings"][0]["disposition"] == "proposed"


def test_missing_integrity_is_unverified():
    d, e = reports()
    d.pop("target_integrity", None)
    result = validate_reports(d, e)
    assert result["target_integrity"]["value"] is None
    assert result["target_integrity"]["verified"] is False
