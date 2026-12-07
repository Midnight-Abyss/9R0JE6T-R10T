"""Phase F: validate investigation evidence and assemble deterministic findings.

Read-only report processing. This module does not execute or modify targets.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "1.0"
VALID_STATUSES = {"supported", "refuted", "proposed", "inconclusive"}


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    )


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def object_hash(value: Any) -> str:
    return sha256_bytes(canonical_json(value).encode("utf-8"))


def load_json(path: str | Path) -> tuple[dict, str]:
    source = Path(path)
    if not source.is_file():
        raise FileNotFoundError(f"Report does not exist: {source}")
    raw = source.read_bytes()
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise TypeError(f"Report must contain a JSON object: {source}")
    return parsed, sha256_bytes(raw)


def _valid_id(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _normalize_evidence(report: dict) -> tuple[dict, list]:
    items = report.get("evidence", [])
    if not isinstance(items, list):
        raise TypeError("Phase E evidence must be a list")

    registry = {}
    issues = []

    for index, item in enumerate(items):
        if not isinstance(item, dict):
            issues.append({
                "type": "malformed_evidence",
                "location": f"evidence[{index}]",
            })
            continue

        evidence_id = item.get("id")
        if not _valid_id(evidence_id):
            issues.append({
                "type": "missing_evidence_id",
                "location": f"evidence[{index}]",
            })
            continue

        if evidence_id in registry:
            issues.append({
                "type": "duplicate_evidence_id",
                "evidence_id": evidence_id,
                "location": f"evidence[{index}]",
            })
            continue

        provenance = item.get("provenance", {})
        if not isinstance(provenance, dict):
            provenance = {}
            issues.append({
                "type": "malformed_provenance",
                "evidence_id": evidence_id,
            })

        registry[evidence_id] = {
            "id": evidence_id,
            "description": str(item.get("description", "")),
            "polarity": str(item.get("polarity", "unspecified")),
            "provenance": provenance,
        }

    return registry, issues


def _validate_correlations(report: dict, evidence_ids: set) -> tuple[list, list]:
    correlations = report.get("cross_function_correlations", [])
    if not isinstance(correlations, list):
        return [], [{"type": "malformed_correlations"}]

    valid = []
    issues = []

    for index, item in enumerate(correlations):
        if not isinstance(item, dict):
            issues.append({
                "type": "malformed_correlation",
                "location": f"correlations[{index}]",
            })
            continue

        left = item.get("left_evidence_id")
        right = item.get("right_evidence_id")
        missing = [x for x in (left, right) if x not in evidence_ids]

        if missing:
            issues.append({
                "type": "dangling_correlation_reference",
                "location": f"correlations[{index}]",
                "missing_ids": missing,
            })
            continue

        if left == right:
            issues.append({
                "type": "self_referencing_correlation",
                "location": f"correlations[{index}]",
            })
            continue

        valid.append({
            "left_evidence_id": left,
            "right_evidence_id": right,
            "functions": item.get("functions", []),
            "shared_terms": item.get("shared_terms", []),
            "jaccard_similarity": item.get("jaccard_similarity"),
            "interpretation": item.get(
                "interpretation", "Unverified correlation"
            ),
        })

    return valid, issues


def _assessments(report: dict) -> tuple[list, list]:
    items = report.get("hypothesis_assessments", [])
    if not isinstance(items, list):
        raise TypeError("Phase E hypothesis_assessments must be a list")

    valid = []
    issues = []
    seen = set()

    for index, item in enumerate(items):
        if not isinstance(item, dict):
            issues.append({
                "type": "malformed_hypothesis_assessment",
                "location": f"hypothesis_assessments[{index}]",
            })
            continue

        hypothesis_id = item.get("hypothesis_id")
        if not _valid_id(hypothesis_id):
            issues.append({
                "type": "missing_hypothesis_id",
                "location": f"hypothesis_assessments[{index}]",
            })
            continue

        if hypothesis_id in seen:
            issues.append({
                "type": "duplicate_hypothesis_id",
                "hypothesis_id": hypothesis_id,
            })
            continue
        seen.add(hypothesis_id)

        status = item.get("status")
        if status not in VALID_STATUSES:
            issues.append({
                "type": "invalid_hypothesis_status",
                "hypothesis_id": hypothesis_id,
                "value": status,
            })
            continue

        valid.append(item)

    return valid, issues


def _target_integrity_value(phase_d):
    security = phase_d.get("security")
    if isinstance(security, dict) and "target_integrity_verified" in security:
        value = security["target_integrity_verified"]
        return value if isinstance(value, bool) else None

    # Compatibility with older Phase D report schemas.
    value = phase_d.get("target_integrity")
    return value if isinstance(value, bool) else None


def validate_reports(phase_d: dict, phase_e: dict) -> dict:
    if not isinstance(phase_d, dict) or not isinstance(phase_e, dict):
        raise TypeError("Both reports must be JSON objects")

    evidence, evidence_issues = _normalize_evidence(phase_e)
    evidence_ids = set(evidence)

    correlations, correlation_issues = _validate_correlations(
        phase_e, evidence_ids
    )
    assessments, assessment_issues = _assessments(phase_e)

    issues = evidence_issues + correlation_issues + assessment_issues
    findings = []

    target_integrity = _target_integrity_value(phase_d)
    integrity_verified = target_integrity is True

    for assessment in assessments:
        refs = []
        for key in (
            "supporting_evidence_ids",
            "refuting_evidence_ids",
            "neutral_or_unspecified_evidence_ids",
        ):
            value = assessment.get(key, [])
            if isinstance(value, list):
                refs.extend(value)
            elif value is not None:
                issues.append({
                    "type": "malformed_assessment_references",
                    "hypothesis_id": assessment["hypothesis_id"],
                    "field": key,
                })

        refs = sorted(set(x for x in refs if _valid_id(x)))
        missing = sorted(set(refs) - evidence_ids)
        resolved = sorted(set(refs) & evidence_ids)

        if missing:
            issues.append({
                "type": "dangling_hypothesis_reference",
                "hypothesis_id": assessment["hypothesis_id"],
                "missing_ids": missing,
            })

        status = assessment["status"]

        if status == "supported" and not missing and resolved and integrity_verified:
            disposition = "supported_candidate"
        elif status == "refuted":
            disposition = "refuted_candidate"
        elif status == "inconclusive":
            disposition = "inconclusive"
        else:
            disposition = "proposed"

        confidence = assessment.get("calibrated_evidence_confidence")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not 0.0 <= confidence <= 1.0
        ):
            confidence = None
            issues.append({
                "type": "invalid_calibrated_confidence",
                "hypothesis_id": assessment["hypothesis_id"],
            })

        findings.append({
            "finding_id": "finding_" + object_hash({
                "hypothesis_id": assessment["hypothesis_id"],
                "claim": assessment.get("claim", ""),
            })[:16],
            "hypothesis_id": assessment["hypothesis_id"],
            "claim": str(assessment.get("claim", "")),
            "hypothesis_status": status,
            "disposition": disposition,
            "evidence_ids": resolved,
            "unresolved_evidence_ids": missing,
            "calibrated_evidence_confidence": confidence,
            "independent_support_sources": assessment.get(
                "independent_support_sources"
            ),
            "independent_refutation_sources": assessment.get(
                "independent_refutation_sources"
            ),
            "reason": assessment.get("reason", ""),
            "limitations": list(assessment.get("limitations", []))
            if isinstance(assessment.get("limitations", []), list)
            else ["Malformed limitations field"],
        })

    findings.sort(key=lambda x: x["finding_id"])
    issues.sort(key=canonical_json)

    return {
        "schema_version": SCHEMA_VERSION,
        "validation_policy": {
            "supported_candidate_requires": [
                "supported hypothesis assessment",
                "all evidence references resolve",
                "at least one resolved evidence reference",
                "target_integrity is explicitly true",
            ],
            "severity_assignment": "not_performed",
            "vulnerability_confirmation": "not_performed",
            "dynamic_execution": False,
            "missing_data": "unverified",
        },
        "target_integrity": {
            "value": target_integrity,
            "verified": integrity_verified,
        },
        "evidence_registry": {
            "count": len(evidence),
            "ids": sorted(evidence_ids),
            "records": [evidence[x] for x in sorted(evidence)],
        },
        "correlations": {
            "count": len(correlations),
            "records": correlations,
        },
        "findings": findings,
        "validation": {
            "status": "completed_with_issues" if issues else "completed",
            "issue_count": len(issues),
            "issues": issues,
        },
    }


def assemble_report(
    phase_d: dict,
    phase_e: dict,
    phase_d_hash: str | None = None,
    phase_e_hash: str | None = None,
) -> dict:
    validated = validate_reports(phase_d, phase_e)

    source_hashes = {
        "phase_d_sha256": phase_d_hash or object_hash(phase_d),
        "phase_e_sha256": phase_e_hash or object_hash(phase_e),
    }

    body = {
        "schema_version": SCHEMA_VERSION,
        "source_hashes": source_hashes,
        "source_summary": {
            "execution_status": phase_d.get("execution_status"),
            "objective": phase_d.get("objective"),
            "phase_e_evidence_count": phase_e.get("evidence_count"),
            "phase_e_hypothesis_count": phase_e.get("hypothesis_count"),
        },
        **validated,
    }

    body["report_sha256"] = object_hash(body)
    return body


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Phase D/E reports and assemble Phase F findings."
    )
    parser.add_argument("--phase-d", required=True)
    parser.add_argument("--phase-e", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    phase_d, phase_d_hash = load_json(args.phase_d)
    phase_e, phase_e_hash = load_json(args.phase_e)

    result = assemble_report(
        phase_d, phase_e, phase_d_hash, phase_e_hash
    )

    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(
        json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(destination)

    print(json.dumps({
        "status": result["validation"]["status"],
        "output": str(destination),
        "finding_count": len(result["findings"]),
        "supported_candidates": sum(
            x["disposition"] == "supported_candidate"
            for x in result["findings"]
        ),
        "refuted_candidates": sum(
            x["disposition"] == "refuted_candidate"
            for x in result["findings"]
        ),
        "validation_issues": result["validation"]["issue_count"],
        "report_sha256": result["report_sha256"],
        "dynamic_execution": False,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
