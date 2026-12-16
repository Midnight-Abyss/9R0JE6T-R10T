#!/usr/bin/env python3
"""Audit typed Morrow scope evidence without conflating fixtures and real-world data."""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

SHA256 = re.compile(r"^[a-f0-9]{64}$")
IMMUTABLE_COMMIT = re.compile(r"^[a-f0-9]{7,40}$")
VERSION_TAG = re.compile(r"^v?\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
SNAPSHOT_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)?$")
SNAPSHOT_SHA = re.compile(r"^sha256:[a-f0-9]{64}$")
ZENODO_DOI = re.compile(r"^10\.5281/zenodo\.\d+$", re.IGNORECASE)
FIGSHARE_DOI = re.compile(r"^10\.6084/m9\.figshare\.\d+\.v\d+$", re.IGNORECASE)
API_SNAPSHOT_SHA = re.compile(r"^api-snapshot-sha256:[a-f0-9]{64}$", re.IGNORECASE)
REAL_CLASSES = {"upstream_binary", "compiled_upstream_source", "reproducible_build", "live_dataset", "formal_vector"}
FIXTURE_CLASSES = {"generated_fixture", "malformed_adversarial"}
ENVIRONMENT_CLASSES = {"environment_sample"}
NON_READINESS_CLASSES = FIXTURE_CLASSES | ENVIRONMENT_CLASSES


def immutable_revision(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    normalized = value.strip().lower()
    if normalized in {"main", "master", "latest", "head", "trunk", "develop"}:
        return False
    return bool(IMMUTABLE_COMMIT.fullmatch(normalized)
                or VERSION_TAG.fullmatch(value.strip())
                or SNAPSHOT_DATE.fullmatch(value.strip())
                or SNAPSHOT_SHA.fullmatch(normalized)
                or ZENODO_DOI.fullmatch(value.strip())
                or FIGSHARE_DOI.fullmatch(value.strip())
                or API_SNAPSHOT_SHA.fullmatch(normalized))


def parse_time(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def expected_revision_for_domain(domain: dict, default_revision: str, override: str | None = None) -> str:
    return override or domain.get("analysis_revision") or default_revision


def audit(path: Path, expected_commit: str | None = None) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    default_expected_commit = expected_commit or doc.get("analysis_revision")
    errors, warnings, summaries = [], [], []
    if not isinstance(default_expected_commit, str) or len(default_expected_commit) < 7:
        errors.append("missing_or_invalid_analysis_revision")
        default_expected_commit = ""
    seen_domains, seen_ids = set(), set()

    if doc.get("schema_version") != "2.0":
        errors.append("unsupported_schema_version")

    for domain in doc.get("domains", []):
        cid = domain.get("capability_id")
        if not isinstance(cid, str) or not cid or cid in seen_domains:
            errors.append(f"invalid_or_duplicate_capability_id:{cid}")
            continue
        seen_domains.add(cid)
        domain_expected_commit = expected_revision_for_domain(domain, default_expected_commit, expected_commit)
        if not isinstance(domain_expected_commit, str) or len(domain_expected_commit) < 7:
            errors.append(f"missing_or_invalid_domain_analysis_revision:{cid}")
            domain_expected_commit = ""
        policy = domain.get("evidence_policy", {})
        required = set(policy.get("required_classes", []))
        if not required or not required <= REAL_CLASSES:
            errors.append(f"invalid_required_classes:{cid}")

        min_total = policy.get("minimum_distinct_evidence", 10)
        min_analyzed = policy.get("minimum_analyzed_evidence", min_total)
        min_oracle = policy.get("minimum_oracle_checked", min_analyzed)
        min_source_families = policy.get("minimum_distinct_source_families", 3)
        max_disagreements = policy.get("maximum_oracle_disagreements", 0)

        evidence = domain.get("evidence", [])
        valid_real, analyzed_real, oracle_agreed_real, oracle_disagreed_real = set(), set(), set(), set()
        eligible_source_families = set()
        fixture_hashes, fixture_analyzed, fixture_oracle_checked = set(), set(), set()
        environment_hashes, environment_analyzed, environment_oracle_checked = set(), set(), set()
        class_counts, reasons = Counter(), []

        for item in evidence:
            eid = item.get("evidence_id")
            if not isinstance(eid, str) or not eid or eid in seen_ids:
                errors.append(f"invalid_or_duplicate_evidence_id:{cid}:{eid}")
                continue
            seen_ids.add(eid)
            cls = item.get("evidence_class")
            class_counts[cls] += 1
            is_real_candidate = cls in REAL_CLASSES and cls in required

            digest = item.get("sha256")
            source = item.get("source", {})
            license_info = item.get("license", {})
            if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                reasons.append(f"missing_or_invalid_sha256:{eid}")
                continue
            if not isinstance(source, dict) or not source.get("uri") or not source.get("revision_or_release"):
                reasons.append(f"incomplete_source_provenance:{eid}")
                continue
            if is_real_candidate and not immutable_revision(source.get("revision_or_release")):
                reasons.append(f"mutable_or_unpinned_source_revision:{eid}")
                continue
            if cls in {"compiled_upstream_source", "reproducible_build"}:
                if not IMMUTABLE_COMMIT.fullmatch(str(source.get("revision_or_release", ""))):
                    reasons.append(f"compiled_source_commit_not_pinned:{eid}")
                    continue
                if not source.get("repository") or not source.get("build_recipe") or not source.get("toolchain"):
                    reasons.append(f"compiled_source_build_provenance_incomplete:{eid}")
                    continue
                toolchain = str(source.get("toolchain", "")).lower()
                if any(term in toolchain for term in ("not pinned", "not yet pinned", "not recorded", "not captured", "unknown")):
                    reasons.append(f"compiled_source_toolchain_not_pinned:{eid}")
                    continue
            if not isinstance(license_info, dict):
                reasons.append(f"license_record_missing:{eid}")
                continue
            if not parse_time(item.get("collected_at")):
                reasons.append(f"invalid_collected_at:{eid}")
                continue

            if is_real_candidate and policy.get("license_required", True) and license_info.get("status") != "verified":
                reasons.append(f"license_not_verified:{eid}")
                continue
            if cls not in REAL_CLASSES and cls not in NON_READINESS_CLASSES:
                errors.append(f"unknown_evidence_class:{cid}:{eid}:{cls}")
                continue

            runs = item.get("analysis_runs", [])
            has_current_analysis = any(
                isinstance(run, dict)
                and run.get("outcome") == "completed"
                and run.get("morrow_commit") == domain_expected_commit
                and run.get("engine")
                and run.get("engine_version")
                and parse_time(run.get("completed_at"))
                for run in runs
            )
            checks = [
                check for check in item.get("oracle_checks", [])
                if isinstance(check, dict)
                and check.get("oracle")
                and check.get("oracle_version")
                and parse_time(check.get("checked_at"))
            ]
            has_oracle_agreement = any(check.get("outcome") == "agree" for check in checks)
            has_oracle_disagreement = any(check.get("outcome") == "disagree" for check in checks)

            if cls in FIXTURE_CLASSES:
                fixture_hashes.add(digest)
                if has_current_analysis:
                    fixture_analyzed.add(digest)
                if checks:
                    fixture_oracle_checked.add(digest)
            elif cls in ENVIRONMENT_CLASSES:
                environment_hashes.add(digest)
                if has_current_analysis:
                    environment_analyzed.add(digest)
                if checks:
                    environment_oracle_checked.add(digest)

            if is_real_candidate:
                lineage = item.get("lineage", {})
                source_family_id = lineage.get("source_family_id") if isinstance(lineage, dict) else None
                if not isinstance(source_family_id, str) or not source_family_id.strip():
                    reasons.append(f"missing_source_family_id:{eid}")
                    continue
                valid_real.add(digest)
                eligible_source_families.add(source_family_id)
                if has_current_analysis:
                    analyzed_real.add(digest)
                if has_oracle_agreement:
                    oracle_agreed_real.add(digest)
                if has_oracle_disagreement:
                    oracle_disagreed_real.add(digest)

        ready = (
            len(valid_real) >= min_total
            and len(analyzed_real) >= min_analyzed
            and len(oracle_agreed_real) >= min_oracle
            and len(eligible_source_families) >= min_source_families
            and len(oracle_disagreed_real) <= max_disagreements
        )
        if len(eligible_source_families) < min_source_families:
            warnings.append(
                f"source_family_diversity_below_minimum:{cid}:"
                f"{len(eligible_source_families)}<{min_source_families}"
            )
        if not ready:
            warnings.append(f"readiness_gate_not_met:{cid}")
        summaries.append({
            "capability_id": cid,
            "evidence_class_counts": dict(class_counts),
            "distinct_eligible_real_world": len(valid_real),
            "distinct_eligible_source_families": len(eligible_source_families),
            "minimum_distinct_source_families": min_source_families,
            "expected_morrow_commit": domain_expected_commit,
            "analyzed_by_expected_commit": len(analyzed_real),
            "oracle_agreed_real_world": len(oracle_agreed_real),
            "oracle_disagreed_real_world": len(oracle_disagreed_real),
            "generated_or_adversarial_hashes": len(fixture_hashes),
            "fixtures_analyzed_by_expected_commit": len(fixture_analyzed),
            "fixtures_with_oracle_checks": len(fixture_oracle_checked),
            "environment_sample_hashes": len(environment_hashes),
            "environment_samples_analyzed_by_expected_commit": len(environment_analyzed),
            "environment_samples_with_oracle_checks": len(environment_oracle_checked),
            "ready": ready,
            "evidence_warnings": reasons,
        })

    if len(seen_domains) != 45:
        errors.append(f"expected_45_domains_got:{len(seen_domains)}")
    return {
        "ok": not errors,
        "schema_version": doc.get("schema_version"),
        "expected_morrow_commit": default_expected_commit,
        "domain_count": len(seen_domains),
        "ready_domains": sum(item["ready"] for item in summaries),
        "pending_domains": sum(not item["ready"] for item in summaries),
        "errors": errors,
        "warnings": warnings,
        "domains": summaries,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "manifest",
        nargs="?",
        type=Path,
        default=Path("training_data/manifests/scope_evidence_v2.json"),
    )
    parser.add_argument(
        "--morrow-commit",
        help="Optional override for the pinned analysis_revision in the manifest",
    )
    args = parser.parse_args()
    result = audit(args.manifest, args.morrow_commit)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result["ok"] else 1)


if __name__ == "__main__":
    main()
