#!/usr/bin/env python3
"""Merge a verified live-domain workflow artifact into a manifest preview.

The script is deliberately offline: it validates downloaded snapshots and per-record
provenance, then writes a preview manifest. It never mutates the checked-in manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_payload_hash(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return sha256(encoded)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid_jsonl_line:{line_number}:{exc}") from exc
    return rows


def evidence_domain(evidence_id: str) -> str:
    if not evidence_id.startswith("live-"):
        raise ValueError(f"invalid_live_evidence_id:{evidence_id}")
    domain, separator, suffix = evidence_id[5:].rpartition("-")
    if not separator or not domain or not suffix:
        raise ValueError(f"invalid_live_evidence_id:{evidence_id}")
    return domain


def merge_live_evidence(
    manifest: dict,
    live_manifest: dict,
    samples: list[dict],
    evidence_document: dict,
    snapshot_dir: Path,
) -> tuple[dict, dict]:
    records = evidence_document.get("evidence", [])
    if len(records) != evidence_document.get("record_count"):
        raise ValueError("live_evidence_record_count_mismatch")
    domain_map = {domain["capability_id"]: domain for domain in manifest["domains"]}
    live_domain_ids = {evidence_domain(item["evidence_id"]) for item in records}
    if not live_domain_ids or not live_domain_ids <= set(domain_map):
        raise ValueError("live_evidence_contains_unknown_or_empty_domains")
    expected_live_revision = evidence_document.get("analysis_revision")
    if not isinstance(expected_live_revision, str) or not re.fullmatch(r"[a-f0-9]{40}", expected_live_revision):
        raise ValueError("live_evidence_analysis_revision_must_be_full_commit_sha")
    for evidence in records:
        runs = evidence.get("analysis_runs", [])
        if not any(
            run.get("morrow_commit") == expected_live_revision
            and run.get("outcome") == "completed"
            and run.get("engine")
            and run.get("engine_version")
            for run in runs
        ):
            raise ValueError(f"live_evidence_analysis_revision_mismatch:{evidence.get('evidence_id')}")
    # The preview is an analysis snapshot: update pins only for domains with no
    # pre-existing evidence. Never silently invalidate earlier analysis records.
    for domain_id in live_domain_ids:
        domain = domain_map[domain_id]
        current_revision = domain.get("analysis_revision", manifest["analysis_revision"])
        if current_revision != expected_live_revision:
            if domain.get("evidence"):
                raise ValueError(f"analysis_revision_migration_requires_reanalysis:{domain_id}")
            domain["analysis_revision"] = expected_live_revision

    snapshots = live_manifest.get("snapshots", {})
    if not snapshots:
        raise ValueError("live_snapshot_manifest_empty")

    # Re-hash the exact bytes in this workflow workspace; never trust the manifest alone.
    verified_snapshots = {}
    for name, metadata in snapshots.items():
        path = snapshot_dir / name
        if not path.is_file():
            raise ValueError(f"snapshot_missing:{name}")
        raw = path.read_bytes()
        actual = sha256(raw)
        if len(raw) != metadata["bytes"] or actual != metadata["sha256"]:
            raise ValueError(f"snapshot_integrity_mismatch:{name}:{actual}")
        verified_snapshots[name] = actual

    if len(samples) != live_manifest.get("record_count"):
        raise ValueError("live_manifest_sample_count_mismatch")
    observed_domain_counts = Counter(sample["domain"] for sample in samples)
    if dict(sorted(observed_domain_counts.items())) != dict(sorted(live_manifest.get("domain_counts", {}).items())):
        raise ValueError("live_manifest_domain_counts_mismatch")

    sample_map = {}
    for sample in samples:
        key = (sample["domain"], sample["record_id"])
        if key in sample_map:
            raise ValueError(f"duplicate_live_sample:{key}")
        sample_map[key] = sample

    domains = domain_map
    existing_ids = {
        evidence["evidence_id"]
        for domain in manifest["domains"]
        for evidence in domain["evidence"]
    }
    existing_hashes = {
        evidence["sha256"]: evidence["evidence_id"]
        for domain in manifest["domains"]
        for evidence in domain["evidence"]
    }
    added = []
    skipped = []
    by_domain = Counter()
    by_license = Counter()
    by_oracle = Counter()

    if len(samples) != len(records):
        raise ValueError("live_sample_count_mismatch")

    for evidence in records:
        domain_id = evidence_domain(evidence["evidence_id"])
        if not evidence["evidence_id"].endswith("-" + evidence["sha256"][:16]):
            raise ValueError(f"evidence_id_hash_prefix_mismatch:{evidence['evidence_id']}")
        if domain_id not in domains:
            raise ValueError(f"unknown_live_domain:{domain_id}")
        domain = domains[domain_id]
        if "live_dataset" not in domain["evidence_policy"]["required_classes"]:
            raise ValueError(f"domain_policy_rejects_live_dataset:{domain_id}")
        if evidence.get("evidence_class") != "live_dataset":
            raise ValueError(f"wrong_evidence_class:{evidence['evidence_id']}")

        sample_key = (domain_id, evidence["artifact"]["name"])
        sample = sample_map.get(sample_key)
        if sample is None:
            raise ValueError(f"sample_missing_for_evidence:{sample_key}")

        snapshot_name = sample["source_snapshot"]
        if snapshot_name not in verified_snapshots:
            raise ValueError(f"sample_snapshot_not_in_manifest:{snapshot_name}")
        snapshot_hash = verified_snapshots[snapshot_name]
        if sample.get("training_eligible") is not False or sample.get("security_label_status") != "unreviewed":
            raise ValueError(f"unexpected_training_label_state:{sample_key}")
        if sample["source_snapshot_sha256"] != snapshot_hash:
            raise ValueError(f"sample_snapshot_hash_mismatch:{sample_key}")
        if evidence["artifact"]["source_snapshot_sha256"] != snapshot_hash:
            raise ValueError(f"evidence_snapshot_hash_mismatch:{sample_key}")
        if canonical_payload_hash(sample["payload"]) != evidence["sha256"]:
            raise ValueError(f"record_payload_hash_mismatch:{sample_key}")
        if evidence["collected_at"] != sample["collected_at_utc"]:
            raise ValueError(f"record_timestamp_mismatch:{sample_key}")
        if evidence["source"]["uri"] != sample["source_url"]:
            raise ValueError(f"record_source_uri_mismatch:{sample_key}")
        evidence_license = str(evidence["license"]["identifier_or_basis"]).strip().casefold()
        sample_license = str(sample["license_status"]).strip().casefold()
        if not evidence_license or evidence_license not in sample_license:
            raise ValueError(f"record_license_basis_mismatch:{sample_key}")

        domain_expected_revision = domain.get("analysis_revision", manifest["analysis_revision"])
        runs = evidence.get("analysis_runs", [])
        if not any(
            run.get("morrow_commit") == domain_expected_revision and run.get("outcome") == "completed"
            for run in runs
        ):
            raise ValueError(f"analysis_run_not_at_pinned_revision:{sample_key}")

        evidence_id = evidence["evidence_id"]
        digest = evidence["sha256"]
        if evidence_id in existing_ids:
            existing = next(
                item
                for d in manifest["domains"]
                for item in d["evidence"]
                if item["evidence_id"] == evidence_id
            )
            if existing != evidence:
                raise ValueError(f"conflicting_existing_evidence_id:{evidence_id}")
            skipped.append(evidence_id)
            continue
        if digest in existing_hashes:
            raise ValueError(f"duplicate_sha256:{digest}:{existing_hashes[digest]}:{evidence_id}")

        domain["evidence"].append(evidence)
        existing_ids.add(evidence_id)
        existing_hashes[digest] = evidence_id
        added.append(evidence_id)
        by_domain[domain_id] += 1
        by_license[evidence["license"]["status"]] += 1
        for check in evidence.get("oracle_checks", []):
            by_oracle[check["outcome"]] += 1

    for domain in manifest["domains"]:
        domain["evidence"].sort(key=lambda item: item["evidence_id"])

    summary = {
        "analysis_revision": expected_live_revision,
        "source_records": len(records),
        "added": len(added),
        "skipped_identical": len(skipped),
        "added_by_domain": dict(sorted(by_domain.items())),
        "added_by_license_status": dict(sorted(by_license.items())),
        "oracle_outcomes": dict(sorted(by_oracle.items())),
        "preview_only": True,
        "source_manifest_record_count": sum(len(d["evidence"]) for d in manifest["domains"]) - len(added),
        "preview_record_count": sum(len(d["evidence"]) for d in manifest["domains"]),
        "fine_tuning_allowed": False,
    }
    return manifest, summary


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--live-manifest", type=Path, required=True)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--snapshot-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()

    manifest = load_json(args.manifest)
    live_manifest = load_json(args.live_manifest)
    samples = load_jsonl(args.samples)
    evidence_document = load_json(args.evidence)
    merged, summary = merge_live_evidence(manifest, live_manifest, samples, evidence_document, args.snapshot_dir)
    args.output.write_text(json.dumps(merged, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
