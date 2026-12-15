#!/usr/bin/env python3
"""Audit corpus manifests, record integrity, provenance shape, and split leakage."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_LABELS = {
    "unreviewed", "unreviewed_candidate", "confirmed_positive",
    "verified_negative", "ambiguous", "unsupported", "parser_failure",
}

def audit(root: Path) -> dict:
    manifest_path = root / "training_data/manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    errors = []
    record_payloads = {}
    warnings = []
    hashes = set()
    groups = set()
    hash_groups = {}
    label_counts = Counter()
    format_counts = Counter()
    total_records = 0
    version_summaries = []

    for version in manifest.get("versions", []):
        rel = version.get("records")
        if not isinstance(rel, str) or not rel:
            errors.append("version_missing_records_path")
            continue
        path = root / rel
        if not path.is_file():
            errors.append(f"records_file_missing:{rel}")
            continue
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        version_hashes = set()
        for line_number, row in enumerate(rows, 1):
            total_records += 1
            prefix = f"{rel}:{line_number}"
            if not isinstance(row, dict):
                errors.append(f"record_not_object:{prefix}")
                continue
            # Historical snapshots may reuse record IDs across dataset versions.

            artifact = row.get("artifact")
            if not isinstance(artifact, dict):
                errors.append(f"artifact_missing:{prefix}")
                continue
            digest = artifact.get("sha256")
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                errors.append(f"invalid_sha256:{prefix}")
            else:
                hashes.add(digest)
                version_hashes.add(digest)
                group = row.get("split_group")
                if not isinstance(group, str) or not group.strip():
                    errors.append(f"split_group_missing:{prefix}")
                else:
                    groups.add(group)
                    hash_groups.setdefault(digest, set()).add(group)

            size = artifact.get("size_bytes")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                errors.append(f"invalid_artifact_size:{prefix}")
            if not isinstance(artifact.get("format"), str) or not artifact.get("format"):
                errors.append(f"artifact_format_missing:{prefix}")
            if not isinstance(artifact.get("raw_artifact_committed"), bool):
                errors.append(f"raw_artifact_committed_not_boolean:{prefix}")

            provenance = row.get("provenance")
            if not isinstance(provenance, dict):
                errors.append(f"provenance_missing:{prefix}")
            else:
                for field in ("source_type", "license_status", "tool", "tool_version", "collected_at"):
                    if field not in provenance or provenance[field] is None:
                        errors.append(f"provenance_field_missing:{field}:{prefix}")

            label = row.get("label")
            if not isinstance(label, dict):
                errors.append(f"label_missing:{prefix}")
            else:
                status = label.get("status")
                if status not in ALLOWED_LABELS:
                    errors.append(f"invalid_label_status:{prefix}:{status}")
                else:
                    label_counts[status] += 1

            format_counts[str(artifact.get("format", "unknown"))] += 1

        declared_records = version.get("record_count")
        if isinstance(declared_records, int) and declared_records != len(rows):
            errors.append(f"version_record_count_mismatch:{rel}:{declared_records}!={len(rows)}")
        declared_artifacts = version.get("artifact_count")
        if isinstance(declared_artifacts, int) and declared_artifacts != len(version_hashes):
            errors.append(f"version_artifact_count_mismatch:{rel}:{declared_artifacts}!={len(version_hashes)}")
        version_summaries.append({
            "version": version.get("version"),
            "records": len(rows),
            "unique_artifacts": len(version_hashes),
        })

    conflicts = {digest: sorted(g) for digest, g in hash_groups.items() if len(g) > 1}
    for digest in conflicts:
        errors.append(f"artifact_split_group_conflict:{digest}")

    checks = {
        "total_records": (total_records, manifest.get("total_records")),
        "unique_artifacts": (len(hashes), manifest.get("total_artifacts")),
        "split_group_count": (len(groups), manifest.get("split_group_count")),
    }
    for name, (actual, declared) in checks.items():
        if declared is not None and actual != declared:
            errors.append(f"manifest_{name}_mismatch:{actual}!={declared}")

    return {
        "ok": not errors,
        "total_records": total_records,
        "unique_artifacts": len(hashes),
        "split_groups": len(groups),
        "artifact_split_conflicts": len(conflicts),
        "label_counts": dict(sorted(label_counts.items())),
        "format_record_counts": dict(sorted(format_counts.items())),
        "versions": version_summaries,
        "errors": errors[:100],
        "error_count": len(errors),
    }

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    result = audit(args.root.resolve())
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["ok"]:
        raise SystemExit(1)

if __name__ == "__main__":
    main()

