#!/usr/bin/env python3
"""Apply verified Assemblage ELF reanalysis results to the scope evidence ledger."""
from __future__ import annotations

import argparse
import json
import pathlib
import re

COMMIT = re.compile(r"^[a-f0-9]{7,40}$")
RUN_FIELDS = ("morrow_commit", "engine", "engine_version", "outcome", "completed_at")
CHECK_FIELDS = ("oracle", "oracle_version", "outcome", "checked_at", "details")


def apply_reanalysis(ledger: dict, summary: dict) -> dict:
    results = summary.get("results")
    if not isinstance(results, list) or len(results) != 10 or summary.get("failed") != 0:
        raise ValueError("reanalysis summary must contain ten successful results")
    revision = summary.get("analysis_revision")
    if not isinstance(revision, str) or not COMMIT.fullmatch(revision):
        raise ValueError("invalid reanalysis commit revision")

    domains = {item["capability_id"]: item for item in ledger.get("domains", [])}
    if "elf" not in domains:
        raise ValueError("missing capability in base manifest: elf")
    domain = domains["elf"]
    rows = {row["evidence_id"]: row for row in domain.get("evidence", [])}
    targets = {
        row["evidence_id"]
        for row in domain.get("evidence", [])
        if row.get("evidence_class") == "upstream_binary"
        and row.get("license", {}).get("status") == "verified"
    }

    seen: set[str] = set()
    for result in results:
        evidence_id = result.get("evidence_id")
        if not isinstance(evidence_id, str) or evidence_id in seen:
            raise ValueError(f"duplicate or invalid result evidence id: {evidence_id}")
        seen.add(evidence_id)
        row = rows.get(evidence_id)
        if evidence_id not in targets or row is None:
            raise ValueError(f"unknown or ineligible ELF evidence id: {evidence_id}")
        if result.get("sha256") != row.get("sha256"):
            raise ValueError(f"reanalysis sha256 mismatch: {evidence_id}")
        if result.get("analysis_revision") != revision:
            raise ValueError(f"reanalysis revision mismatch: {evidence_id}")
        run = result.get("analysis_run")
        if (
            not isinstance(run, dict)
            or any(not run.get(field) for field in RUN_FIELDS)
            or run.get("morrow_commit") != revision
            or run.get("outcome") != "completed"
        ):
            raise ValueError(f"incomplete reanalysis run record: {evidence_id}")
        checks = [
            check for check in result.get("oracle_checks", [])
            if isinstance(check, dict)
            and check.get("outcome") == "agree"
            and all(check.get(field) for field in CHECK_FIELDS[:4])
        ]
        if len(checks) < 2:
            raise ValueError(f"insufficient agreeing oracle checks: {evidence_id}")

        runs = row.setdefault("analysis_runs", [])
        if not any(
            existing.get("morrow_commit") == revision
            and existing.get("engine") == run.get("engine")
            for existing in runs
        ):
            runs.append({field: run[field] for field in RUN_FIELDS})
        oracle_checks = row.setdefault("oracle_checks", [])
        known = {
            (check.get("oracle"), check.get("outcome"), check.get("checked_at"))
            for check in oracle_checks
        }
        for check in checks:
            key = (check.get("oracle"), check.get("outcome"), check.get("checked_at"))
            if key not in known:
                oracle_checks.append({
                    field: check[field] for field in CHECK_FIELDS if field in check
                })
                known.add(key)

    if seen != targets:
        raise ValueError("reanalysis results do not cover every verified ELF target")
    domain["analysis_revision"] = revision
    return ledger


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--summary", type=pathlib.Path, required=True)
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=pathlib.Path("training_data/manifests/scope_evidence_v2.json"),
    )
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()

    ledger = json.loads(args.manifest.read_text(encoding="utf-8"))
    summary = json.loads(args.summary.read_text(encoding="utf-8"))
    ledger = apply_reanalysis(ledger, summary)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "analysis_revision": summary["analysis_revision"],
        "dataset_revision": summary["dataset_revision"],
        "elf_reanalyzed": len(summary["results"]),
        "manifest_written": str(args.output),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
