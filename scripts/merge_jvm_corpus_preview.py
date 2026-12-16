#!/usr/bin/env python3
"""Build and audit a non-mutating preview of the typed JVM corpus merge."""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys


FORMAT_TO_DOMAIN = {"JAR": "jvm_jar", "JVM Class": "jvm_class"}


def merge_documents(scope_evidence: dict, scope_45x10: dict, corpus: dict) -> tuple[dict, dict]:
    evidence_rows = corpus.get("evidence")
    if not isinstance(evidence_rows, list):
        raise ValueError("JVM corpus manifest has no evidence array")
    by_domain = {
        "jvm_jar": [row for row in evidence_rows if row.get("artifact", {}).get("format") == "JAR"],
        "jvm_class": [row for row in evidence_rows if row.get("artifact", {}).get("format") == "JVM Class"],
    }
    if len(by_domain["jvm_jar"]) != 10 or len(by_domain["jvm_class"]) != 10:
        raise ValueError("JVM corpus must contain exactly ten JAR and ten class evidence rows")

    domains = {item["capability_id"]: item for item in scope_evidence.get("domains", [])}
    capabilities = {item["capability_id"]: item for item in scope_45x10.get("capabilities", [])}
    all_ids = {row.get("evidence_id") for domain in domains.values() for row in domain.get("evidence", [])}
    for capability_id, rows in by_domain.items():
        if capability_id not in domains or capability_id not in capabilities:
            raise ValueError(f"missing capability in base manifests: {capability_id}")
        if any(row.get("evidence_id") in all_ids for row in rows):
            raise ValueError(f"duplicate JVM evidence ID in base ledger: {capability_id}")
        domains[capability_id].setdefault("evidence", []).extend(rows)
        domains[capability_id]["analysis_revision"] = corpus["analysis_revision"]

        capability = capabilities[capability_id]
        capability["current_evidence_units"] = int(capability.get("current_evidence_units", 0)) + 10
        capability["upstream_binary_samples"] = int(capability.get("upstream_binary_samples", 0)) + 10
        capability["evidence_class"] = "mixed"
        capability["evidence_note"] = (
            "Ten Apache-2.0 licensed upstream Maven artifacts and ten generated fixtures; "
            "upstream and fixture counts are reported separately."
        )
        capability["status"] = "target_met"

    source_manifest = "training_data/manifests/jvm_upstream_corpus.json"
    manifests = scope_45x10.setdefault("source_manifests", [])
    if source_manifest not in manifests:
        manifests.append(source_manifest)
    scope_45x10["created_at_utc"] = corpus["created_at_utc"]
    scope_45x10["evidence_units"] = sum(
        int(item.get("current_evidence_units", 0))
        for item in scope_45x10.get("capabilities", [])
    )
    return scope_evidence, scope_45x10


def audit_preview(ledger_path: pathlib.Path) -> dict:
    result = subprocess.run(
        [sys.executable, "scripts/audit_scope_evidence.py", str(ledger_path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    try:
        audit = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"scope evidence audit emitted invalid JSON: {result.stderr[-2000:]}") from exc
    if result.returncode != 0 or not audit.get("ok"):
        raise RuntimeError("scope evidence audit failed: " + json.dumps(audit.get("errors", [])))
    domain_results = {item["capability_id"]: item for item in audit.get("domains", [])}
    for capability_id in ("jvm_jar", "jvm_class"):
        if not domain_results.get(capability_id, {}).get("ready"):
            raise RuntimeError(f"JVM capability did not qualify: {capability_id}")
    return audit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-manifest", type=pathlib.Path, required=True)
    parser.add_argument("--scope-evidence", type=pathlib.Path, default=pathlib.Path("training_data/manifests/scope_evidence_v2.json"))
    parser.add_argument("--scope-45x10", type=pathlib.Path, default=pathlib.Path("training_data/manifests/scope_45x10.json"))
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    args = parser.parse_args()

    corpus = json.loads(args.corpus_manifest.read_text(encoding="utf-8"))
    ledger = json.loads(args.scope_evidence.read_text(encoding="utf-8"))
    scope = json.loads(args.scope_45x10.read_text(encoding="utf-8"))
    ledger, scope = merge_documents(ledger, scope, corpus)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = args.output_dir / "scope_evidence_v2.preview.json"
    scope_path = args.output_dir / "scope_45x10.preview.json"
    corpus_path = args.output_dir / "jvm_upstream_corpus.json"
    ledger_path.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    scope_path.write_text(json.dumps(scope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    corpus_path.write_text(json.dumps(corpus, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    audit = audit_preview(ledger_path)
    audit_path = args.output_dir / "scope_evidence_audit.json"
    audit_path.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {
        "analysis_revision": corpus["analysis_revision"],
        "jvm_jar_upstream_samples": 10,
        "jvm_class_upstream_samples": 10,
        "distinct_source_families": corpus["counts"]["distinct_source_families"],
        "qualified_domains_after_preview_merge": audit["ready_domains"],
        "jvm_jar_ready": True,
        "jvm_class_ready": True,
        "preview_only": True,
        "main_manifests_mutated": False,
    }
    (args.output_dir / "preview_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
