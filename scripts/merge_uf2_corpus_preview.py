#!/usr/bin/env python3
"""Build and audit a non-mutating preview of the typed UF2 corpus merge."""
from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys

CAPABILITY_ID = "uf2"
SOURCE_MANIFEST = "training_data/manifests/uf2_upstream_corpus.json"


def merge_documents(scope_evidence: dict, scope_45x10: dict, corpus: dict) -> tuple[dict, dict]:
    evidence_rows = corpus.get("evidence")
    if not isinstance(evidence_rows, list):
        raise ValueError("UF2 corpus manifest has no evidence array")
    if len(evidence_rows) < 10:
        raise ValueError("UF2 corpus must contain at least ten evidence rows")
    if any(row.get("evidence_class") != "upstream_binary" for row in evidence_rows):
        raise ValueError("UF2 corpus evidence must be upstream_binary rows")
    if any(row.get("license", {}).get("status") != "verified" for row in evidence_rows):
        raise ValueError("UF2 corpus evidence must have verified licenses")
    digests = {row.get("sha256") for row in evidence_rows}
    if len(digests) < 10:
        raise ValueError("UF2 corpus must contain at least ten distinct SHA-256 digests")
    families = {
        row.get("lineage", {}).get("source_family_id")
        for row in evidence_rows
        if isinstance(row.get("lineage"), dict)
    }
    families.discard(None)
    if len(families) < 3:
        raise ValueError("UF2 corpus must span at least three source families")
    counts = corpus.get("counts", {})
    if int(counts.get("distinct_organisations", 0)) < 3:
        raise ValueError("UF2 corpus must span at least three source organisations")
    if len(counts.get("warnings") or []) != 0 or corpus.get("warnings"):
        raise ValueError("UF2 corpus must have no outstanding warnings")

    domains = {item["capability_id"]: item for item in scope_evidence.get("domains", [])}
    capabilities = {item["capability_id"]: item for item in scope_45x10.get("capabilities", [])}
    if CAPABILITY_ID not in domains or CAPABILITY_ID not in capabilities:
        raise ValueError(f"missing capability in base manifests: {CAPABILITY_ID}")
    all_ids = {
        row.get("evidence_id")
        for domain in domains.values()
        for row in domain.get("evidence", [])
    }
    if any(row.get("evidence_id") in all_ids for row in evidence_rows):
        raise ValueError("duplicate UF2 evidence ID in base ledger")

    domain = domains[CAPABILITY_ID]
    domain.setdefault("evidence", []).extend(evidence_rows)
    domain["analysis_revision"] = corpus["analysis_revision"]

    capability = capabilities[CAPABILITY_ID]
    added = len(evidence_rows)
    capability["upstream_binary_samples"] = int(capability.get("upstream_binary_samples", 0)) + added
    capability["current_evidence_units"] = int(capability.get("current_evidence_units", 0)) + added
    capability["evidence_class"] = "mixed"
    capability["evidence_note"] = (
        f"{added} license-verified upstream UF2 firmware images from three organisations "
        "(MicroPython, Adafruit, Pimoroni) and four source families, plus ten generated "
        "UF2 fixtures."
    )
    capability["status"] = "target_met"

    manifests = scope_45x10.setdefault("source_manifests", [])
    if SOURCE_MANIFEST not in manifests:
        manifests.append(SOURCE_MANIFEST)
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
    if not domain_results.get(CAPABILITY_ID, {}).get("ready"):
        raise RuntimeError(f"UF2 capability did not qualify: {CAPABILITY_ID}")
    return audit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--corpus-manifest", type=pathlib.Path, required=True)
    parser.add_argument(
        "--scope-evidence",
        type=pathlib.Path,
        default=pathlib.Path("training_data/manifests/scope_evidence_v2.json"),
    )
    parser.add_argument(
        "--scope-45x10",
        type=pathlib.Path,
        default=pathlib.Path("training_data/manifests/scope_45x10.json"),
    )
    parser.add_argument("--output-dir", type=pathlib.Path, required=True)
    args = parser.parse_args()

    corpus = json.loads(args.corpus_manifest.read_text(encoding="utf-8"))
    ledger = json.loads(args.scope_evidence.read_text(encoding="utf-8"))
    scope = json.loads(args.scope_45x10.read_text(encoding="utf-8"))
    ledger, scope = merge_documents(ledger, scope, corpus)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = args.output_dir / "scope_evidence_v2.preview.json"
    scope_path = args.output_dir / "scope_45x10.preview.json"
    corpus_path = args.output_dir / "uf2_upstream_corpus.json"
    ledger_path.write_text(json.dumps(ledger, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    scope_path.write_text(json.dumps(scope, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    corpus_path.write_text(json.dumps(corpus, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    audit = audit_preview(ledger_path)
    audit_path = args.output_dir / "scope_evidence_audit.json"
    audit_path.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {
        "analysis_revision": corpus["analysis_revision"],
        "uf2_upstream_samples": len(corpus["evidence"]),
        "distinct_source_families": corpus["counts"]["distinct_source_families"],
        "distinct_organisations": corpus["counts"]["distinct_organisations"],
        "qualified_domains_after_preview_merge": audit["ready_domains"],
        "uf2_ready": True,
        "preview_only": True,
        "main_manifests_mutated": False,
    }
    (args.output_dir / "preview_summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
