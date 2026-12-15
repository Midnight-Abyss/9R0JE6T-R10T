#!/usr/bin/env python3
"""Audit typed Morrow scope evidence without conflating fixtures and real-world data."""
from __future__ import annotations
import argparse, json, re, sys
from collections import Counter
from datetime import datetime
from pathlib import Path

SHA256 = re.compile(r"^[a-f0-9]{64}$")
REAL_CLASSES = {"upstream_binary", "reproducible_build", "live_dataset", "formal_vector"}
NON_READINESS_CLASSES = {"generated_fixture", "malformed_adversarial"}

def parse_time(value: object) -> bool:
    if not isinstance(value, str): return False
    try: datetime.fromisoformat(value.replace("Z", "+00:00")); return True
    except ValueError: return False

def audit(path: Path, expected_commit: str) -> dict:
    doc = json.loads(path.read_text(encoding="utf-8"))
    errors, warnings, summaries = [], [], []
    seen_domains, seen_ids = set(), set()
    for domain in doc.get("domains", []):
        cid = domain.get("capability_id")
        if not isinstance(cid, str) or not cid or cid in seen_domains:
            errors.append(f"invalid_or_duplicate_capability_id:{cid}")
            continue
        seen_domains.add(cid)
        policy = domain.get("evidence_policy", {})
        required = set(policy.get("required_classes", []))
        if not required or not required <= REAL_CLASSES:
            errors.append(f"invalid_required_classes:{cid}")
        min_total = policy.get("minimum_distinct_evidence", 10)
        min_analyzed = policy.get("minimum_analyzed_evidence", min_total)
        min_oracle = policy.get("minimum_oracle_checked", 0)
        evidence = domain.get("evidence", [])
        valid_real, analyzed, oracle_checked = set(), set(), set()
        class_counts, reasons = Counter(), []
        for item in evidence:
            eid = item.get("evidence_id")
            if not isinstance(eid, str) or not eid or eid in seen_ids:
                errors.append(f"invalid_or_duplicate_evidence_id:{cid}:{eid}")
                continue
            seen_ids.add(eid)
            cls = item.get("evidence_class")
            class_counts[cls] += 1
            if cls in NON_READINESS_CLASSES: continue
            if cls not in REAL_CLASSES: errors.append(f"unknown_evidence_class:{cid}:{eid}:{cls}"); continue
            if cls not in required: continue
            digest = item.get("sha256")
            source = item.get("source", {})
            lic = item.get("license", {})
            if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                reasons.append(f"missing_or_invalid_sha256:{eid}"); continue
            if not source.get("uri") or not source.get("revision_or_release"):
                reasons.append(f"incomplete_source_provenance:{eid}"); continue
            if policy.get("license_required", True) and lic.get("status") != "verified":
                reasons.append(f"license_not_verified:{eid}"); continue
            if not parse_time(item.get("collected_at")):
                reasons.append(f"invalid_collected_at:{eid}"); continue
            valid_real.add(digest)
            runs = item.get("analysis_runs", [])
            if any(isinstance(run, dict) and run.get("outcome") == "completed"
                   and run.get("morrow_commit") == expected_commit
                   and run.get("engine") and run.get("engine_version")
                   and parse_time(run.get("completed_at")) for run in runs):
                analyzed.add(digest)
            if any(isinstance(check, dict) and check.get("outcome") in {"agree", "disagree"}
                   and check.get("oracle") and check.get("oracle_version")
                   and parse_time(check.get("checked_at")) for check in item.get("oracle_checks", [])):
                oracle_checked.add(digest)
        ready = len(valid_real) >= min_total and len(analyzed) >= min_analyzed and len(oracle_checked) >= min_oracle
        if not ready:
            warnings.append(f"readiness_gate_not_met:{cid}")
        summaries.append({"capability_id":cid,"evidence_class_counts":dict(class_counts),
                          "distinct_eligible_real_world":len(valid_real),"analyzed_by_expected_commit":len(analyzed),
                          "oracle_checked":len(oracle_checked),"ready":ready,"evidence_warnings":reasons})
    if len(seen_domains) != 45:
        errors.append(f"expected_45_domains_got:{len(seen_domains)}")
    return {"ok":not errors,"schema_version":doc.get("schema_version"),"domain_count":len(seen_domains),
            "ready_domains":sum(x["ready"] for x in summaries),"pending_domains":sum(not x["ready"] for x in summaries),
            "errors":errors,"warnings":warnings,"domains":summaries}

def main() -> None:
    p=argparse.ArgumentParser()
    p.add_argument("manifest",nargs="?",type=Path,default=Path("training_data/manifests/scope_evidence_v2.json"))
    p.add_argument("--morrow-commit",required=True,help="Exact Morrow commit whose completed analysis runs count toward readiness")
    args=p.parse_args()
    result=audit(args.manifest, args.morrow_commit)
    print(json.dumps(result,indent=2,sort_keys=True))
    raise SystemExit(0 if result["ok"] else 1)

if __name__ == "__main__": main()
