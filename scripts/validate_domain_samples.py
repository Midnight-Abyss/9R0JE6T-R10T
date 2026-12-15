#!/usr/bin/env python3
"""Validate provenance and labeling boundaries in the normalized domain sample corpus."""
from __future__ import annotations
import argparse
import json
from collections import Counter
from pathlib import Path

EXPECTED = {
    "binary_stars": "observational",
    "binary_pulsars": "observational",
    "binary_alloys": "observational",
    "binary_compounds": "observational",
    "binary_math": "synthetic",
    "binary_relations": "synthetic",
    "binary_trees": "synthetic",
    "binary_options": "synthetic",
}


def validate(path: Path) -> dict:
    counts = Counter()
    kinds = {}
    seen = set()
    errors = []
    with path.open(encoding="utf-8") as stream:
        for line_no, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {line_no}: invalid JSON: {exc}")
                continue
            required = {"domain","sample_id","data_kind","source","license_status","record","security_label","label_status"}
            missing = required - item.keys()
            if missing:
                errors.append(f"line {line_no}: missing fields {sorted(missing)}")
                continue
            if item["domain"] not in EXPECTED:
                errors.append(f"line {line_no}: unexpected domain {item['domain']}")
                continue
            if item["sample_id"] in seen:
                errors.append(f"line {line_no}: duplicate sample_id {item['sample_id']}")
            seen.add(item["sample_id"])
            counts[item["domain"]] += 1
            kinds[item["domain"]] = item["data_kind"]
            if item["data_kind"] != EXPECTED[item["domain"]]:
                errors.append(f"line {line_no}: data_kind mismatch for {item['domain']}")
            if item["security_label"] != "none" or item["label_status"] != "unreviewed":
                errors.append(f"line {line_no}: security label state must remain unreviewed/none")
            if isinstance(item["record"], dict) and "retrieval_error" in item["record"]:
                errors.append(f"line {line_no}: failed source retrieval is not a usable sample")
    for domain, expected_kind in EXPECTED.items():
        if counts[domain] != 10:
            errors.append(f"{domain}: expected 10 records, found {counts[domain]}")
        if kinds.get(domain) != expected_kind:
            errors.append(f"{domain}: expected data_kind {expected_kind}")
    if errors:
        raise ValueError("\n".join(errors))
    return {"records":sum(counts.values()),"counts":dict(sorted(counts.items())),
            "observational_records":sum(counts[d] for d,k in EXPECTED.items() if k=="observational"),
            "synthetic_records":sum(counts[d] for d,k in EXPECTED.items() if k=="synthetic"),
            "security_labels":"none; all unreviewed"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    print(json.dumps(validate(args.path), indent=2))


if __name__ == "__main__":
    main()
