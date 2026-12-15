#!/usr/bin/env python3
"""Validate a live-domain JSONL dataset and its raw source snapshot hashes."""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reverse_forge.live_domain_data import validate_live_domain_dataset

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--jsonl", required=True)
    parser.add_argument("--skip-file-hashes", action="store_true")
    args = parser.parse_args()
    errors = validate_live_domain_dataset(args.manifest, args.jsonl, verify_files=not args.skip_file_hashes)
    if errors:
        print(json.dumps({"valid": False, "errors": errors}, indent=2))
        return 1
    print(json.dumps({"valid": True, "manifest": args.manifest, "jsonl": args.jsonl}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
