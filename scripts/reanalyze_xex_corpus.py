#!/usr/bin/env python3
"""Re-download and statically parse the ten pinned upstream XEX2 examples."""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


MAX_SAMPLE_BYTES = 32 * 1024 * 1024


def digest(data: bytes, algorithm: str = "sha256") -> str:
    h = hashlib.new(algorithm)
    h.update(data)
    return h.hexdigest()


def download_sample(url: str) -> bytes:
    if not url.lower().startswith("https://"):
        raise ValueError("non_https_download_url_rejected")
    request = urllib.request.Request(url, headers={"User-Agent": "Morrow-XEX2-Static-Reanalysis/1.0"})
    chunks, total = [], 0
    with urllib.request.urlopen(request, timeout=60) as response:
        if not response.geturl().lower().startswith("https://"):
            raise ValueError("non_https_redirect_rejected")
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SAMPLE_BYTES:
                raise ValueError(f"sample_exceeds_limit:{MAX_SAMPLE_BYTES}")
            chunks.append(chunk)
    return b"".join(chunks)


def resolve_analysis_revision(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    github_sha = os.environ.get("GITHUB_SHA")
    if github_sha:
        return github_sha
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    revision = result.stdout.strip()
    if not revision:
        raise RuntimeError("unable_to_resolve_checked_out_analysis_revision")
    return revision


def analyze_one(evidence: dict, analyzer_commit: str) -> dict:
    from reverse_forge.xex_engine import XEXAnalyzer

    artifact = evidence["artifact"]
    raw = download_sample(artifact["download_url"])
    actual_sha256 = digest(raw)
    actual_sha1 = digest(raw, "sha1")
    if actual_sha256 != evidence["sha256"]:
        raise ValueError(f"sha256_mismatch:{actual_sha256}")
    if len(raw) != artifact["size_bytes"]:
        raise ValueError(f"size_mismatch:{len(raw)}")

    # SHA-1 is retained only as a legacy upstream checksum cross-check.
    expected_sha1 = evidence["oracle_checks"][0]["details"].split("SHA-1 ", 1)[1].split(" ", 1)[0]
    if actual_sha1 != expected_sha1:
        raise ValueError(f"upstream_readme_sha1_mismatch:{actual_sha1}")

    report = XEXAnalyzer.analyze(raw)
    if report.get("format") != "Xbox 360 XEX2":
        raise ValueError("morrow_xex2_format_rejection")
    if report.get("execution_performed") is not False:
        raise ValueError("unexpected_execution_state")

    checked_at = datetime.now(timezone.utc).isoformat()
    return {
        "evidence_id": evidence["evidence_id"],
        "domain": "xex",
        "sha256": actual_sha256,
        "sha1": actual_sha1,
        "size_bytes": len(raw),
        "analysis_revision": analyzer_commit,
        "source_revision_or_release": evidence["source"]["revision_or_release"],
        "analysis_run": {
            "morrow_commit": analyzer_commit,
            "engine": "XEXAnalyzer",
            "engine_version": analyzer_commit,
            "outcome": "completed",
            "completed_at": checked_at,
        },
        "analysis": {
            "format": report["format"],
            "optional_header_count": report["optional_header_count"],
            "data_offset": report["data_offset"],
            "security_offset": report["security_offset"],
            "security_header_size": report["security_header_size"],
            "image_size": report["image_size"],
            "entry_point": report["entry_point"],
            "payload_size": report["payload_size"],
            "execution_performed": report["execution_performed"],
            "decryption_performed": report["decryption_performed"],
            "decompression_performed": report["decompression_performed"],
        },
        "oracle_checks": [{
            "oracle": "upstream_readme_sha1",
            "oracle_version": "README at pinned source commit",
            "outcome": "agree",
            "checked_at": checked_at,
            "details": f"Downloaded bytes SHA-1 {actual_sha1} matches upstream published checksum.",
        }],
        "limitations": [
            "Static header and optional-header parsing only.",
            "No decryption, decompression, signature verification, wrapped-PE extraction or execution.",
            "Source redistribution rights remain unverified; this result is not training-eligible.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("training_data/manifests/scope_evidence_v2.json"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--analysis-commit", help="Exact commit of the checked-out Morrow analyzer")
    args = parser.parse_args()

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    analyzer_commit = resolve_analysis_revision(args.analysis_commit or doc.get("analysis_revision"))
    domain = next(item for item in doc["domains"] if item["capability_id"] == "xex")
    targets = [item for item in domain["evidence"] if item["evidence_class"] == "upstream_binary"]
    args.output.mkdir(parents=True, exist_ok=True)
    results, failures = [], []

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures = {pool.submit(analyze_one, item, analyzer_commit): item for item in targets}
        for future in concurrent.futures.as_completed(futures):
            item = futures[future]
            try:
                result = future.result()
                results.append(result)
                (args.output / f"{item['evidence_id']}.json").write_text(
                    json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
            except Exception as exc:
                failures.append({"evidence_id": item["evidence_id"], "error": f"{type(exc).__name__}:{exc}"})

    summary = {
        "analysis_revision": analyzer_commit,
        "requested": len(targets),
        "completed": len(results),
        "failed": len(failures),
        "failures": failures,
        "results": results,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("analysis_revision", "requested", "completed", "failed", "failures")}, indent=2))
    raise SystemExit(0 if not failures and len(results) == len(targets) else 1)


if __name__ == "__main__":
    main()
