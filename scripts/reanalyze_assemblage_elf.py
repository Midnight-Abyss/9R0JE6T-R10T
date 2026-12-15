#!/usr/bin/env python3
"""Reacquire and statically re-analyze the ten pinned Assemblage-Rust ELF samples."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATASET_REPO = "changliu8541/assemblage-rust"
DATASET_REVISION = "75927b9d8627ec485e5a74022a0d41bfedcc05e7"
EXPECTED_INDEX_SHA256 = "d85a5d51662908827a828b2267356754d896431904a439469006420372d9f4d6"
MAX_BINARY_BYTES = 128 * 1024 * 1024


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalize_repo(value: str) -> str:
    return value.rstrip("/").lower()


def row_repo(row: dict) -> str:
    return str(row.get("repo_url") or row.get("github_url") or row.get("source_repository") or "")


def row_commit(row: dict) -> str:
    return str(row.get("commit") or row.get("repo_commit") or row.get("source_commit") or "")


def row_tar(row: dict) -> str:
    value = row.get("tar") or row.get("tar_path")
    if value:
        return str(value)
    path = str(row.get("path") or "")
    match = re.match(r"^(.+?\.tar)/", path)
    return match.group(1) if match else ""


def row_build_dir(row: dict) -> str:
    return str(row.get("build_dir") or row.get("dir") or "")


def load_index(index_path: Path) -> list[dict]:
    rows = []
    with index_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def decompress_zstd(data: bytes) -> bytes:
    import zstandard

    with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as reader:
        raw = reader.read(MAX_BINARY_BYTES + 1)
    if len(raw) > MAX_BINARY_BYTES:
        raise ValueError(f"decompressed_binary_exceeds_limit:{MAX_BINARY_BYTES}")
    return raw


def file_oracle(data: bytes) -> tuple[str, str]:
    file_bin = shutil.which("file")
    if not file_bin:
        return "", "file_utility_unavailable"
    with tempfile.NamedTemporaryFile(prefix="morrow-elf-", delete=True) as handle:
        handle.write(data)
        handle.flush()
        result = subprocess.run([file_bin, "-b", handle.name], capture_output=True, text=True, timeout=15)
        version = subprocess.run([file_bin, "--version"], capture_output=True, text=True, timeout=5)
    return result.stdout.strip(), version.stdout.strip().splitlines()[0] if version.stdout else "unknown"


def readelf_oracle(data: bytes) -> tuple[str, str, str]:
    readelf = shutil.which("readelf")
    if not readelf:
        return "", "", "readelf_unavailable"
    with tempfile.NamedTemporaryFile(prefix="morrow-elf-", delete=True) as handle:
        handle.write(data)
        handle.flush()
        header = subprocess.run([readelf, "-h", handle.name], capture_output=True, text=True, timeout=15)
        sections = subprocess.run([readelf, "-S", handle.name], capture_output=True, text=True, timeout=15)
        version = subprocess.run([readelf, "--version"], capture_output=True, text=True, timeout=5)
    version_text = version.stdout.strip().splitlines()[0] if version.stdout else "unknown"
    return header.stdout, sections.stdout, version_text


def verify_index_snapshot(index_path: Path) -> str:
    actual = sha256(index_path.read_bytes())
    if actual != EXPECTED_INDEX_SHA256:
        raise ValueError(f"dataset_index_sha256_mismatch:{actual}")
    return actual


def resolve_analysis_revision(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    github_sha = os.environ.get("GITHUB_SHA")
    if github_sha:
        return github_sha
    result = subprocess.run(["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    revision = result.stdout.strip()
    if not revision:
        raise RuntimeError("unable_to_resolve_checked_out_analysis_revision")
    return revision


def analyze_elf(evidence: dict, raw: bytes, dataset_info: dict, analyzer_commit: str) -> dict:
    from reverse_forge.elf_analyzer import ELFAnalyzer

    report = ELFAnalyzer(raw).analyze()
    file_output, file_version = file_oracle(raw)
    readelf_header, readelf_sections, readelf_version = readelf_oracle(raw)

    recognized = bool(report.get("is_elf"))
    file_agrees = "ELF" in file_output
    readelf_agrees = "ELF Header" in readelf_header and "Machine:" in readelf_header
    if not recognized:
        raise ValueError("morrow_elf_parser_rejected_artifact")
    if not file_agrees or not readelf_agrees:
        raise ValueError("independent_elf_oracle_disagreement")

    completed_at = datetime.now(timezone.utc).isoformat()
    section_count = len(report.get("sections", [])) if isinstance(report.get("sections"), list) else None
    readelf_section_count = len(re.findall(r"^\s*\[\s*\d+\]", readelf_sections, re.MULTILINE))
    return {
        "evidence_id": evidence["evidence_id"],
        "domain": "elf",
        "sha256": evidence["sha256"],
        "size_bytes": len(raw),
        "analysis_revision": analyzer_commit,
        "dataset_repository": DATASET_REPO,
        "dataset_revision": DATASET_REVISION,
        "dataset_tar": dataset_info["tar"],
        "dataset_member": dataset_info["member"],
        "dataset_build_dir": dataset_info["build_dir"],
        "dataset_index_sha256": dataset_info["index_sha256"],
        "dataset_tar_sha256": dataset_info["tar_sha256"],
        "dataset_license": dataset_info.get("license"),
        "analysis_run": {
            "morrow_commit": analyzer_commit,
            "engine": "ELFAnalyzer",
            "engine_version": analyzer_commit,
            "outcome": "completed",
            "completed_at": completed_at,
        },
        "analysis": {
            "morrow_format": report.get("is_elf"),
            "morrow_architecture": report.get("architecture"),
            "morrow_entry_point": report.get("entry_point"),
            "morrow_section_count": section_count,
            "readelf_section_count": readelf_section_count,
            "file_identification": file_output,
            "readelf_header": readelf_header,
        },
        "oracle_checks": [
            {"oracle": "file(1)", "oracle_version": file_version, "outcome": "agree",
             "checked_at": completed_at, "details": file_output},
            {"oracle": "readelf -h", "oracle_version": readelf_version, "outcome": "agree",
             "checked_at": completed_at, "details": "ELF header and Machine field parsed successfully."},
        ],
        "limitations": [
            "Static parsing only; the acquired target was not executed or loaded.",
            "Format/header agreement is not vulnerability ground truth.",
            "Assemblage DWARF metadata was not used as a function-level oracle in this pass.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("training_data/manifests/scope_evidence_v2.json"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--analysis-commit", help="Exact commit of the checked-out Morrow analyzer")
    args = parser.parse_args()

    try:
        from huggingface_hub import hf_hub_download
    except ImportError as exc:
        raise SystemExit("huggingface_hub_required") from exc

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    analyzer_commit = resolve_analysis_revision(args.analysis_commit or doc.get("analysis_revision"))
    elf_domain = next(item for item in doc["domains"] if item["capability_id"] == "elf")
    targets = [
        item for item in elf_domain["evidence"]
        if item["evidence_class"] == "upstream_binary" and item["license"]["status"] == "verified"
    ]
    if len(targets) != 10:
        raise SystemExit(f"expected_10_licensed_elf_targets_got:{len(targets)}")

    args.output.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("HF_TOKEN") or None
    index_path = None
    index_errors = []
    try:
        index_path = Path(hf_hub_download(
            repo_id=DATASET_REPO,
            filename="index.jsonl",
            repo_type="dataset",
            revision=DATASET_REVISION,
            token=token,
        ))
    except Exception as exc:
        index_errors.append(f"{DATASET_REVISION}:{type(exc).__name__}:{exc}")
    if index_path is None:
        failures = [
            {"evidence_id": item["evidence_id"], "error": "dataset_index_unavailable"}
            for item in targets
        ]
        summary = {
            "analysis_revision": analyzer_commit,
            "dataset_repository": DATASET_REPO,
            "dataset_revision": DATASET_REVISION,
            "requested": len(targets),
            "completed": 0,
            "failed": len(failures),
            "index_errors": index_errors,
            "failures": failures,
            "results": [],
        }
        (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({k: summary[k] for k in ("dataset_revision", "requested", "completed", "failed", "index_errors")}, indent=2))
        raise SystemExit(1)

    index_sha = verify_index_snapshot(index_path)
    index_rows = load_index(index_path)

    grouped: dict[tuple[str, str], list[dict]] = {}
    for item in targets:
        key = (normalize_repo(item["source"]["repository"]), item["source"]["revision_or_release"])
        grouped.setdefault(key, []).append(item)

    results, failures = [], []
    for (repo_url, commit), repo_targets in grouped.items():
        matching_rows = [
            row for row in index_rows
            if normalize_repo(row_repo(row)) == repo_url and row_commit(row).lower().startswith(commit.lower())
        ]
        if not matching_rows:
            failures.extend({"evidence_id": item["evidence_id"], "error": "dataset_index_repo_commit_not_found"} for item in repo_targets)
            continue

        tar_paths = sorted({row_tar(row) for row in matching_rows if row_tar(row)})
        if not tar_paths:
            failures.extend({"evidence_id": item["evidence_id"], "error": "dataset_tar_path_missing"} for item in repo_targets)
            continue

        found: dict[str, tuple[bytes, dict]] = {}
        for tar_path in tar_paths:
            local_tar = Path(hf_hub_download(
                repo_id=DATASET_REPO,
                filename=tar_path,
                repo_type="dataset",
                revision=DATASET_REVISION,
                token=token,
            ))
            tar_sha = hashlib.sha256(local_tar.read_bytes()).hexdigest()
            allowed_build_dirs = {row_build_dir(row) for row in matching_rows if row_tar(row) == tar_path}
            with tarfile.open(local_tar, mode="r:") as archive:
                for member in archive:
                    if not member.isfile() or "/binaries/" not in f"/{member.name}" or not member.name.endswith(".zst"):
                        continue
                    if allowed_build_dirs and not any(build_dir and build_dir in member.name for build_dir in allowed_build_dirs):
                        continue
                    stream = archive.extractfile(member)
                    if stream is None:
                        continue
                    compressed = stream.read()
                    raw = decompress_zstd(compressed)
                    digest = sha256(raw)
                    match = next((item for item in repo_targets if item["sha256"] == digest), None)
                    if match:
                        found[digest] = (raw, {
                            "tar": tar_path,
                            "member": member.name,
                            "build_dir": next((d for d in allowed_build_dirs if d and d in member.name), ""),
                            "tar_sha256": tar_sha,
                            "license": next((row.get("license") for row in matching_rows if row_tar(row) == tar_path), None),
                            "index_sha256": index_sha,
                        })

        for item in repo_targets:
            match = found.get(item["sha256"])
            if not match:
                failures.append({"evidence_id": item["evidence_id"], "error": "binary_hash_not_found_in_pinned_dataset_tar"})
                continue
            raw, info = match
            try:
                result = analyze_elf(item, raw, info, analyzer_commit)
                results.append(result)
                (args.output / f"{item['evidence_id']}.json").write_text(
                    json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
            except Exception as exc:
                failures.append({"evidence_id": item["evidence_id"], "error": f"{type(exc).__name__}:{exc}"})

    summary = {
        "analysis_revision": analyzer_commit,
        "dataset_repository": DATASET_REPO,
        "dataset_revision": DATASET_REVISION,
        "dataset_index_sha256": index_sha,
        "requested": len(targets),
        "completed": len(results),
        "failed": len(failures),
        "failures": failures,
        "results": results,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("analysis_revision", "dataset_revision", "requested", "completed", "failed", "failures")}, indent=2))
    raise SystemExit(0 if not failures and len(results) == len(targets) else 1)


if __name__ == "__main__":
    main()
