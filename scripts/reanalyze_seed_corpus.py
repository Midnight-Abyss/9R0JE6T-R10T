#!/usr/bin/env python3
"""Re-download and statically re-analyze licensed PE, Mach-O and .NET corpus artifacts.

Targets are treated as inert bytes. This script never launches or loads an acquired binary.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import warnings
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024 * 1024
ALLOWED_DOMAINS = {"pe", "macho", "dotnet"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download_bytes(url: str, limit: int = MAX_ARCHIVE_BYTES) -> bytes:
    if not url.lower().startswith("https://"):
        raise ValueError("non_https_download_url_rejected")
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "Morrow-Static-Corpus-Reanalysis/1.0"},
    )
    chunks, total = [], 0
    with urllib.request.urlopen(request, timeout=60) as response:
        if not response.geturl().lower().startswith("https://"):
            raise ValueError("non_https_redirect_rejected")
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"download_exceeds_limit:{limit}")
            chunks.append(chunk)
    return b"".join(chunks)


def extract_member(archive: bytes, member: str | None, archive_name: str = "") -> bytes:
    if not member:
        if len(archive) > MAX_MEMBER_BYTES:
            raise ValueError(f"direct_artifact_exceeds_limit:{MAX_MEMBER_BYTES}")
        return archive

    lower_name = archive_name.lower()
    if lower_name.endswith((".zip", ".nupkg")) or archive[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(archive)) as zf:
            info = zf.getinfo(member)
            if info.file_size > MAX_MEMBER_BYTES:
                raise ValueError(f"member_exceeds_limit:{member}")
            with zf.open(info, "r") as stream:
                data = stream.read(MAX_MEMBER_BYTES + 1)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as tf:
            info = tf.getmember(member)
            if not info.isfile():
                raise ValueError(f"archive_member_not_regular_file:{member}")
            if info.size > MAX_MEMBER_BYTES:
                raise ValueError(f"member_exceeds_limit:{member}")
            stream = tf.extractfile(info)
            if stream is None:
                raise ValueError(f"archive_member_unreadable:{member}")
            with stream:
                data = stream.read(MAX_MEMBER_BYTES + 1)

    if len(data) > MAX_MEMBER_BYTES:
        raise ValueError(f"member_exceeds_limit:{member}")
    return data


def file_identification(data: bytes) -> tuple[str, str]:
    file_bin = shutil.which("file")
    if not file_bin:
        return "", "file_utility_unavailable"
    with tempfile.NamedTemporaryFile(prefix="morrow-corpus-", delete=True) as handle:
        handle.write(data)
        handle.flush()
        result = subprocess.run(
            [file_bin, "-b", handle.name],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        version = subprocess.run(
            [file_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    return result.stdout.strip(), version.stdout.strip().splitlines()[0] if version.stdout else "unknown"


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


def analyze_artifact(domain: str, evidence: dict, analyzer_commit: str) -> dict:
    artifact = evidence["artifact"]
    download_url = artifact.get("download_url")
    if not download_url:
        raise ValueError("missing_download_url")
    archive = download_bytes(download_url)
    archive_sha = sha256(archive)
    package_sha = artifact.get("package_sha256")
    if package_sha and sha256(archive) != package_sha:
        raise ValueError(f"package_sha256_mismatch:{sha256(archive)}")

    member = artifact.get("archive_member") or artifact.get("member_path")
    raw = extract_member(archive, member, artifact.get("archive_name") or download_url)
    actual_sha = sha256(raw)
    if actual_sha != evidence["sha256"]:
        raise ValueError(f"artifact_sha256_mismatch:{actual_sha}")
    if len(raw) != artifact["size_bytes"]:
        raise ValueError(f"artifact_size_mismatch:{len(raw)}")

    file_output, file_version = file_identification(raw)
    oracle_checks = []
    analysis: dict[str, Any] = {"file_identification": file_output}

    if domain == "pe":
        from reverse_forge.pe_analyzer import PEAnalyzer
        import pefile

        report = PEAnalyzer(raw).analyze()
        pe = pefile.PE(data=raw, fast_load=True)
        machine = int(pe.FILE_HEADER.Machine)
        entry = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        recognized = bool(report.get("is_pe"))
        file_agrees = "PE32" in file_output
        machine_agrees = machine == 0x8664
        oracle_checks.extend([
            {"oracle": "file(1)", "oracle_version": file_version,
             "outcome": "agree" if file_agrees else "disagree",
             "details": file_output},
            {"oracle": "pefile", "oracle_version": getattr(pefile, "__version__", "unknown"),
             "outcome": "agree" if machine_agrees else "disagree",
             "details": f"Machine=0x{machine:04x}; AddressOfEntryPoint=0x{entry:x}"},
        ])
        analysis.update({
            "morrow_format": report.get("is_pe"),
            "morrow_architecture": report.get("architecture"),
            "morrow_entry_point": report.get("entry_point"),
            "oracle_machine": machine,
            "oracle_entry_point": entry,
        })
    elif domain == "macho":
        from reverse_forge.macho_analyzer import MachOAnalyzer

        report = MachOAnalyzer(raw).analyze()
        recognized = bool(report.get("is_macho"))
        file_agrees = "Mach-O" in file_output
        oracle_checks.append({
            "oracle": "file(1)", "oracle_version": file_version,
            "outcome": "agree" if file_agrees else "disagree",
            "details": file_output,
        })
        analysis.update({
            "morrow_format": report.get("is_macho"),
            "morrow_architecture": report.get("architecture"),
            "morrow_file_type": report.get("file_type"),
            "morrow_slice_count": len(report.get("slices", [])) if isinstance(report.get("slices"), list) else 0,
        })
    elif domain == "dotnet":
        from reverse_forge.bytecode_clr_dex_wasm_engine import BytecodeManagedEngine
        import dnfile

        report = BytecodeManagedEngine().analyze_binary(raw)
        with warnings.catch_warnings(record=True) as captured_warnings:
            warnings.simplefilter("always")
            dn = dnfile.dnPE(data=raw)
        warning_text = [str(item.message) for item in captured_warnings]
        net = getattr(dn, "net", None)
        assembly_table = getattr(getattr(net, "mdtables", None), "Assembly", None) if net else None
        assembly_rows = len(getattr(assembly_table, "rows", [])) if assembly_table else 0
        recognized = getattr(report, "runtime_format", None) == "DOTNET_CLR"
        dn_agrees = net is not None and assembly_rows >= 1
        dn_outcome = "agree" if dn_agrees and not warning_text else ("inconclusive" if dn_agrees else "disagree")
        oracle_checks.extend([
            {"oracle": "dnfile", "oracle_version": getattr(dnfile, "__version__", "0.18.0"),
             "outcome": dn_outcome,
             "details": f"CLR metadata present={net is not None}; Assembly rows={assembly_rows}; warnings={warning_text}"},
            {"oracle": "file(1)", "oracle_version": file_version,
             "outcome": "agree" if "Mono/.Net assembly" in file_output else "inconclusive",
             "details": file_output},
        ])
        analysis.update({
            "morrow_runtime_format": getattr(report, "runtime_format", None),
            "morrow_format_version": getattr(report, "format_version", None),
            "dnfile_clr_metadata": net is not None,
            "dnfile_assembly_rows": assembly_rows,
            "dnfile_warnings": warning_text,
        })
    else:
        raise ValueError(f"unsupported_domain:{domain}")

    if not recognized:
        raise ValueError(f"morrow_format_rejection:{domain}")
    if any(check["outcome"] == "disagree" for check in oracle_checks):
        raise ValueError("independent_oracle_disagreement")

    completed_at = datetime.now(timezone.utc).isoformat()
    return {
        "evidence_id": evidence["evidence_id"],
        "evidence_class": evidence["evidence_class"],
        "domain": domain,
        "sha256": actual_sha,
        "size_bytes": len(raw),
        "archive_sha256": archive_sha,
        "source_revision_or_release": evidence["source"]["revision_or_release"],
        "analysis_revision": analyzer_commit,
        "analysis_run": {
            "morrow_commit": analyzer_commit,
            "engine": {"pe": "PEAnalyzer", "macho": "MachOAnalyzer", "dotnet": "BytecodeManagedEngine"}[domain],
            "engine_version": analyzer_commit,
            "outcome": "completed",
            "completed_at": completed_at,
        },
        "analysis": analysis,
        "oracle_checks": oracle_checks,
        "limitations": [
            "Static parsing only; the acquired target was not executed or loaded.",
            "Structural format agreement is not vulnerability ground truth or a security verdict.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=Path("training_data/manifests/scope_evidence_v2.json"))
    parser.add_argument("--domains", default="pe,macho,dotnet")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--analysis-commit", help="Exact commit of the checked-out Morrow analyzer")
    args = parser.parse_args()

    doc = json.loads(args.manifest.read_text(encoding="utf-8"))
    analyzer_commit = resolve_analysis_revision(args.analysis_commit or doc.get("analysis_revision"))
    selected = {item.strip() for item in args.domains.split(",") if item.strip()}
    if not selected or not selected <= ALLOWED_DOMAINS:
        raise SystemExit(f"domains_must_be_subset_of:{sorted(ALLOWED_DOMAINS)}")

    jobs = []
    for domain in doc["domains"]:
        if domain["capability_id"] not in selected:
            continue
        for evidence in domain["evidence"]:
            if evidence["evidence_class"] != "upstream_binary":
                continue
            if evidence["license"]["status"] != "verified":
                continue
            revision = str(evidence["source"].get("revision_or_release", "")).lower()
            if revision in {"main", "master", "latest", "head", "trunk", "develop"}:
                continue
            if not evidence["artifact"].get("download_url"):
                continue
            jobs.append((domain["capability_id"], evidence))

    args.output.mkdir(parents=True, exist_ok=True)
    results = []
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(args.workers, 4))) as pool:
        future_map = {
            pool.submit(analyze_artifact, domain, evidence, analyzer_commit): (domain, evidence["evidence_id"])
            for domain, evidence in jobs
        }
        for future in concurrent.futures.as_completed(future_map):
            domain, evidence_id = future_map[future]
            try:
                result = future.result()
                results.append(result)
                (args.output / f"{evidence_id}.json").write_text(
                    json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
            except Exception as exc:
                failures.append({"domain": domain, "evidence_id": evidence_id, "error": f"{type(exc).__name__}:{exc}"})

    summary = {
        "analysis_revision": analyzer_commit,
        "selected_domains": sorted(selected),
        "requested": len(jobs),
        "completed": len(results),
        "failed": len(failures),
        "failures": failures,
        "results": results,
    }
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("analysis_revision", "selected_domains", "requested", "completed", "failed", "failures")}, indent=2))
    raise SystemExit(0 if not failures and len(results) == len(jobs) else 1)


if __name__ == "__main__":
    main()
