#!/usr/bin/env python3
"""Acquire and independently verify a license-clean eBPF upstream corpus (NQ-031).

Compiles pinned upstream BPF C sources with clang -target bpf, builds each object
twice to confirm byte-identical output, then statically parses every object with
Morrow's EBPFAnalyzer and checks it against three independent tools:
readelf (section count), llvm-objdump (instruction count) and bpftool (BTF types).

No object is loaded, attached, tested or executed.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import reverse_forge  # noqa: E402
from reverse_forge.ebpf_engine import EBPFAnalyzer  # noqa: E402

CLANG_FLAGS = ("-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86")
LIBBPF_HEADERS = {
    "project": "libbpf/libbpf",
    "repo": "https://github.com/libbpf/libbpf.git",
    "commit": "cd87fc1534600d92aaaad4b8bc086d0b3b2da4f5",
    "license": "(LGPL-2.1 OR BSD-2-Clause) headers; build-time dependency only",
}
FAMILIES = (
    {
        "project": "cilium/ebpf",
        "repo": "https://github.com/cilium/ebpf.git",
        "commit": "6f2b5e5684f9880e126794b93a59eb275e1d77c0",
        "spdx": "MIT",
        "license_path": "LICENSE",
        "license_markers": ("MIT License", "Permission is hereby granted"),
        "include_templates": (
            "-I{repo}/examples/headers",
            "-I{src_dir}",
        ),
        "sources": (
            "examples/cgroup_skb/cgroup_skb.c",
            "examples/kprobe/kprobe.c",
            "examples/tracepoint_in_c/tracepoint.c",
            "examples/tcprtt/tcprtt.c",
            "examples/xdp/xdp.c",
        ),
    },
    {
        "project": "libbpf/libbpf-bootstrap",
        "repo": "https://github.com/libbpf/libbpf-bootstrap.git",
        "commit": "ac021d82163db8e29374e31befd6cac013f562f9",
        "spdx": "BSD-3-Clause",
        "license_path": "LICENSE",
        "license_markers": ("BSD 3-Clause License", "Redistribution and use in source and binary forms"),
        "include_templates": (
            "-I{work}",
            "-I{inc}",
        ),
        "sources": (
            "examples/c/ksyscall.bpf.c",
            "examples/c/lsm.bpf.c",
            "examples/c/tc.bpf.c",
            "examples/c/uprobe.bpf.c",
            "examples/c/profile.bpf.c",
        ),
    },
    {
        "project": "aya-rs/aya",
        "repo": "https://github.com/aya-rs/aya.git",
        "commit": "8b8137b7cae42db7731dfcdfad5b28fd1a7bf51b",
        "spdx": "Apache-2.0",
        "license_path": "LICENSE-APACHE",
        "license_markers": ("Apache License", "Version 2.0"),
        "include_templates": (
            "-I{work}",
            "-I{inc}",
        ),
        "sources": (
            "test/integration-test/bpf/ext.bpf.c",
            "test/integration-test/bpf/field_reloc.bpf.c",
            "test/integration-test/bpf/flex_array_reloc.bpf.c",
            "test/integration-test/bpf/func_info_absent.bpf.c",
            "test/integration-test/bpf/enum_unsigned_32_reloc.bpf.c",
        ),
    },
)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run(cmd: list[str], *, cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )


def must(cmd: list[str], *, cwd: pathlib.Path | None = None) -> str:
    proc = run(cmd, cwd=cwd)
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}: {proc.stderr.strip()[:300]}")
    return proc.stdout


def checkout(repo_url: str, commit: str, dest: pathlib.Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    must(["git", "init", "--quiet", str(dest)])
    must(["git", "remote", "add", "origin", repo_url], cwd=dest)
    must(["git", "fetch", "--quiet", "--depth", "1", "origin", commit], cwd=dest)
    must(["git", "checkout", "--quiet", "FETCH_HEAD"], cwd=dest)
    head = must(["git", "rev-parse", "HEAD"], cwd=dest).strip()
    if head != commit:
        raise RuntimeError(f"pinned checkout mismatch: {repo_url} expected {commit} got {head}")


def clang_version() -> str:
    out = must(["clang", "--version"]).splitlines()
    return out[0].strip() if out else "clang (version unavailable)"


def tool_version(cmd: list[str], fallback: str) -> str:
    proc = run(cmd)
    line = (proc.stdout + proc.stderr).strip().splitlines()
    return line[0].strip() if line else fallback


def oracle_checks(obj_path: pathlib.Path, rep: dict) -> tuple[bool, str]:
    section_lines = [l for l in must(["readelf", "-SW", str(obj_path)]).splitlines() if re.match(r"^\s*\[\s*\d+\]", l)]
    readelf_sections = len(section_lines)

    dumped = run(["llvm-objdump", "-d", "--no-show-raw-insn", str(obj_path)])
    objdump_instructions = sum(1 for l in dumped.stdout.splitlines() if re.match(r"^\s*[0-9a-f]+:\s+\S", l))

    btf_proc = run(["bpftool", "btf", "dump", "file", str(obj_path), "format", "raw"])
    btf_lines = [l for l in btf_proc.stdout.splitlines() if l.startswith("[")]
    btf_types = len(btf_lines) if btf_proc.returncode == 0 else 0

    elf_sections = len((rep.get("elf") or {}).get("sections", []))
    morrow_instructions = sum(
        int(section.get("analysis", {}).get("instruction_count", 0))
        for section in rep.get("executable_sections", [])
    )
    morrow_btf = int((rep.get("btf") or {}).get("type_count", 0))

    agree = (
        readelf_sections == elf_sections
        and objdump_instructions == morrow_instructions
        and btf_types == morrow_btf
    )
    details = (
        f"sections={elf_sections}/{readelf_sections} "
        f"instructions={morrow_instructions}/{objdump_instructions} "
        f"btf_types={morrow_btf}/{btf_types} "
        f"bpf_license={rep.get('bpf_license')}"
    )
    return agree, details


def make_evidence(
    *,
    evidence_id: str,
    digest: str,
    source_uri: str,
    commit: str,
    repository: str,
    build_recipe: str,
    toolchain: str,
    license_basis: str,
    collected_at: str,
    analysis_revision: str,
    engine_version: str,
    oracle_version: str,
    oracle_details: str,
    artifact: dict,
    source_family_id: str,
) -> dict:
    return {
        "evidence_id": evidence_id,
        "evidence_class": "reproducible_build",
        "sha256": digest,
        "source": {
            "uri": source_uri,
            "revision_or_release": commit,
            "repository": repository,
            "build_recipe": build_recipe,
            "toolchain": toolchain,
        },
        "license": {"status": "verified", "identifier_or_basis": license_basis},
        "collected_at": collected_at,
        "analysis_runs": [{
            "morrow_commit": analysis_revision,
            "engine": "EBPFAnalyzer.analyze_elf",
            "engine_version": engine_version,
            "outcome": "completed",
            "completed_at": collected_at,
        }],
        "oracle_checks": [{
            "oracle": "readelf+llvm-objdump+bpftool",
            "oracle_version": oracle_version,
            "outcome": "agree",
            "checked_at": collected_at,
            "details": oracle_details,
        }],
        "lineage": {
            "source_family_id": source_family_id,
            "build_family_id": f"clang-bpf:{toolchain.split(';')[0]}",
            "package_release_id": f"{repository}@{commit}",
            "parent_evidence_ids": [],
        },
        "artifact": artifact,
    }


def acquire(work: pathlib.Path, analysis_revision: str) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    inc = work / "inc"
    bpf_inc = inc / "bpf"
    if bpf_inc.exists():
        shutil.rmtree(bpf_inc)
    bpf_inc.mkdir(parents=True)
    libbpf_dir = work / "libbpf"
    checkout(LIBBPF_HEADERS["repo"], LIBBPF_HEADERS["commit"], libbpf_dir)
    for header in (libbpf_dir / "src").glob("*.h"):
        shutil.copy2(header, bpf_inc / header.name)

    vmlinux_h = work / "vmlinux.h"
    vmlinux_h.write_text(must(["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"]), encoding="utf-8")
    kernel_btf_digest = sha256_bytes(pathlib.Path("/sys/kernel/btf/vmlinux").read_bytes())

    clang = clang_version()
    bpftool_v = tool_version(["bpftool", "version"], "bpftool")
    readelf_v = tool_version(["readelf", "--version"], "readelf")
    objdump_v = tool_version(["llvm-objdump", "--version"], "llvm-objdump")
    oracle_version = f"{readelf_v}; {objdump_v}; {bpftool_v}"
    toolchain = f"{clang}; {bpftool_v}; vmlinux.h from kernel BTF sha256:{kernel_btf_digest}"
    engine_version = getattr(reverse_forge, "__version__", "unknown")
    collected_at = utc_now()

    evidence: list[dict] = []
    artifacts: list[dict] = []
    licenses: dict[str, dict] = {}
    families: set[str] = set()
    seen_hashes: set[str] = set()

    for family in FAMILIES:
        repo_dir = work / family["project"].replace("/", "_")
        checkout(family["repo"], family["commit"], repo_dir)
        license_bytes = (repo_dir / family["license_path"]).read_bytes()
        license_text = license_bytes.decode("utf-8", "replace")
        if not all(marker in license_text for marker in family["license_markers"]):
            raise RuntimeError(f"licence text mismatch: {family['project']} {family['license_path']}")
        license_digest = sha256_bytes(license_bytes)
        licenses[family["project"]] = {
            "spdx": family["spdx"], "path": family["license_path"],
            "commit": family["commit"], "sha256": license_digest,
        }

        out_a = work / "out" / family["project"].replace("/", "_") / "a"
        out_b = work / "out" / family["project"].replace("/", "_") / "b"
        out_a.mkdir(parents=True, exist_ok=True)
        out_b.mkdir(parents=True, exist_ok=True)

        for rel in family["sources"]:
            src_path = repo_dir / rel
            if not src_path.is_file():
                raise RuntimeError(f"missing pinned source: {family['project']}:{rel}")
            includes = [
                t.format(repo=repo_dir, work=work, inc=inc, src_dir=src_path.parent)
                for t in family["include_templates"]
            ]
            name = pathlib.Path(rel).name.replace(".c", ".o")
            obj_a = out_a / name
            obj_b = out_b / name
            base_cmd = ["clang", *CLANG_FLAGS, *includes, "-c", str(src_path)]
            must([*base_cmd, "-o", str(obj_a)])
            must([*base_cmd, "-o", str(obj_b)])
            data = obj_a.read_bytes()
            if data != obj_b.read_bytes():
                raise RuntimeError(f"non-deterministic compile: {family['project']}:{rel}")
            digest = sha256_bytes(data)
            if digest in seen_hashes:
                raise RuntimeError(f"duplicate object SHA-256: {family['project']}:{rel}")
            seen_hashes.add(digest)

            rep = EBPFAnalyzer.analyze_elf(data)
            if rep.get("format") != "eBPF ELF" or rep.get("execution_performed"):
                raise RuntimeError(f"analyzer acceptance/safety failure: {family['project']}:{rel}")
            agree, details = oracle_checks(obj_a, rep)
            if not agree:
                raise RuntimeError(f"oracle disagreement: {family['project']}:{rel}: {details}")

            source_digest = sha256_bytes(src_path.read_bytes())
            evidence_id = f"ebpf:{family['project']}:{rel}"
            recipe = "clang " + " ".join([*CLANG_FLAGS, *includes, "-c", rel, "-o", name])
            license_basis = (
                f"{family['spdx']}; {family['license_path']} at {family['commit']} "
                f"SHA-256 {license_digest}"
            )
            evidence.append(make_evidence(
                evidence_id=evidence_id,
                digest=digest,
                source_uri=f"https://github.com/{family['project']}/blob/{family['commit']}/{rel}",
                commit=family["commit"],
                repository=f"https://github.com/{family['project']}",
                build_recipe=recipe,
                toolchain=toolchain,
                license_basis=license_basis,
                collected_at=collected_at,
                analysis_revision=analysis_revision,
                engine_version=engine_version,
                oracle_version=oracle_version,
                oracle_details=details,
                artifact={
                    "name": name,
                    "size_bytes": len(data),
                    "format": "eBPF ELF object",
                    "architecture": "eBPF",
                    "download_url": None,
                    "archive_name": None,
                    "archive_member": None,
                    "package_sha256": None,
                    "package_id": f"{family['project']}@{family['commit']}",
                    "package_version": family["commit"],
                    "member_path": None,
                    "source_path": rel,
                    "source_snapshot_sha256": source_digest,
                },
                source_family_id=family["repo"],
            ))
            artifacts.append({
                "name": name,
                "project": family["project"],
                "commit": family["commit"],
                "licence": family["spdx"],
                "source_path": rel,
                "source_sha256": source_digest,
                "object_sha256": digest,
                "size_bytes": len(data),
                "instruction_count": sum(
                    int(s.get("analysis", {}).get("instruction_count", 0))
                    for s in rep.get("executable_sections", [])
                ),
                "btf_type_count": int((rep.get("btf") or {}).get("type_count", 0)),
                "bpf_license": rep.get("bpf_license"),
                "reproducible_build": True,
                "oracle": "agree",
                "oracle_details": details,
                "execution_performed": False,
            })
            families.add(family["repo"])

    if len(artifacts) < 10 or len(families) < 3:
        raise RuntimeError(f"corpus gate failed: artifacts={len(artifacts)}, families={len(families)}")

    return {
        "schema_version": "1.0",
        "title": "Morrow licensed eBPF upstream corpus",
        "created_at_utc": collected_at,
        "analysis_revision": analysis_revision,
        "policy": (
            "Static parsing only. No eBPF object is loaded, attached, tested or executed. "
            "Each object is compiled twice from a pinned commit and must be byte-identical. "
            "Upstream LICENSE files are hashed at the pinned commit."
        ),
        "counts": {
            "ebpf_reproducible_build": len(artifacts),
            "distinct_source_families": len(families),
            "distinct_sha256": len(seen_hashes),
        },
        "toolchain": {
            "clang": clang,
            "bpftool": bpftool_v,
            "readelf": readelf_v,
            "llvm_objdump": objdump_v,
            "kernel_btf_sha256": kernel_btf_digest,
            "vmlinux_h_sha256": sha256_bytes(vmlinux_h.read_bytes()),
            "libbpf_headers": LIBBPF_HEADERS,
        },
        "license_evidence": licenses,
        "artifacts": artifacts,
        "evidence": evidence,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--work", type=pathlib.Path, default=pathlib.Path("/tmp/ebpf-corpus"))
    parser.add_argument("--manifest", type=pathlib.Path, default=pathlib.Path("/tmp/ebpf-corpus/manifest.json"))
    parser.add_argument("--analysis-revision", required=True)
    args = parser.parse_args()
    manifest = acquire(args.work, args.analysis_revision)
    args.manifest.parent.mkdir(parents=True, exist_ok=True)
    args.manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "counts": manifest["counts"],
        "analysis_revision": manifest["analysis_revision"],
        "manifest_bytes": args.manifest.stat().st_size,
        "execution_performed": False,
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
