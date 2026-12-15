#!/usr/bin/env python3
"""Build deterministic evidence records for tracked Morrow binary fixtures."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY_SUFFIXES = {".elf", ".so", ".dll", ".dylib", ".exe", ".o", ".obj", ".wasm", ".dex", ".class"}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def identify(data: bytes, suffix: str) -> tuple[str, str | None]:
    if data.startswith(b"\x7fELF"):
        machine = int.from_bytes(data[18:20], "little" if data[5] == 1 else "big") if len(data) >= 20 else None
        architecture = {3: "x86", 62: "x86_64", 40: "ARM", 183: "AArch64", 243: "RISC-V"}.get(machine, f"e_machine:{machine}")
        return "ELF", architecture
    if data.startswith(b"MZ"):
        pe_offset = int.from_bytes(data[0x3C:0x40], "little") if len(data) >= 0x40 else -1
        if pe_offset >= 0 and pe_offset + 6 <= len(data) and data[pe_offset:pe_offset + 4] == b"PE\0\0":
            machine = int.from_bytes(data[pe_offset + 4:pe_offset + 6], "little")
            architecture = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "ARM", 0xAA64: "AArch64"}.get(machine, f"machine:0x{machine:04x}")
            return "PE", architecture
        return "MZ-signature-not-validated-as-PE", None
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
        little = data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        cpu = int.from_bytes(data[4:8], "little" if little else "big") if len(data) >= 8 else -1
        architecture = {7: "x86", 0x01000007: "x86_64", 12: "ARM", 0x0100000C: "AArch64"}.get(cpu, f"cpu:0x{cpu:08x}")
        return "Mach-O", architecture
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "Mach-O-fat-or-JVM-class", None
    if data.startswith(b"PK\x03\x04"):
        return "ZIP/container", None
    if data.startswith(b"\x00asm"):
        return "WASM", None
    if suffix == ".dex" and data.startswith(b"dex\n"):
        return "DEX", None
    if suffix in {".o", ".obj"}:
        return "object-file/unknown", None
    return "unknown-binary", None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("training_data/seed/v0.6-cross-format-fixtures/records.jsonl"))
    args = parser.parse_args()
    tracked = subprocess.check_output(["git", "ls-files", "-z", "tests/fixtures"], cwd=ROOT).decode().split("\0")
    files = sorted(
        (ROOT / name for name in tracked if name and (ROOT / name).suffix.lower() in BINARY_SUFFIXES),
        key=lambda path: path.as_posix(),
    )
    revision = subprocess.check_output(["git", "log", "-1", "--format=%H", "--", "tests/fixtures"], cwd=ROOT, text=True).strip()
    epoch_value = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch_value is None:
        epoch_value = subprocess.check_output(
            ["git", "log", "-1", "--format=%ct", "--", "tests/fixtures"], cwd=ROOT, text=True
        ).strip()
    collected_at = datetime.fromtimestamp(int(epoch_value), timezone.utc).isoformat()
    records = []
    format_counts: dict[str, int] = {}
    for path in files:
        raw = path.read_bytes()
        digest = sha256(path)
        file_format, architecture = identify(raw, path.suffix.lower())
        format_counts[file_format] = format_counts.get(file_format, 0) + 1
        relative = path.relative_to(ROOT).as_posix()
        family_stem = path.stem
        for variant in ("_nofp", "_stripped", "_unstripped"):
            if family_stem.endswith(variant):
                family_stem = family_stem[: -len(variant)]
                break
        family_key = "arch-matrix:" + family_stem if "arch_matrix" in path.parts else ("first-party-cross-format-fixtures" if path.name in {"pe_minimal_x64.exe", "macho_x86_64_fixture.o"} else str(path.parent.relative_to(ROOT) / family_stem))
        common = {
            "schema_version": "1.0",
            "artifact": {
                "sha256": digest,
                "size_bytes": len(raw),
                "format": file_format,
                "architecture": architecture,
                "source_id": "morrow-repository-fixture:" + relative,
                "raw_artifact_committed": True,
                "repository_path": relative,
            },
            "provenance": {
                "source_type": "first_party_repository_test_fixture",
                "source_url": None,
                "license_status": "Morrow repository license; fixture provenance is first-party",
                "tool": "build_fixture_corpus.py",
                "tool_version": "1.0",
                "builder_revision": revision,
                "collected_at": collected_at,
            },
            "split_group": family_key if family_key.startswith(("arch-matrix:", "first-party-cross-format")) else "fixture-family:" + hashlib.sha256(family_key.encode()).hexdigest()[:16],
        }
        observations = [
            ("artifact_summary", "summary", {"format": file_format, "architecture": architecture, "path": relative}),
            ("analysis_observation", "identity", {"magic_prefix_hex": raw[:16].hex(), "file_suffix": path.suffix.lower()}),
        ]
        for kind, suffix, analysis in observations:
            row = dict(common)
            row.update({
                "record_id": hashlib.sha256((digest + ":" + kind + ":" + suffix).encode()).hexdigest()[:24],
                "record_type": kind,
                "analysis": analysis,
                "evidence": [],
                "label": {
                    "status": "unreviewed",
                    "value": None,
                    "basis": "Fixture identity only; no security verdict.",
                    "reviewer_or_oracle": None,
                    "confidence": None,
                    "scope": "Artifact identity and magic bytes only.",
                },
                "limitations": [
                    "Fixture inclusion does not imply vulnerable or secure behavior.",
                    "No runtime execution or vulnerability adjudication was performed.",
                ],
            })
            records.append(row)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in records),
        encoding="utf-8",
    )
    manifest = {
        "dataset_version": "0.6-cross-format-fixtures",
        "schema": "training_data/schema.json",
        "records_file": args.out.as_posix(),
        "record_count": len(records),
        "artifact_count": len(files),
        "artifact_sha256": sorted({row["artifact"]["sha256"] for row in records}),
        "source_revision": revision,
        "collected_at": collected_at,
        "raw_artifacts_copied": False,
        "security_labels": "none; all records are unreviewed fixture identity observations",
        "formats": format_counts,
    }
    (args.out.parent / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "records": len(records),
        "artifacts": len(files),
        "formats": format_counts,
        "output": args.out.as_posix(),
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
