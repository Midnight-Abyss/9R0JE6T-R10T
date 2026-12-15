"""Phase Q: qualify format detection on the host executable as inert bytes.

The analyzer never launches, loads, or otherwise executes the inspected target.
The CI job optionally emits a typed environment-sample record for provenance review.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

from reverse_forge.binary_intel_engine import BinaryIntelEngine


def _expected_format() -> str:
    if sys.platform == "win32":
        return "PE"
    if sys.platform == "darwin":
        return "Mach-O"
    if sys.platform.startswith("linux"):
        return "ELF"
    raise AssertionError(f"Unsupported qualification host: {sys.platform}")


def _emit_host_evidence(executable: Path, data: bytes, engine: BinaryIntelEngine, expected: str) -> None:
    output_dir = os.environ.get("PHASE_Q_EVIDENCE_DIR")
    if not output_dir:
        return

    digest = hashlib.sha256(data).hexdigest()
    collected_at = datetime.now(timezone.utc).isoformat()
    commit = os.environ.get("GITHUB_SHA", "local-unpinned")
    manifest_path = Path(__file__).resolve().parents[1] / "training_data" / "manifests" / "scope_evidence_v2.json"
    if manifest_path.is_file():
        try:
            commit = json.loads(manifest_path.read_text(encoding="utf-8")).get("analysis_revision") or commit
        except (OSError, json.JSONDecodeError):
            pass
    metadata = engine.metadata
    capabilities = engine.detect_capabilities()
    strings = engine.extracted_strings
    record = {
        "schema_version": 1,
        "project": "Morrow",
        "evidence_id": f"phase-q-host-{expected.lower()}-{digest[:16]}",
        "evidence_class": "environment_sample",
        "artifact": {
            "name": executable.name,
            "sha256": digest,
            "size_bytes": len(data),
            "format": expected,
            "architecture": str(metadata.get("architecture", "unknown")),
        },
        "source": {
            "uri": "https://github.com/actions/setup-python",
            "revision_or_release": f"Python {platform.python_version()} on {platform.platform()}",
            "repository": "actions/setup-python",
            "license_status": "unknown",
            "provenance_note": "Runner-installed interpreter; upstream package identity and license not independently verified.",
        },
        "analysis": {
            "engine": "BinaryIntelEngine",
            "morrow_commit": commit,
            "format_name": engine.format_name,
            "architecture": str(metadata.get("architecture", "unknown")),
            "sections": len(metadata.get("sections", [])) if isinstance(metadata.get("sections"), list) else None,
            "entropy": float(metadata.get("entropy", 0.0)),
            "is_fat": bool(metadata.get("is_fat", False)),
            "capability_ids": sorted(str(item.capability_id) for item in capabilities),
            "string_buckets": {str(key): len(value) for key, value in strings.items()},
        },
        "collected_at": collected_at,
        "limitations": [
            "Environment-provided sample; not counted as an upstream acquisition until provenance and license are verified.",
            "Structural host-binary qualification only; no vulnerability ground truth is asserted.",
            "The inspected target was read as bytes and never executed or loaded by Morrow.",
        ],
    }
    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)
    (destination / f"{record['evidence_id']}.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def test_host_executable_is_detected_from_real_file_bytes() -> None:
    executable = Path(sys.executable).resolve(strict=True)
    data = executable.read_bytes()

    assert data, f"Host executable is empty: {executable}"
    expected = _expected_format()
    engine = BinaryIntelEngine(data, filepath=str(executable))

    assert engine.format_name == expected
    assert engine.metadata.get(
        {"PE": "is_pe", "ELF": "is_elf", "Mach-O": "is_macho"}[expected]
    ) is True
    assert engine.metadata.get("architecture") not in (None, "", "Unknown")
    if expected == "Mach-O" and engine.metadata.get("is_fat"):
        slices = engine.metadata.get("slices", [])
        assert slices, f"Universal Mach-O parser returned no slices for {executable}"
        assert all(item.get("is_macho") and item.get("sections") for item in slices)
        assert engine.metadata.get("sections"), (
            f"Universal Mach-O parser returned no aggregate sections for {executable}"
        )
    else:
        assert engine.metadata.get("sections"), (
            f"{expected} parser returned no structural sections for {executable}"
        )
    assert 0.0 <= float(engine.metadata.get("entropy", -1.0)) <= 8.0
    assert hashlib.sha256(data).hexdigest()
    assert executable.stat().st_size == len(data)
    _emit_host_evidence(executable, data, engine, expected)


def test_host_binary_static_intelligence_paths_are_callable() -> None:
    executable = Path(sys.executable).resolve(strict=True)
    engine = BinaryIntelEngine(executable.read_bytes(), filepath=str(executable))

    capabilities = engine.detect_capabilities()
    assert isinstance(capabilities, list)
    assert all(hasattr(item, "capability_id") for item in capabilities)

    strings = engine.extracted_strings
    assert isinstance(strings, dict)
    assert strings
    assert all(isinstance(values, list) for values in strings.values())


def test_host_architecture_metadata_is_consistent_with_runtime() -> None:
    executable = Path(sys.executable).resolve(strict=True)
    engine = BinaryIntelEngine(executable.read_bytes(), filepath=str(executable))
    architecture = str(engine.metadata.get("architecture", "")).lower()
    machine = platform.machine().lower()
    if engine.metadata.get("is_fat"):
        architectures = [
            str(item.get("architecture", "")).lower()
            for item in engine.metadata.get("slices", [])
        ]
    else:
        architectures = [architecture]

    assert architecture and architecture not in {"unknown", "none"}
    if machine in {"x86_64", "amd64"}:
        assert any(
            any(token in item for token in ("x86-64", "x64", "x86_64", "amd64"))
            for item in architectures
        )
    elif machine in {"arm64", "aarch64"}:
        assert any(
            any(token in item for token in ("arm64", "aarch64"))
            for item in architectures
        )
