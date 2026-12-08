"""Phase Q: qualify format detection and structural analysis on the host's real executable.

The test reads the current Python interpreter as inert bytes. It never launches,
loads, or otherwise executes the inspected target.
"""
from __future__ import annotations

import hashlib
import platform
import sys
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

    # Bind the result to the exact bytes inspected; useful in CI logs/debugging.
    assert hashlib.sha256(data).hexdigest()
    assert executable.stat().st_size == len(data)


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
    # Host/runtime names differ across toolchains (AMD64 vs x86_64, arm64 vs aarch64).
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
