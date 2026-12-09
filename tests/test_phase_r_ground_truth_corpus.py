"""Phase R: compile benign native fixtures and compare parser output to source-level oracle facts.

Analyzed artifacts are only read as bytes. The generated libraries are never loaded or executed.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from reverse_forge.elf_analyzer import ELFAnalyzer
from reverse_forge.macho_analyzer import MachOAnalyzer
from reverse_forge.pe_analyzer import PEAnalyzer
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests" / "fixtures" / "ground_truth" / "ground_truth_fixture.c"
EXPECTED_EXPORTS = {
    "gf_add",
    "gf_multiply",
    "gf_dispatch",
    "gf_import_probe",
    "gf_entry",
}
EXPECTED_IMPORTS = {"GetCurrentProcessId"} if sys.platform == "win32" else {"puts"}
EXPECTED_CALL_EDGES = {
    ("gf_entry", "gf_add"),
    ("gf_entry", "gf_dispatch"),
    ("gf_entry", "gf_import_probe"),
    ("gf_dispatch", "gf_add"),
    ("gf_import_probe", "puts"),
}


def _run(command: list[str], *, cwd: Path | None = None) -> str:
    result = subprocess.run(
        command, cwd=cwd, check=True, capture_output=True, text=True,
        errors="replace",
    )
    return (result.stdout + result.stderr).strip()


def _windows_compiler() -> tuple[list[str], str]:
    """Resolve MSVC without relying on an ambient developer-shell PATH."""
    cl = shutil.which("cl")
    if cl:
        return [cl], cl

    roots = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft Visual Studio" / "Installer" / "vswhere.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Microsoft Visual Studio" / "Installer" / "vswhere.exe",
    ]
    vswhere = next((p for p in roots if p.is_file()), None)
    if vswhere is None:
        pytest.fail("MSVC compiler unavailable: cl.exe and vswhere.exe were not found")
    install = _run([str(vswhere), "-latest", "-products", "*", "-property", "installationPath"])
    vcvars = Path(install) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    if not vcvars.is_file():
        pytest.fail(f"MSVC developer environment not found: {vcvars}")
    return ["__MSVC_VCVARS__", str(vcvars)], str(vcvars)


def _compile_windows(source: Path, output: Path, variant: str) -> tuple[str, list[str]]:
    compiler, identity = _windows_compiler()
    obj = output.with_suffix(".obj")
    args = [
        "cl", "/nologo", "/LD", "/TC", str(source),
        "/Fo" + str(obj), "/Fe" + str(output),
    ]
    if variant == "debug":
        args += ["/Od", "/Zi", "/D_DEBUG", "/link", "/DEBUG", "/PDB:" + str(output.with_suffix(".pdb"))]
    else:
        args += ["/O2", "/DNDEBUG", "/link", "/DEBUG:NONE"]
    if compiler[0] == "__MSVC_VCVARS__":
        command = f'call "{compiler[1]}" >nul && ' + subprocess.list2cmdline(args)
        subprocess.run(command, check=True, shell=True, executable=os.environ.get("COMSPEC", "cmd.exe"),
                       capture_output=True, text=True, errors="replace")
    else:
        subprocess.run(args, check=True, capture_output=True, text=True, errors="replace")
    return identity, args


def _compile(source: Path, output: Path, variant: str) -> tuple[str, list[str]]:
    if sys.platform == "win32":
        return _compile_windows(source, output, variant)

    candidates = [os.environ.get("CC"), "clang", "gcc", "cc"]
    compiler = next((shutil.which(c) for c in candidates if c and shutil.which(c)), None)
    if compiler is None:
        pytest.fail("No supported C compiler found (CC, clang, gcc, cc)")
    version = _run([compiler, "--version"]).splitlines()[0]
    flags = ["-O0", "-g", "-fno-inline"] if variant == "debug" else ["-O2", "-g0", "-fno-inline"]
    if sys.platform == "darwin":
        args = [compiler, "-dynamiclib", *flags, "-fvisibility=hidden",
                str(source), "-o", str(output)]
    else:
        args = [compiler, "-shared", "-fPIC", *flags, "-fvisibility=hidden",
                "-Wl,--build-id=none", str(source), "-o", str(output)]
    _run(args)
    return version, args


def _normalize_symbol(value: object) -> str:
    name = str(value).split("@", 1)[0]
    while name.startswith("_") and not name.startswith("__"):
        name = name[1:]
    return name


def _analyze(path: Path) -> dict:
    data = path.read_bytes()
    if data.startswith(b"\x7fELF"):
        parsed = ELFAnalyzer(data).analyze()
        indexer = WholeBinaryFunctionIndexer(data, {})
        discovered = indexer.discover_all_functions()
        by_name = {item.name: item for item in discovered}
        call_edges = []
        for va, name in indexer.symtab_symbols.items():
            if name not in EXPECTED_EXPORTS:
                continue
            bundle = indexer.analyze_function(target_va=va)
            for callee in bundle.called_functions:
                call_edges.append([name, _normalize_symbol(callee)])
        exact_symbol_entries = [
            item for item in discovered
            if item.boundary_source == "elf_st_size"
        ]
        return {
            "format": "ELF",
            "architecture": parsed.get("architecture"),
            "entry_point": parsed.get("entry_point"),
            "sections": len(parsed.get("sections", [])),
            "exports": sorted({_normalize_symbol(x) for x in parsed.get("exported_symbols", [])}),
            "imports": sorted({_normalize_symbol(x) for x in parsed.get("imported_symbols", [])}),
            "function_symbols": sorted(
                name for name in EXPECTED_EXPORTS if name in indexer.symtab_symbols.values()
            ),
            "function_boundaries": {
                name: {
                    "va": item.va,
                    "size": item.size,
                    "source": item.boundary_source,
                    "confidence": item.confidence,
                }
                for name, item in by_name.items() if name in EXPECTED_EXPORTS
            },
            "exact_symbol_boundaries": [
                {"name": item.name, "va": item.va, "size": item.size}
                for item in exact_symbol_entries
            ],
            "call_edges": sorted({tuple(edge) for edge in call_edges}),
            "oracle_addresses": {
                name: va for va, name in indexer.symtab_symbols.items()
                if name in EXPECTED_EXPORTS
            },
            "oracle_symbol_sizes": {
                name: indexer.symbol_sizes[va]
                for va, name in indexer.symtab_symbols.items()
                if name in EXPECTED_EXPORTS and va in indexer.symbol_sizes
            },
            "stripped": parsed.get("is_stripped"),
        }
    if data.startswith(b"MZ"):
        parsed = PEAnalyzer(data).analyze()
        return {
            "format": "PE",
            "architecture": parsed.get("architecture"),
            "entry_point": parsed.get("entry_point"),
            "sections": len(parsed.get("sections", [])),
            "exports": sorted({_normalize_symbol(x) for x in parsed.get("exported_symbols", [])}),
            "imports": sorted({_normalize_symbol(x) for x in parsed.get("imported_symbols", [])}),
            "function_symbols": [],
            "function_boundaries": {},
            "exact_symbol_boundaries": [],
            "call_edges": [],
            "oracle_addresses": {},
            "stripped": None,
        }
    parsed = MachOAnalyzer(data).analyze()
    return {
        "format": "Mach-O",
        "architecture": parsed.get("architecture"),
        "entry_point": parsed.get("entry_point"),
        "sections": len(parsed.get("sections", [])),
        "exports": sorted({_normalize_symbol(x) for x in parsed.get("exported_symbols", [])}),
        "imports": sorted({_normalize_symbol(x) for x in parsed.get("imported_symbols", [])}),
        "function_symbols": [],
        "function_boundaries": {},
        "oracle_addresses": {},
        "stripped": None,
        "slice_count": len(parsed.get("slices", [])),
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@pytest.mark.parametrize("variant", ["debug", "optimized", "stripped"])
def test_phase_r_ground_truth_compiled_library(variant: str, tmp_path: Path) -> None:
    suffix = ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"
    artifact = tmp_path / f"morrow_ground_truth_{variant}{suffix}"
    compile_variant = "optimized" if variant == "stripped" and sys.platform == "win32" else (
        "debug" if variant == "stripped" else variant
    )
    compiler, flags = _compile(SOURCE, artifact, compile_variant)
    if variant == "stripped" and sys.platform != "win32":
        strip = shutil.which("strip")
        if strip is None:
            pytest.fail("strip tool is required to qualify the stripped corpus variant")
        strip_flags = ["-S", "-x"] if sys.platform == "darwin" else ["--strip-unneeded"]
        _run([strip, *strip_flags, str(artifact)])
        flags = [*flags, "post-link strip " + " ".join(strip_flags)]
    assert artifact.is_file() and artifact.stat().st_size > 0

    observed = _analyze(artifact)
    expected_format = "PE" if sys.platform == "win32" else "Mach-O" if sys.platform == "darwin" else "ELF"
    assert observed["format"] == expected_format
    assert observed["sections"] > 0
    missing_exports = EXPECTED_EXPORTS - set(observed["exports"])
    assert not missing_exports, f"export oracle mismatch; missing={sorted(missing_exports)}"
    assert EXPECTED_IMPORTS & set(observed["imports"]), (
        f"import oracle mismatch; expected one of {sorted(EXPECTED_IMPORTS)}, "
        f"observed={observed['imports'][:40]}"
    )

    true_positive_exports = len(EXPECTED_EXPORTS & set(observed["exports"]))
    metrics = {
        "export_precision": true_positive_exports / max(1, len(observed["exports"])),
        "export_recall": true_positive_exports / len(EXPECTED_EXPORTS),
    }
    assert metrics["export_precision"] >= 0.5, (
        f"export precision below threshold: {metrics['export_precision']:.3f}; "
        f"observed={observed['exports']}"
    )
    if expected_format == "ELF" and variant == "debug":
        # ELF symbol sizes are exact compiler/linker ground truth in this debug fixture.
        boundary_names = set(observed["function_boundaries"])
        exact_boundary_names = {
            item["name"] for item in observed["exact_symbol_boundaries"]
        }
        metrics["function_start_precision"] = (
            len(EXPECTED_EXPORTS & exact_boundary_names) /
            max(1, len(exact_boundary_names))
        )
        metrics["function_start_recall"] = (
            len(EXPECTED_EXPORTS & boundary_names) / len(EXPECTED_EXPORTS)
        )
        assert metrics["function_start_precision"] >= 0.8
        assert metrics["function_start_recall"] >= 0.8, (
            f"ELF function-start recall below threshold: {metrics['function_start_recall']:.3f}; "
            f"observed={sorted(boundary_names)}"
        )
        for name in EXPECTED_EXPORTS & boundary_names:
            boundary = observed["function_boundaries"][name]
            assert boundary["size"] > 0
            assert boundary["source"] == "elf_st_size"
            assert boundary["va"] == observed["oracle_addresses"][name], (
                f"{name}: discovered start {boundary['va']:#x} differs from "
                f"symbol-table oracle {observed['oracle_addresses'][name]:#x}"
            )
            assert boundary["size"] == observed["oracle_symbol_sizes"][name]

        observed_edges = {tuple(edge) for edge in observed["call_edges"]}
        true_positive_edges = len(EXPECTED_CALL_EDGES & observed_edges)
        metrics["call_edge_precision"] = true_positive_edges / max(1, len(observed_edges))
        metrics["call_edge_recall"] = true_positive_edges / len(EXPECTED_CALL_EDGES)
        assert metrics["call_edge_recall"] >= 0.8, (
            f"call-edge recall below threshold: {metrics['call_edge_recall']:.3f}; "
            f"observed={sorted(observed_edges)}"
        )
        assert metrics["call_edge_precision"] >= 0.5, (
            f"call-edge precision below threshold: {metrics['call_edge_precision']:.3f}; "
            f"observed={sorted(observed_edges)}"
        )

    evidence = {
        "schema_version": 1,
        "project": "Morrow",
        "phase": "R",
        # Hash of the source fixture groups debug/optimized/stripped builds
        # without guessing lineage from output filenames or compiler flags.
        "source_family_sha256": _sha256(SOURCE),
        "platform": platform.platform(),
        "target_format": expected_format,
        "variant": variant,
        "compiler": compiler,
        "compiler_flags": flags,
        "artifact": {
            "name": artifact.name,
            "size_bytes": artifact.stat().st_size,
            "sha256": _sha256(artifact),
        },
        "oracle": {
            "provenance": "tests/fixtures/ground_truth/ground_truth_fixture.c exported declarations",
            "expected_exports": sorted(EXPECTED_EXPORTS),
            "expected_imports": sorted(EXPECTED_IMPORTS),
            "expected_call_edges": [list(edge) for edge in sorted(EXPECTED_CALL_EDGES)],
            "limitations": [
                "Stripped and optimized code does not have a universally recoverable source-level function boundary.",
                "Only exported function names are treated as cross-format deterministic ground truth.",
                "ELF STT_FUNC symbol sizes are used as exact boundaries only for the debug fixture.",
            ],
        },
        "observed": observed,
        "metrics": metrics,
    }
    evidence_dir = Path(os.environ.get("PHASE_R_EVIDENCE_DIR", tmp_path / "evidence"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / f"phase-r-{expected_format.lower().replace('-', '')}-{variant}.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
