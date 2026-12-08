"""Phase S: compare analyzer output with independent native symbol/disassembly oracles."""
from __future__ import annotations
import hashlib, json, os, platform, re, shutil, subprocess, sys
from pathlib import Path
import pytest
from test_phase_r_ground_truth_corpus import EXPECTED_EXPORTS, SOURCE, _analyze, _compile, _normalize_symbol

def _run(command):
    result = subprocess.run(command, check=True, capture_output=True, text=True, errors="replace")
    return (result.stdout + result.stderr).strip()

def _sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""): digest.update(chunk)
    return digest.hexdigest()

def _parse_dumpbin_exports(output):
    names = set()
    for line in output.splitlines():
        match = re.match(r"^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+([^\s=]+)(?:\s*=.*)?$", line)
        if match:
            names.add(_normalize_symbol(match.group(1)))
    return names


def test_phase_s_dumpbin_parser_accepts_ilt_alias_rows():
    output = "1 0 00003823 gf_add = @ILT+10270(gf_add)\n2 1 0000325B gf_dispatch = @ILT+8790(gf_dispatch)\n3 2 00002F77 gf_entry = @ILT+8050(gf_entry)"
    assert _parse_dumpbin_exports(output) == {"gf_add", "gf_dispatch", "gf_entry"}


def _native_exports(path):
    if sys.platform == "win32":
        dumpbin = shutil.which("dumpbin")
        if dumpbin:
            output, tool = _run([dumpbin, "/nologo", "/exports", str(path)]), dumpbin
        else:
            roots = [
                Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe",
                Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe",
            ]
            vswhere = next((p for p in roots if p.is_file()), None)
            if not vswhere: pytest.fail("Visual Studio dumpbin unavailable")
            install = _run([str(vswhere), "-latest", "-products", "*", "-property", "installationPath"])
            vcvars = Path(install) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            command = f'call "{vcvars}" >nul && dumpbin /nologo /exports "{path}"'
            result = subprocess.run(command, check=True, shell=True, executable=os.environ.get("COMSPEC", "cmd.exe"), capture_output=True, text=True, errors="replace")
            output, tool = (result.stdout + result.stderr).strip(), "dumpbin (Visual Studio)"
        return _parse_dumpbin_exports(output), tool, output
    nm = shutil.which("nm")
    if not nm: pytest.fail("nm is required as an independent export oracle")
    args = [nm, "-gU", str(path)] if sys.platform == "darwin" else [nm, "-D", "--defined-only", str(path)]
    output = _run(args)
    names = {_normalize_symbol(line.split()[-1]) for line in output.splitlines() if line.split()}
    tool = nm if sys.platform == "darwin" else _run([nm, "--version"]).splitlines()[0]
    return names & EXPECTED_EXPORTS, tool, output

def _elf_symbol_oracle(path):
    nm = shutil.which("nm")
    if not nm:
        pytest.fail("nm is required for independent ELF function-boundary validation")
    output = _run([nm, "-D", "-S", "--defined-only", str(path)])
    symbols = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[-1] in EXPECTED_EXPORTS:
            try:
                symbols[fields[-1]] = {"va": int(fields[0], 16), "size": int(fields[1], 16), "type": fields[2]}
            except ValueError:
                continue
    return symbols, _run([nm, "--version"]).splitlines()[0]

@pytest.mark.parametrize("variant", ["debug", "optimized", "stripped"])
def test_phase_s_exports_match_independent_native_oracle(variant, tmp_path):
    suffix = ".dll" if sys.platform == "win32" else ".dylib" if sys.platform == "darwin" else ".so"
    artifact = tmp_path / f"morrow_differential_{variant}{suffix}"
    compile_variant = "optimized" if variant == "stripped" and sys.platform == "win32" else ("debug" if variant == "stripped" else variant)
    compiler, flags = _compile(SOURCE, artifact, compile_variant)
    if variant == "stripped" and sys.platform != "win32":
        strip = shutil.which("strip")
        if not strip: pytest.fail("strip is required for stripped-binary differential validation")
        strip_flags = ["-S", "-x"] if sys.platform == "darwin" else ["--strip-unneeded"]
        _run([strip, *strip_flags, str(artifact)])
        flags = [*flags, "strip " + " ".join(strip_flags)]
    observed = _analyze(artifact)
    oracle_exports, oracle_tool, oracle_output = _native_exports(artifact)
    parser_exports = set(observed["exports"])
    assert EXPECTED_EXPORTS <= oracle_exports, f"native oracle {oracle_tool} missing: {sorted(EXPECTED_EXPORTS-oracle_exports)}\n{oracle_output}"
    common = parser_exports & oracle_exports
    precision, recall = len(common)/max(1,len(parser_exports)), len(common)/max(1,len(oracle_exports))
    assert precision >= 0.95, f"parser/native export precision={precision:.3f}"
    assert recall >= 0.95, f"parser/native export recall={recall:.3f}"
    evidence = {
        "schema_version": 1, "project": "Morrow", "phase": "S", "platform": platform.platform(),
        "format": observed["format"], "variant": variant, "compiler": compiler, "compiler_flags": flags,
        "artifact": {"name": artifact.name, "size_bytes": artifact.stat().st_size, "sha256": _sha256(artifact)},
        "oracle": {"tool": oracle_tool, "exports": sorted(oracle_exports)},
        "analyzer": {"exports": sorted(parser_exports)},
        "metrics": {"export_precision": precision, "export_recall": recall},
        "limitations": ["Export concordance does not prove semantic correctness or recover stripped function boundaries.",
                        "Only independently visible exported symbols are compared across all three formats."],
    }
    if sys.platform.startswith("linux") and variant == "debug":
        oracle_symbols, symbol_tool = _elf_symbol_oracle(artifact)
        boundaries = observed.get("function_boundaries", {})
        assert EXPECTED_EXPORTS <= set(oracle_symbols), (
            f"native symbol oracle {symbol_tool} missing function symbols: "
            f"{sorted(EXPECTED_EXPORTS - set(oracle_symbols))}"
        )
        boundary_matches = {
            name for name in EXPECTED_EXPORTS
            if name in boundaries
            and boundaries[name]["va"] == oracle_symbols[name]["va"]
            and boundaries[name]["size"] == oracle_symbols[name]["size"]
        }
        boundary_precision = len(boundary_matches) / max(1, len(boundaries))
        boundary_recall = len(boundary_matches) / len(EXPECTED_EXPORTS)
        assert boundary_precision >= 0.95, f"ELF boundary precision={boundary_precision:.3f}"
        assert boundary_recall >= 0.95, f"ELF boundary recall={boundary_recall:.3f}"
        evidence["function_boundaries"] = {
            "oracle_tool": symbol_tool,
            "oracle": oracle_symbols,
            "analyzer": boundaries,
            "precision": boundary_precision,
            "recall": boundary_recall,
            "scope": "debug ELF only; optimized/stripped boundaries are not treated as source-level ground truth",
        }
    else:
        evidence["function_boundaries"] = {
            "status": "not_measured",
            "reason": "exact function sizes are only asserted where independent ELF dynamic-symbol sizes are available",
        }
    evidence["call_graph"] = {
        "status": "not_measured",
        "reason": "direct and tail-call normalization across compiler/linker variants is reserved for a dedicated call-graph phase",
    }
    evidence_dir = Path(os.environ.get("PHASE_S_EVIDENCE_DIR", tmp_path / "evidence"))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    (evidence_dir / f"phase-s-{observed['format'].lower().replace('-', '')}-{variant}.json").write_text(json.dumps(evidence, indent=2, sort_keys=True)+"\n", encoding="utf-8")
