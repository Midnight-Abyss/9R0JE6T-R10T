"""Reproducible, non-executing binary and native-artifact release validation."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import platform
import struct
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any

from reverse_forge.elf_analyzer import ELFAnalyzer
from reverse_forge.pe_analyzer import PEAnalyzer
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_digest(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return _sha256(encoded)


def _parse_binary(data: bytes) -> tuple[str, dict[str, Any]]:
    if data.startswith(b"\x7fELF"):
        result = ELFAnalyzer(data).analyze()
        index = WholeBinaryFunctionIndexer(data, {
            "architecture": result.get("architecture", ""),
            "entry_point": result.get("entry_point", 0),
        })
        metadata = index.elf_metadata
        return "ELF", {
            "recognized": bool(result.get("is_elf")),
            "class": result.get("class"),
            "architecture": result.get("architecture"),
            "stripped": result.get("is_stripped"),
            "segments": len(result.get("segments", [])),
            "sections": len(result.get("sections", [])),
            "imports": len(result.get("imported_symbols", [])),
            "warnings": list(result.get("warnings", [])),
            "index_status": metadata.get("parse_status"),
            "index_error": metadata.get("parse_error"),
            "functions": len(index.function_symbol_vas),
            "relocations": len(index.relocations),
            "executable_ranges": len(index.executable_ranges),
        }
    if data.startswith(b"MZ"):
        result = PEAnalyzer(data).analyze()
        return "PE", {
            "recognized": bool(result.get("is_pe")),
            "architecture": result.get("architecture"),
            "sections": len(result.get("sections", [])),
            "imports": len(result.get("imported_symbols", [])),
            "exports": len(result.get("exported_symbols", [])),
            "mitigations": result.get("mitigations", {}),
            "warnings": list(result.get("warnings", [])),
        }
    return "UNKNOWN", {"recognized": False, "warnings": ["Unrecognized binary magic"]}


def _inspect_data(name: str, data: bytes, *, benchmark: bool = True) -> dict[str, Any]:
    started = time.perf_counter()
    if benchmark:
        tracemalloc.start()
    fmt, parsed = _parse_binary(data)
    peak_bytes = None
    if benchmark:
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    stable = {
        "name": name,
        "format": fmt,
        "size": len(data),
        "sha256": _sha256(data),
        "parse": parsed,
    }
    return {
        **stable,
        "benchmark": {
            "elapsed_ms": round(elapsed_ms, 3),
            "peak_tracemalloc_bytes": peak_bytes,
        },
        "stable_digest": _canonical_digest(stable),
    }


def inspect_binary(path: str | os.PathLike[str], *, benchmark: bool = True) -> dict[str, Any]:
    file_path = Path(path)
    return _inspect_data(file_path.name, file_path.read_bytes(), benchmark=benchmark)


def _minimal_pe64_fixture() -> bytes:
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<HH", data, opt + 68, 3, 0x0140)
    struct.pack_into("<I", data, opt + 108, 16)
    sec = opt + 0xF0
    data[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, sec + 8, 0x20, 0x1000, 0x20, 0x1A0)
    struct.pack_into("<I", data, sec + 36, 0x60000020)
    data[0x1A0:0x1C0] = bytes(range(0x20))
    return bytes(data)


def _native_artifact(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"path": str(path), "present": False}
    data = path.read_bytes()
    result: dict[str, Any] = {
        "path": str(path),
        "present": True,
        "size": len(data),
        "sha256": _sha256(data),
        "identity": "unknown",
        "abi_valid": False,
    }
    try:
        from reverse_forge.native_rust_bridge import NativeRustAccelerator
        library = NativeRustAccelerator._bind_signatures(ctypes.CDLL(str(path.resolve())))
        identity = getattr(library, "rf_native_backend_identity", None)
        if identity is not None:
            identity.restype = ctypes.c_char_p
            raw = identity()
            result["identity"] = raw.decode("utf-8", "replace") if raw else "empty"
        result["abi_valid"] = bool(NativeRustAccelerator._validate_abi(library))
    except Exception as exc:
        result["load_error"] = f"{type(exc).__name__}: {str(exc)[:240]}"
    return result


def inspect_native_backends(repo_root: str | os.PathLike[str]) -> dict[str, Any]:
    root = Path(repo_root)
    from reverse_forge.native_rust_bridge import native_library_filename
    native_name = native_library_filename()
    artifacts = [
        _native_artifact(root / "rust_core" / "target" / "release" / native_name),
        _native_artifact(root / "reverse_forge" / "bin" / native_name),
        _native_artifact(root / "rust_core" / "bin" / native_name),
    ]
    rust_verified = any(a.get("identity") == "RUST_NATIVE" and a.get("abi_valid") for a in artifacts)
    # Exercise the C fallback through the bridge. It writes only its fingerprinted
    # workspace cache artifact; it does not touch either checked-in/release .so.
    from reverse_forge.native_rust_bridge import BackendExecutionMode, NativeRustAccelerator
    saved = {
        "_lib": NativeRustAccelerator._lib,
        "_forced_backend": NativeRustAccelerator._forced_backend,
        "_current_backend": NativeRustAccelerator._current_backend,
        "_compiler_used": NativeRustAccelerator._compiler_used,
        "_last_build_diagnostics": list(NativeRustAccelerator._last_build_diagnostics),
        "_native_isolation_quarantined": NativeRustAccelerator._native_isolation_quarantined,
        "_last_native_worker_backend": NativeRustAccelerator._last_native_worker_backend,
        "_last_native_worker_metrics": dict(NativeRustAccelerator._last_native_worker_metrics),
    }
    c_fallback = {"available": False, "abi_valid": False, "diagnostics": []}
    try:
        # Backend discovery performs loading and ABI validation inside the
        # disposable worker; no ctypes library handle enters this process.
        NativeRustAccelerator._lib = None
        NativeRustAccelerator._forced_backend = BackendExecutionMode.C_FALLBACK
        NativeRustAccelerator._native_isolation_quarantined = False
        NativeRustAccelerator._last_build_diagnostics = []
        backend = NativeRustAccelerator.get_active_backend()
        c_fallback["available"] = backend == BackendExecutionMode.C_FALLBACK
        c_fallback["abi_valid"] = c_fallback["available"]
        c_fallback["diagnostics"] = list(NativeRustAccelerator._last_build_diagnostics)
        c_fallback["worker_metrics"] = NativeRustAccelerator.get_last_native_worker_metrics()
    except Exception as exc:
        c_fallback["diagnostics"] = [f"{type(exc).__name__}: {str(exc)[:240]}"]
    finally:
        NativeRustAccelerator._lib = saved["_lib"]
        NativeRustAccelerator._forced_backend = saved["_forced_backend"]
        NativeRustAccelerator._current_backend = saved["_current_backend"]
        NativeRustAccelerator._compiler_used = saved["_compiler_used"]
        NativeRustAccelerator._last_build_diagnostics = saved["_last_build_diagnostics"]
        NativeRustAccelerator._native_isolation_quarantined = saved["_native_isolation_quarantined"]
        NativeRustAccelerator._last_native_worker_backend = saved["_last_native_worker_backend"]
        NativeRustAccelerator._last_native_worker_metrics = saved["_last_native_worker_metrics"]
    return {
        "rust_native": {"verified": rust_verified, "artifacts": artifacts},
        "c_fallback": c_fallback,
        "pure_python": {"available": True, "reference_mode": BackendExecutionMode.PURE_PYTHON.value},
        "release_artifacts_rebuilt": False,
    }


def build_release_report(
    repo_root: str | os.PathLike[str],
    corpus_paths: list[str | os.PathLike[str]] | None = None,
) -> dict[str, Any]:
    root = Path(repo_root).resolve()
    paths = corpus_paths or [
        root / "tests" / "fixtures" / "known_control_flow_unstripped.elf",
        root / "tests" / "fixtures" / "known_control_flow_stripped.elf",
        root / "tests" / "fixtures" / "known_control_flow_nofp.elf",
    ]
    corpus = []
    for path in paths:
        p = Path(path)
        if not p.is_absolute():
            p = root / p
        corpus.append(inspect_binary(p))
    corpus.append(_inspect_data("synthetic-minimal-pe64", _minimal_pe64_fixture()))
    stable_corpus = [
        {k: item[k] for k in ("name", "format", "size", "sha256", "parse", "stable_digest")}
        for item in corpus
    ]
    report = {
        "schema_version": 1,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "corpus": corpus,
        "native_backends": inspect_native_backends(root),
        "release_gates": {
            "corpus_nonempty": bool(corpus),
            "all_inputs_recognized": all(item["parse"]["recognized"] for item in corpus),
            "no_parser_crashes": True,
            "rust_native_abi_verified": False,
            "c_fallback_abi_verified": False,
            "limitations_documented": True,
        },
        "limitations": [
            "Whole-binary function indexing currently supports ELF64 little-endian x86-64 only.",
            "PEAnalyzer is a header/section/import/export/mitigation parser; it is not a PE disassembler.",
            "The PE corpus includes a synthetic PE32+ header fixture; no compiler-generated PE fixture was available in the current Linux toolchain.",
            "Benchmarks are informational and hardware-dependent; they are not performance guarantees.",
            "Native artifact identity and ABI checks do not prove semantic correctness of every exported operation.",
            "This validation analyzes files statically and never executes corpus binaries.",
        ],
    }
    backends = report["native_backends"]
    report["release_gates"]["rust_native_abi_verified"] = backends["rust_native"]["verified"]
    report["release_gates"]["c_fallback_abi_verified"] = backends["c_fallback"]["available"] and backends["c_fallback"]["abi_valid"]
    report["release_gates"]["all_inputs_recognized"] = bool(corpus) and all(item["parse"]["recognized"] for item in corpus)
    report["release_gates"]["ready_for_release_candidate"] = all(
        report["release_gates"][key]
        for key in (
            "corpus_nonempty",
            "all_inputs_recognized",
            "no_parser_crashes",
            "rust_native_abi_verified",
            "c_fallback_abi_verified",
            "limitations_documented",
        )
    )
    report["reproducibility"] = {
        "stable_corpus_digest": _canonical_digest(stable_corpus),
        "digest_excludes": ["elapsed_ms", "peak_tracemalloc_bytes", "platform", "python"],
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--output", default="reports/phase-k-release-validation.json")
    args = parser.parse_args()
    report = build_release_report(args.repo_root)
    output = Path(args.output)
    if not output.is_absolute():
        output = Path(args.repo_root) / output
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temporary, output)
    print(json.dumps({
        "output": str(output),
        "stable_corpus_digest": report["reproducibility"]["stable_corpus_digest"],
        "corpus_count": len(report["corpus"]),
        "release_gates": report["release_gates"],
        "rust_native": report["native_backends"]["rust_native"]["verified"],
        "c_fallback": report["native_backends"]["c_fallback"]["available"] and report["native_backends"]["c_fallback"]["abi_valid"],
    }, indent=2, sort_keys=True))
    return 0 if report["release_gates"]["all_inputs_recognized"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
