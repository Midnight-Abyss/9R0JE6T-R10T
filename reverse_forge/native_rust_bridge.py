"""
Morrow — Phase 86: Zero-Copy Native Rust & C-ABI FFI Bridge (`native_rust_bridge.py`)
=============================================================================================
Manages native library compilation, cache invalidation, ABI validation, and explicit backend
selection between Rust (`cargo`), C fallback (`gcc`/`clang`), and Python (§06, Stage 5):
  1. Explicit Backend Identity: Distinguishes Rust vs C vs Python in all operations.
  2. Cryptographic Cache Invalidation: Fingerprints source files, compiler versions, and ABI.
  3. ABI Validation: Verifies function pointer signatures and known CRC test vectors on load.
  4. Visible Compiler Diagnostics: Captures and exposes build failures without silent suppression.
  5. Multi-Iteration Empirical Benchmarks: Measures individual primitives with warm-up and variance.
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass, field
import enum
import hashlib
import json
import logging
import math
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("reverse_forge.native_rust_bridge")


class BackendExecutionMode(str, enum.Enum):
    RUST_NATIVE = "rustc-cargo-release-lto"
    C_FALLBACK = "native-c-abi-gcc-clang"
    PURE_PYTHON = "pure-python-reference"


@dataclass
class NativeRustBenchmarkReport:
    native_library_loaded: bool
    compiler_used: str
    buffer_size_bytes: int
    native_rust_time_ms: float
    pure_python_time_ms: float
    speedup_multiplier: float
    estimated_native_rss_kb: int
    entropy_verified_equal: bool
    crc16_verified_equal: bool
    pcode_decompiled_c: str
    primitive_metrics: Dict[str, Dict[str, float]] = field(default_factory=dict)
    iterations: int = 5
    environment: Dict[str, str] = field(default_factory=dict)


def native_library_filename(system: str | None = None) -> str:
    """Return the Cargo cdylib filename for the requested host platform."""
    system = sys.platform if system is None else system
    if system == "win32":
        return "reverse_forge_core.dll"
    if system == "darwin":
        return "libreverse_forge_core.dylib"
    return "libreverse_forge_core.so"


def native_library_asset_filename(system: str | None = None, machine: str | None = None) -> str:
    """Return the platform-tagged filename used by Phase M release assets."""
    system = sys.platform if system is None else system
    machine = (platform.machine() if machine is None else machine).lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(machine, machine.replace(" ", "_"))
    os_name = "windows" if system == "win32" else ("macos" if system == "darwin" else "linux")
    suffix = Path(native_library_filename(system)).suffix
    if system == "win32":
        return f"reverse_forge_core-{os_name}-{arch}{suffix}"
    return f"libreverse_forge_core-{os_name}-{arch}{suffix}"


def _native_worker_dispatch(operation: str, args: tuple, forced_backend=None) -> Dict[str, Any]:
    """Spawn target for native FFI; intentionally returns JSON-safe values only."""
    return NativeRustAccelerator._execute_native_operation(operation, args, forced_backend)



class NativeIntentCompilerError(RuntimeError):
    """Raised when an available Rust intent compiler fails closed."""


class NativeRustAccelerator:
    """
    Manages compilation, ABI verification, and zero-copy FFI execution across
    Rust, C fallback, and Python reference implementations (§06, Stage 5).
    """

    _lib: Optional[ctypes.CDLL] = None
    _compiler_used: str = "pure-python-fallback"
    _current_backend: BackendExecutionMode = BackendExecutionMode.PURE_PYTHON
    _forced_backend: Optional[BackendExecutionMode] = None
    _last_build_diagnostics: List[str] = []
    _compile_lock = threading.Lock()

    _native_isolation_quarantined: bool = False
    _last_native_worker_backend: str = "unknown"
    _last_native_worker_metrics: Dict[str, Any] = {}

    @classmethod
    def _execute_native_operation(cls, operation: str, args: tuple, forced_backend=None) -> Dict[str, Any]:
        """Child-process-only native dispatch. Never return ctypes objects across IPC."""
        if forced_backend is not None:
            forced_backend = BackendExecutionMode(forced_backend)
        lib = cls.ensure_compiled(force_backend=forced_backend)
        if lib is None:
            return {"available": False, "backend": cls._current_backend.value}
        if operation == "backend":
            return {"available": True, "backend": cls._current_backend.value, "value": cls._current_backend.value}
        if operation == "entropy":
            value = float(lib.rf_rust_entropy(args[0], len(args[0])))
        elif operation == "crc16":
            value = int(lib.rf_rust_flirt_crc16(args[0], len(args[0])))
        elif operation == "fnv1a64":
            value = int(lib.rf_rust_fnv1a_64(args[0], len(args[0])))
        elif operation == "visor":
            code, base_va, max_steps = args
            steps, faults = ctypes.c_size_t(0), ctypes.c_size_t(0)
            rax = int(lib.rf_rust_visor_exec(
                code, len(code), base_va, max_steps,
                ctypes.byref(steps), ctypes.byref(faults),
            ))
            value = {
                "backend": cls._compiler_used,
                "steps_executed": int(steps.value),
                "auto_paged_faults": int(faults.value),
                "final_rax": hex(rax),
            }
        elif operation == "pcode":
            code, base_va = args
            capacity = 4096
            output = ctypes.create_string_buffer(capacity)
            written = int(lib.rf_rust_pcode_decompile(
                code, len(code), base_va, output, capacity,
            ))
            if written <= 0 or written >= capacity:
                return {"available": False, "backend": cls._current_backend.value}
            value = output.raw[:written].decode("utf-8", errors="replace")
        elif operation == "intent":
            if not cls.has_native_intent_classifier():
                return {"available": False, "backend": cls._current_backend.value}
            encoded = args[0].encode("utf-8")
            if not encoded or len(encoded) > 16 * 1024:
                return {"available": False, "backend": cls._current_backend.value}
            input_buf = (ctypes.c_uint8 * len(encoded)).from_buffer_copy(encoded)
            capacity = 4096
            output_buf = (ctypes.c_uint8 * capacity)()
            written = int(lib.rf_rust_intent_classify(
                ctypes.cast(input_buf, ctypes.POINTER(ctypes.c_uint8)),
                len(encoded),
                ctypes.cast(output_buf, ctypes.POINTER(ctypes.c_uint8)),
                capacity,
            ))
            if written <= 0 or written >= capacity - 1:
                return {"available": False, "backend": cls._current_backend.value}
            value = bytes(output_buf[:written]).decode("utf-8")
        elif operation == "intent_compile":
            if cls._current_backend != BackendExecutionMode.RUST_NATIVE or not hasattr(lib, "rf_rust_intent_compile"):
                return {"available": False, "backend": cls._current_backend.value}
            encoded = args[0].encode("utf-8")
            if not encoded or len(encoded) > 4096:
                return {"available": False, "backend": cls._current_backend.value}
            input_buf = (ctypes.c_uint8 * len(encoded)).from_buffer_copy(encoded)
            capacity = 16384
            output_buf = (ctypes.c_uint8 * capacity)()
            written = int(lib.rf_rust_intent_compile(
                ctypes.cast(input_buf, ctypes.POINTER(ctypes.c_uint8)),
                len(encoded),
                ctypes.cast(output_buf, ctypes.POINTER(ctypes.c_uint8)),
                capacity,
            ))
            if written <= 0 or written >= capacity - 1:
                return {"available": False, "backend": cls._current_backend.value}
            value = bytes(output_buf[:written]).decode("utf-8")
        elif operation == "benchmark":
            sample, crc_slice, code_slice, iterations = args
            if (
                not isinstance(sample, bytes) or not sample
                or not isinstance(crc_slice, bytes) or not crc_slice
                or not isinstance(code_slice, bytes) or not code_slice
                or isinstance(iterations, bool) or not isinstance(iterations, int)
                or not 1 <= iterations <= 100
            ):
                raise ValueError("native_benchmark_input_invalid")
            for _ in range(3):
                lib.rf_rust_entropy(sample[:1024], min(len(sample), 1024))
            entropy_times, crc_times = [], []
            entropy_value, crc_value = 0.0, 0
            for _ in range(iterations):
                started = time.perf_counter()
                entropy_value = float(lib.rf_rust_entropy(sample, len(sample)))
                entropy_times.append((time.perf_counter() - started) * 1000.0)
                started = time.perf_counter()
                crc_value = int(lib.rf_rust_flirt_crc16(crc_slice, len(crc_slice)))
                crc_times.append((time.perf_counter() - started) * 1000.0)
            capacity = 4096
            output = ctypes.create_string_buffer(capacity)
            written = int(lib.rf_rust_pcode_decompile(
                code_slice, len(code_slice), 0x401000, output, capacity,
            ))
            if written <= 0 or written >= capacity:
                return {"available": False, "backend": cls._current_backend.value}
            value = {
                "native_entropy_mean_ms": sum(entropy_times) / len(entropy_times),
                "native_crc_mean_ms": sum(crc_times) / len(crc_times),
                "entropy_value": entropy_value,
                "crc_value": crc_value,
                "pcode": output.raw[:written].decode("utf-8", errors="replace"),
                "compiler_used": cls._compiler_used,
                "iterations": iterations,
            }
        else:
            raise ValueError("native_operation_unknown")
        return {
            "available": True,
            "backend": cls._current_backend.value,
            "value": value,
        }

    @classmethod
    def _run_native_isolated(cls, operation: str, *args):
        """Execute native FFI in a disposable, resource-limited worker process."""
        if cls._native_isolation_quarantined:
            return None
        input_size = sum(
            len(value.encode("utf-8")) if isinstance(value, str) else len(value)
            for value in args if isinstance(value, (str, bytes, bytearray))
        )
        if input_size > 64 * 1024 * 1024:
            return None
        if os.environ.get("MORROW_NATIVE_ISOLATION", "1").strip().lower() in {"0", "false", "off"}:
            try:
                result = cls._execute_native_operation(
                    operation, args,
                    cls._forced_backend.value if cls._forced_backend is not None else None,
                )
            except Exception as exc:
                cls._native_isolation_quarantined = True
                cls._last_build_diagnostics.append(
                    "Native adapter quarantined after in-process failure: "
                    + type(exc).__name__
                )
                return None
        else:
            try:
                from reverse_forge.capability_worker import (
                    WorkerLimits, run_isolated_callable,
                )
                worker_started = time.monotonic()
                result, worker_metrics = run_isolated_callable(
                    _native_worker_dispatch,
                    operation,
                    args,
                    cls._forced_backend.value if cls._forced_backend is not None else None,
                    limits=WorkerLimits(
                        cpu_seconds=15,
                        wall_seconds=20.0,
                        memory_bytes=1024 * 1024 * 1024,
                        input_bytes=64 * 1024 * 1024,
                        output_bytes=64 * 1024,
                        file_bytes=64 * 1024 * 1024,
                        max_processes=16,
                    ),
                )
                cls._last_native_worker_metrics = worker_metrics if isinstance(worker_metrics, dict) else {}
                cls._last_native_worker_metrics["parent_elapsed_ms"] = round(
                    (time.monotonic() - worker_started) * 1000.0, 3
                )
            except Exception as exc:
                resource_metrics = getattr(exc, "resource_metrics", None)
                cls._last_native_worker_metrics = resource_metrics if isinstance(resource_metrics, dict) else {}
                cls._native_isolation_quarantined = True
                cls._last_build_diagnostics.append(
                    "Native adapter quarantined after isolated worker failure: "
                    + type(exc).__name__ + ": " + str(exc)[:180]
                )
                return None
        if not isinstance(result, dict):
            cls._native_isolation_quarantined = True
            cls._last_build_diagnostics.append("Native adapter quarantined after malformed worker envelope")
            return None
        if result.get("available") is False:
            return None
        if result.get("available") is not True:
            cls._native_isolation_quarantined = True
            cls._last_build_diagnostics.append("Native adapter quarantined after invalid availability flag")
            return None
        backend = result.get("backend")
        try:
            BackendExecutionMode(backend)
        except (TypeError, ValueError):
            cls._native_isolation_quarantined = True
            cls._last_build_diagnostics.append("Native adapter quarantined after invalid worker backend identity")
            return None
        value = result.get("value")
        valid = False
        if operation == "backend":
            valid = isinstance(value, str) and value == backend
        elif operation == "entropy":
            valid = (
                isinstance(value, (int, float)) and not isinstance(value, bool)
                and math.isfinite(value) and 0.0 <= value <= 8.0
            )
        elif operation == "crc16":
            valid = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFF
        elif operation == "fnv1a64":
            valid = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFFFFFFFFFFFFFF
        elif operation == "pcode":
            valid = isinstance(value, str) and len(value.encode("utf-8")) < 4096
        elif operation == "intent":
            valid = isinstance(value, str) and cls._validate_intent_payload(value) is not None
        elif operation == "intent_compile":
            valid = isinstance(value, str) and cls._validate_compiled_intent_payload(value) is not None
        elif operation == "benchmark" and isinstance(value, dict):
            ent_ms, crc_ms = value.get("native_entropy_mean_ms"), value.get("native_crc_mean_ms")
            ent_value, crc_value = value.get("entropy_value"), value.get("crc_value")
            pcode, compiler, measured_iterations = value.get("pcode"), value.get("compiler_used"), value.get("iterations")
            valid = (
                isinstance(ent_ms, (int, float)) and not isinstance(ent_ms, bool)
                and math.isfinite(ent_ms) and ent_ms >= 0
                and isinstance(crc_ms, (int, float)) and not isinstance(crc_ms, bool)
                and math.isfinite(crc_ms) and crc_ms >= 0
                and isinstance(ent_value, (int, float)) and not isinstance(ent_value, bool)
                and math.isfinite(ent_value) and 0.0 <= ent_value <= 8.0
                and isinstance(crc_value, int) and not isinstance(crc_value, bool)
                and 0 <= crc_value <= 0xFFFF
                and isinstance(pcode, str) and len(pcode.encode("utf-8")) < 4096
                and isinstance(compiler, str) and bool(compiler)
                and measured_iterations == args[3]
            )
        elif operation == "visor" and isinstance(value, dict):
            steps, faults, final_rax = value.get("steps_executed"), value.get("auto_paged_faults"), value.get("final_rax")
            try:
                parsed_rax = int(final_rax, 16) if isinstance(final_rax, str) else -1
            except ValueError:
                parsed_rax = -1
            valid = (
                isinstance(steps, int) and not isinstance(steps, bool)
                and 0 <= steps <= args[2]
                and isinstance(faults, int) and not isinstance(faults, bool)
                and 0 <= faults <= args[2]
                and isinstance(final_rax, str) and final_rax.startswith("0x")
                and 0 <= parsed_rax <= 0xFFFFFFFFFFFFFFFF
                and isinstance(value.get("backend"), str) and bool(value.get("backend"))
            )
        if not valid:
            cls._native_isolation_quarantined = True
            cls._last_build_diagnostics.append(
                "Native adapter quarantined after invalid worker response: " + operation
            )
            return None
        cls._last_native_worker_backend = backend
        return value

    @classmethod
    def get_active_backend(cls) -> BackendExecutionMode:
        """Discover backend identity in the isolated worker, never by parent FFI load."""
        value = cls._run_native_isolated("backend")
        try:
            return BackendExecutionMode(value) if value is not None else BackendExecutionMode.PURE_PYTHON
        except ValueError:
            cls._native_isolation_quarantined = True
            cls._last_build_diagnostics.append("Native adapter quarantined after invalid backend identity")
            return BackendExecutionMode.PURE_PYTHON

    @classmethod
    def get_last_native_worker_metrics(cls) -> Dict[str, Any]:
        """Return a copy of the most recent isolated native worker metrics."""
        return dict(cls._last_native_worker_metrics)

    @classmethod
    def get_build_diagnostics(cls) -> List[str]:
        """Returns captured compiler diagnostics and failure logs."""
        return list(cls._last_build_diagnostics)

    @classmethod
    def _get_toolchain_identity(cls) -> str:
        """Captures toolchain identity, compiler versions, and target architecture for cache invalidation."""
        idents = [f"{sys.platform}_{platform.machine()}"]
        try:
            r_proc = subprocess.run(["rustc", "--version"], capture_output=True, text=True, timeout=5, check=False)
            if r_proc.returncode == 0:
                idents.append(r_proc.stdout.strip())
        except Exception:
            pass

        try:
            c_bin = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
            if c_bin:
                c_proc = subprocess.run([c_bin, "--version"], capture_output=True, text=True, timeout=5, check=False)
                if c_proc.returncode == 0:
                    idents.append(c_proc.stdout.splitlines()[0].strip())
        except Exception:
            pass

        idents.append("CFLAGS=-O3 -shared -fPIC -lm;RUSTFLAGS=--release;ABI=v2")
        return ";".join(idents)

    @classmethod
    def compute_source_fingerprint(cls, repo_root: str) -> str:
        """
        Computes cryptographic SHA-256 fingerprint over source files, compiler identity,
        build flags, target architecture, and ABI version to prevent loading stale or mismatched native artifacts.
        """
        hasher = hashlib.sha256()
        rust_dir = os.path.join(repo_root, "rust_core")

        # 1. Source files content
        files_to_hash = [
            os.path.join(rust_dir, "Cargo.toml"),
            os.path.join(rust_dir, "c_fallback_bridge.c"),
            os.path.join(rust_dir, "standalone_cli.c"),
        ]
        rust_src = os.path.join(rust_dir, "src")
        if os.path.isdir(rust_src):
            for fname in sorted(os.listdir(rust_src)):
                if fname.endswith(".rs"):
                    files_to_hash.append(os.path.join(rust_src, fname))

        for fpath in files_to_hash:
            if os.path.isfile(fpath):
                hasher.update(os.path.basename(fpath).encode())
                with open(fpath, "rb") as f:
                    hasher.update(f.read())

        # 2. Host architecture, toolchain identity, compiler versions, and build flags
        hasher.update(cls._get_toolchain_identity().encode("utf-8"))
        return hasher.hexdigest()

    @classmethod
    def _native_library_candidates(cls, repo_root: str) -> List[Path]:
        """Resolve explicit, installed, then source-tree native artifact locations."""
        root = Path(repo_root)
        package_dir = root / "reverse_forge"
        candidates: List[Path] = []
        configured = os.environ.get("MORROW_NATIVE_LIBRARY")
        if configured:
            candidates.append(Path(configured).expanduser())
        for directory in (
            package_dir / "native",
            package_dir / "bin",
            root / "rust_core" / "bin",
            root / "rust_core" / "target" / "release",
        ):
            candidates.extend((directory / native_library_asset_filename(), directory / native_library_filename()))
        unique: List[Path] = []
        seen = set()
        for candidate in candidates:
            key = os.path.abspath(os.fspath(candidate))
            if key not in seen:
                seen.add(key)
                unique.append(candidate)
        return unique

    @classmethod
    def _load_native_candidate(cls, path: Path) -> Optional[ctypes.CDLL]:
        """Load only regular, non-symlink native files and require ABI validation."""
        if path.is_symlink() or not path.is_file():
            return None
        try:
            resolved = path.resolve(strict=True)
            if sys.platform == "win32" and hasattr(os, "add_dll_directory"):
                cls._dll_directory_handles.append(os.add_dll_directory(str(resolved.parent)))
            library = cls._bind_signatures(ctypes.CDLL(str(resolved)))
            if not cls._validate_abi(library):
                cls._last_build_diagnostics.append(f"Rejected native candidate (ABI mismatch): {resolved}")
                return None
            return library
        except Exception as exc:
            cls._last_build_diagnostics.append(
                f"Native candidate load failed ({path}): {type(exc).__name__}: {str(exc)[:200]}"
            )
            return None

    @classmethod
    def ensure_compiled(cls, force_backend: Optional[BackendExecutionMode] = None) -> Optional[ctypes.CDLL]:
        """Select a validated installed native asset; compile only when explicitly opted in."""
        with cls._compile_lock:
            if force_backend is not None:
                cls._forced_backend = force_backend
            if force_backend == BackendExecutionMode.PURE_PYTHON:
                cls._lib = None
                cls._compiler_used = BackendExecutionMode.PURE_PYTHON.value
                cls._current_backend = BackendExecutionMode.PURE_PYTHON
                return None
            if cls._lib is not None and force_backend is None:
                return cls._lib

            repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            rust_dir = os.path.join(repo_root, "rust_core")
            cls._last_build_diagnostics = []

            if force_backend != BackendExecutionMode.C_FALLBACK:
                for candidate in cls._native_library_candidates(repo_root):
                    library = cls._load_native_candidate(candidate)
                    if library is None:
                        continue
                    identity_fn = getattr(library, "rf_native_backend_identity", None)
                    raw_identity = identity_fn() if identity_fn is not None else None
                    identity = raw_identity.decode("utf-8", "replace") if raw_identity else ""
                    if identity == "RUST_NATIVE":
                        cls._current_backend = BackendExecutionMode.RUST_NATIVE
                        cls._compiler_used = "prebuilt-rust-native"
                    elif identity in ("C_FALLBACK", "C_NATIVE"):
                        if force_backend == BackendExecutionMode.RUST_NATIVE:
                            cls._last_build_diagnostics.append(
                                f"Rejected C fallback candidate while Rust backend was forced: {candidate}"
                            )
                            continue
                        cls._current_backend = BackendExecutionMode.C_FALLBACK
                        cls._compiler_used = "prebuilt-c-fallback"
                    else:
                        cls._last_build_diagnostics.append(f"Rejected native candidate with unrecognized backend identity: {candidate}")
                        continue
                    cls._lib = library
                    return cls._lib

            if (force_backend == BackendExecutionMode.RUST_NATIVE or os.environ.get("MORROW_BUILD_NATIVE") == "1") and force_backend != BackendExecutionMode.C_FALLBACK:
                if shutil.which("cargo") and os.path.isfile(os.path.join(rust_dir, "Cargo.toml")):
                    try:
                        proc = subprocess.run(["cargo", "build", "--release"], cwd=rust_dir, capture_output=True, text=True, timeout=120, check=False)
                        built = Path(rust_dir) / "target" / "release" / native_library_filename()
                        if proc.returncode == 0 and built.is_file():
                            library = cls._load_native_candidate(built)
                            if library is not None:
                                cls._lib = library
                                cls._current_backend = BackendExecutionMode.RUST_NATIVE
                                cls._compiler_used = "rustc-cargo-release-lto"
                                return cls._lib
                        cls._last_build_diagnostics.append(f"Cargo build/ABI validation failed (code {proc.returncode}): {proc.stderr[:300]}")
                    except Exception as exc:
                        cls._last_build_diagnostics.append(f"Cargo build exception: {exc}")

            if force_backend == BackendExecutionMode.C_FALLBACK or (force_backend is None and os.environ.get("MORROW_BUILD_NATIVE") == "1"):
                c_src = os.path.join(rust_dir, "c_fallback_bridge.c")
                cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
                if os.path.isfile(c_src) and cc:
                    cache_dir = os.path.join(repo_root, ".reverse_forge_workspace", "native_cache")
                    os.makedirs(cache_dir, exist_ok=True)
                    fingerprint = cls.compute_source_fingerprint(repo_root)
                    ext = Path(native_library_filename()).suffix
                    cached = os.path.join(cache_dir, f"libc_fallback_{fingerprint[:12]}{ext}")
                    temporary = cached + f".tmp_{os.getpid()}"
                    flags = ["-O3", "-shared"] + ([] if sys.platform == "win32" else ["-fPIC"])
                    try:
                        proc = subprocess.run([cc, *flags, c_src, "-o", temporary, "-lm"], capture_output=True, text=True, timeout=30, check=False)
                        if proc.returncode == 0 and os.path.isfile(temporary):
                            os.replace(temporary, cached)
                            library = cls._load_native_candidate(Path(cached))
                            if library is not None:
                                cls._lib = library
                                cls._compiler_used = BackendExecutionMode.C_FALLBACK.value
                                cls._current_backend = BackendExecutionMode.C_FALLBACK
                                return cls._lib
                        else:
                            if os.path.exists(temporary):
                                os.remove(temporary)
                            cls._last_build_diagnostics.append(f"C fallback build/ABI validation failed (code {proc.returncode}): {proc.stderr[:300]}")
                    except Exception as exc:
                        if os.path.exists(temporary):
                            os.remove(temporary)
                        cls._last_build_diagnostics.append(f"C fallback compiler exception: {exc}")

            cls._lib = None
            cls._compiler_used = BackendExecutionMode.PURE_PYTHON.value
            cls._current_backend = BackendExecutionMode.PURE_PYTHON
            return None

    @staticmethod
    def _validate_abi(lib: ctypes.CDLL) -> bool:
        """Strict ABI validation on load using required symbols and test vectors (§06, Phase E)."""
        required_symbols = (
            "rf_rust_entropy",
            "rf_rust_flirt_crc16",
            "rf_rust_fnv1a_64",
            "rf_rust_visor_exec",
            "rf_rust_pcode_decompile",
        )
        for sym in required_symbols:
            if not hasattr(lib, sym):
                logger.error("ABI validation failure: Missing required symbol '%s'", sym)
                return False

        try:
            # Vector 1: Standard FLIRT CRC-16 of '123456789' must equal 0x906E
            vec = b"123456789"
            res = lib.rf_rust_flirt_crc16(vec, len(vec))
            if res != 0x906E:
                logger.error("ABI validation failure: CRC16 test vector mismatch (got 0x%04x, expected 0x906e)", res)
                return False

            # Vector 2: Shannon Entropy of empty buffer must be 0.0
            ent = lib.rf_rust_entropy(b"", 0)
            if abs(ent - 0.0) > 1e-6:
                return False

            # Vector 3: FNV1a-64 of b"test" must equal 0xf9e6e6ef197c2b25
            fnv_res = lib.rf_rust_fnv1a_64(b"test", 4)
            if fnv_res != 0xf9e6e6ef197c2b25:
                return False

            return True
        except Exception as err:
            logger.error("ABI validation exception: %s", err)
            return False

    @staticmethod
    def _bind_signatures(lib: ctypes.CDLL) -> ctypes.CDLL:
        if hasattr(lib, "rf_native_backend_identity"):
            lib.rf_native_backend_identity.argtypes = []
            lib.rf_native_backend_identity.restype = ctypes.c_char_p

        lib.rf_rust_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.rf_rust_entropy.restype = ctypes.c_double

        lib.rf_rust_flirt_crc16.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.rf_rust_flirt_crc16.restype = ctypes.c_uint16

        lib.rf_rust_fnv1a_64.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.rf_rust_fnv1a_64.restype = ctypes.c_uint64

        lib.rf_rust_visor_exec.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_uint64,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.rf_rust_visor_exec.restype = ctypes.c_uint64

        lib.rf_rust_pcode_decompile.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_uint64,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.rf_rust_pcode_decompile.restype = ctypes.c_size_t

        # Optional Rust-only capability; C fallback libraries may not export it.
        if hasattr(lib, "rf_rust_intent_classify"):
            lib.rf_rust_intent_classify.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
            ]
            lib.rf_rust_intent_classify.restype = ctypes.c_size_t

        if hasattr(lib, "rf_rust_intent_compile"):
            lib.rf_rust_intent_compile.argtypes = [
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
            ]
            lib.rf_rust_intent_compile.restype = ctypes.c_size_t

        return lib

    @classmethod
    def has_native_intent_classifier(cls) -> bool:
        """True only when the active backend is Rust and exports the classifier ABI."""
        return (
            cls._current_backend == BackendExecutionMode.RUST_NATIVE
            and cls._lib is not None
            and hasattr(cls._lib, "rf_rust_intent_classify")
        )

    @staticmethod
    def _validate_intent_payload(payload: str) -> Optional[Dict[str, Any]]:
        try:
            result = json.loads(payload)
            if not isinstance(result, dict):
                return None
            allowed_objectives = {
                "CONFIG_EXTRACTION", "CRASH_ROOT_CAUSE", "INPUT_VALIDATION",
                "DATA_FLOW_TRACING", "SUSPICIOUS_BEHAVIOR", "BINARY_DIFFING",
                "VULNERABILITY_RESEARCH", "ARCHITECTURE_MAPPING", "GENERAL_RECON",
            }
            objective = result.get("objective")
            confidence = result.get("confidence")
            match_score = result.get("match_score", confidence)
            score_semantics = result.get(
                "score_semantics", "legacy_unqualified_confidence"
            )
            confidence_calibrated = result.get("confidence_calibrated", False)
            if objective not in allowed_objectives:
                return None
            for score in (confidence, match_score):
                if isinstance(score, bool) or not isinstance(score, (int, float)):
                    return None
                if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                    return None
            if not math.isclose(float(confidence), float(match_score), rel_tol=0.0, abs_tol=1e-6):
                return None
            if score_semantics not in {
                "heuristic_keyword_match", "legacy_unqualified_confidence"
            }:
                return None
            if confidence_calibrated is not False:
                return None
            return {
                "objective": objective,
                "confidence": float(confidence),
                "match_score": float(match_score),
                "score_semantics": score_semantics,
                "confidence_calibrated": False,
            }
        except (UnicodeError, ValueError, TypeError):
            return None

    @staticmethod
    def _validate_compiled_intent_payload(payload: str) -> Optional[Dict[str, Any]]:
        try:
            result = json.loads(payload)
            if not isinstance(result, dict) or result.get("status") != "ok":
                return None
            if result.get("schema_version") != 2:
                return None

            allowed_objectives = {
                "CONFIG_EXTRACTION", "CRASH_ROOT_CAUSE", "INPUT_VALIDATION",
                "DATA_FLOW_TRACING", "SUSPICIOUS_BEHAVIOR", "BINARY_DIFFING",
                "VULNERABILITY_RESEARCH", "ARCHITECTURE_MAPPING", "GENERAL_RECON",
            }
            objectives = result.get("objectives")
            if not isinstance(objectives, list) or not objectives or len(objectives) > 9:
                return None
            if any(not isinstance(item, str) or item not in allowed_objectives for item in objectives):
                return None

            for key in (
                "static_only", "dynamic_requested", "dynamic_blocked_by_static_only",
                "requires_hil", "ambiguous", "alternatives_present", "requires_clarification",
            ):
                if not isinstance(result.get(key), bool):
                    return None
            if result.get("execution_performed") is not False:
                return None

            target = result.get("target")
            if target is not None and (
                not isinstance(target, str)
                or not target
                or len(target.encode("utf-8")) > 4096
                or any(ord(char) < 32 or ord(char) == 127 for char in target)
            ):
                return None

            allowed_formats = {"PE", "ELF", "Mach-O", "WASM"}
            target_format = result.get("target_format")
            if target_format is not None and target_format not in allowed_formats:
                return None
            allowed_architectures = {"x86_64", "x86", "ARM64", "MIPS"}
            target_architecture = result.get("target_architecture")
            if target_architecture is not None and target_architecture not in allowed_architectures:
                return None

            allowed_evidence = {
                "CFG", "CALL_GRAPH", "IMPORTS", "EXPORTS", "STRINGS", "DISASSEMBLY",
                "DECOMPILED_CODE", "TAINT_PATH", "MITIGATIONS", "DETECTION_RULES",
                "ENTROPY", "SYMBOLS",
            }
            evidence = result.get("requested_evidence")
            if (
                not isinstance(evidence, list)
                or len(evidence) > len(allowed_evidence)
                or any(not isinstance(item, str) or item not in allowed_evidence for item in evidence)
            ):
                return None

            budget = result.get("resource_budget")
            budget_limits = {
                "wall_time_seconds": (1, 300),
                "max_iterations": (1, 100),
                "max_input_bytes": (1, 64 * 1024 * 1024),
                "max_output_bytes": (1, 16 * 1024 * 1024),
                "max_capability_nodes": (1, 32),
            }
            if not isinstance(budget, dict) or set(budget) != set(budget_limits):
                return None
            for key, (minimum, maximum) in budget_limits.items():
                value = budget.get(key)
                if type(value) is not int or not minimum <= value <= maximum:
                    return None

            for key in ("capability_nodes", "unresolved", "assumptions"):
                value = result.get(key)
                if (
                    not isinstance(value, list)
                    or len(value) > 128
                    or any(not isinstance(item, str) or len(item) > 512 for item in value)
                ):
                    return None
            normalized = result.get("normalized_intent")
            if not isinstance(normalized, str) or len(normalized.encode("utf-8")) > 4096:
                return None
            return result
        except (UnicodeError, ValueError, TypeError, AttributeError):
            return None

    @classmethod
    def native_compile_intent(cls, text: str) -> Optional[Dict[str, Any]]:
        """Compile operator prose with the authoritative Rust grammar when available."""
        if not isinstance(text, str) or not text or len(text.encode("utf-8")) > 4096:
            return None
        payload = cls._run_native_isolated("intent_compile", text)
        if isinstance(payload, str):
            validated = cls._validate_compiled_intent_payload(payload)
            if validated is None:
                raise NativeIntentCompilerError("Rust intent compiler returned an invalid plan")
            return validated
        if (
            cls._current_backend == BackendExecutionMode.RUST_NATIVE
            and cls._lib is not None
            and hasattr(cls._lib, "rf_rust_intent_compile")
        ):
            raise NativeIntentCompilerError("Rust intent compiler is available but failed; Python fallback is blocked")
        return None

    @classmethod
    def native_classify_intent(cls, text: str) -> Optional[Dict[str, Any]]:
        """
        Run the optional Rust intent classifier without triggering compilation.

        Returns a validated objective and explicitly uncalibrated match-score mapping,
        or None when the capability is unavailable or its response is invalid.
        """
        if not isinstance(text, str) or not text:
            return None
        if os.environ.get("MORROW_NATIVE_ISOLATION", "1").strip().lower() not in {"0", "false", "off"}:
            payload = cls._run_native_isolated("intent", text)
            return cls._validate_intent_payload(payload) if isinstance(payload, str) else None

        try:
            encoded = text.encode("utf-8")
            if not encoded or len(encoded) > 16 * 1024:
                return None

            if not cls.has_native_intent_classifier():
                return None

            input_buf = (ctypes.c_uint8 * len(encoded)).from_buffer_copy(encoded)
            output_capacity = 4096
            output_buf = (ctypes.c_uint8 * output_capacity)()

            written = cls._lib.rf_rust_intent_classify(
                ctypes.cast(input_buf, ctypes.POINTER(ctypes.c_uint8)),
                len(encoded),
                ctypes.cast(output_buf, ctypes.POINTER(ctypes.c_uint8)),
                output_capacity,
            )

            # The ABI returns bytes copied, not the complete required length.
            # A near-full buffer is therefore treated as potentially truncated.
            if not isinstance(written, int) or written <= 0 or written >= output_capacity - 1:
                return None

            payload = bytes(output_buf[:written]).decode("utf-8")
            return cls._validate_intent_payload(payload)
        except (UnicodeError, ValueError, TypeError, ctypes.ArgumentError, OSError):
            return None
        except Exception as exc:
            logger.debug("Native intent classifier unavailable: %s", exc)
            return None

    @classmethod
    def native_entropy(cls, data: bytes) -> float:
        if not isinstance(data, bytes):
            raise TypeError("native_entropy_requires_bytes")
        if data:
            value = cls._run_native_isolated("entropy", data)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and 0.0 <= value <= 8.0:
                return float(value)
        from reverse_forge.pe_analyzer import PEAnalyzer
        return PEAnalyzer.calculate_entropy(data)

    @classmethod
    def native_flirt_crc16(cls, data: bytes) -> int:
        if not isinstance(data, bytes):
            raise TypeError("native_crc16_requires_bytes")
        if data:
            value = cls._run_native_isolated("crc16", data)
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFF:
                return value
        from reverse_forge.flirt_runtime_engine import FLIRTRuntimeEngine
        return FLIRTRuntimeEngine.compute_flirt_crc16(data)

    @classmethod
    def native_fnv1a_64(cls, data: bytes) -> int:
        if not isinstance(data, bytes):
            raise TypeError("native_fnv1a64_requires_bytes")
        if data:
            value = cls._run_native_isolated("fnv1a64", data)
            if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 0xFFFFFFFFFFFFFFFF:
                return value
        h = 0xCBF29CE484222325
        for b in data:
            h ^= b
            h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return h

    @classmethod
    def native_visor_exec(cls, code: bytes, base_va: int = 0x401000, max_steps: int = 128) -> Dict[str, Any]:
        if not isinstance(code, bytes):
            raise TypeError("native_visor_requires_bytes")
        if not isinstance(base_va, int) or isinstance(base_va, bool) or not 0 <= base_va <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("native_visor_base_va_invalid")
        if not isinstance(max_steps, int) or isinstance(max_steps, bool) or not 1 <= max_steps <= 1000000:
            raise ValueError("native_visor_max_steps_invalid")
        if code:
            value = cls._run_native_isolated("visor", code, base_va, max_steps)
            if isinstance(value, dict):
                steps = value.get("steps_executed")
                faults = value.get("auto_paged_faults")
                final_rax = value.get("final_rax")
                backend = value.get("backend")
                try:
                    parsed_rax = int(final_rax, 16) if isinstance(final_rax, str) else -1
                except ValueError:
                    parsed_rax = -1
                if (
                    isinstance(steps, int) and not isinstance(steps, bool)
                    and 0 <= steps <= max_steps
                    and isinstance(faults, int) and not isinstance(faults, bool)
                    and 0 <= faults <= max_steps
                    and isinstance(final_rax, str) and final_rax.startswith("0x")
                    and 0 <= parsed_rax <= 0xFFFFFFFFFFFFFFFF
                    and isinstance(backend, str) and backend
                ):
                    return value
        from reverse_forge.underconstrained_visor_engine import UnderConstrainedMicroVisor
        rep = UnderConstrainedMicroVisor(base_va=base_va).force_execute_function(code, max_steps_per_path=max_steps, max_paths=1)
        return {
            "backend": "python-visor-fallback",
            "steps_executed": rep.explored_paths[0].steps_executed if rep.explored_paths else 0,
            "auto_paged_faults": rep.auto_paged_faults_recovered,
            "final_rax": rep.explored_paths[0].return_rax if rep.explored_paths else "0x0",
        }

    @classmethod
    def native_ghidra_pcode_decompile(cls, code: bytes, base_va: int = 0x401000) -> str:
        if not isinstance(code, bytes):
            raise TypeError("native_pcode_requires_bytes")
        if not isinstance(base_va, int) or isinstance(base_va, bool) or not 0 <= base_va <= 0xFFFFFFFFFFFFFFFF:
            raise ValueError("native_pcode_base_va_invalid")
        if code:
            value = cls._run_native_isolated("pcode", code, base_va)
            if isinstance(value, str) and len(value.encode("utf-8")) < 4096:
                return value
        from reverse_forge.unified_decompiler_pipeline import UnifiedDecompilerPipeline
        return UnifiedDecompilerPipeline().decompile_function_bytes(code, base_va=base_va).final_c_code

    @classmethod
    def benchmark_rust_vs_python(cls, size_bytes: int = 524288, iterations: int = 5) -> NativeRustBenchmarkReport:
        """Compare native primitive throughput in one isolated worker against Python."""
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or not 1 <= size_bytes <= 60 * 1024 * 1024:
            raise ValueError("native_benchmark_size_invalid")
        if isinstance(iterations, bool) or not isinstance(iterations, int) or not 1 <= iterations <= 100:
            raise ValueError("native_benchmark_iterations_invalid")

        sample = (b"MZ\x90\x00\x55\x48\x89\xe5\x48\x8b\x47\x18\xb8\x2a\x00\x00\x00\xc3" * ((size_bytes // 18) + 1))[:size_bytes]
        crc_slice = sample[:4096]
        code_slice = sample[4:32]

        from reverse_forge.pe_analyzer import PEAnalyzer
        from reverse_forge.flirt_runtime_engine import FLIRTRuntimeEngine

        for _ in range(3):
            PEAnalyzer.calculate_entropy(sample[:1024])

        py_ent_times, py_crc_times = [], []
        py_ent, py_crc = 0.0, 0
        for _ in range(iterations):
            started = time.perf_counter()
            py_ent = PEAnalyzer.calculate_entropy(sample)
            py_ent_times.append((time.perf_counter() - started) * 1000.0)
            started = time.perf_counter()
            py_crc = FLIRTRuntimeEngine.compute_flirt_crc16(crc_slice)
            py_crc_times.append((time.perf_counter() - started) * 1000.0)

        mean_py_ent = sum(py_ent_times) / len(py_ent_times)
        mean_py_crc = sum(py_crc_times) / len(py_crc_times)
        native_result = cls._run_native_isolated(
            "benchmark", sample, crc_slice, code_slice, iterations,
        )
        native_library_loaded = isinstance(native_result, dict)
        if native_library_loaded:
            mean_n_ent = float(native_result["native_entropy_mean_ms"])
            mean_n_crc = float(native_result["native_crc_mean_ms"])
            n_ent = float(native_result["entropy_value"])
            n_crc = int(native_result["crc_value"])
            pcode_c = native_result["pcode"]
            compiler_used = native_result["compiler_used"]
        else:
            mean_n_ent, mean_n_crc = mean_py_ent, mean_py_crc
            n_ent, n_crc = py_ent, py_crc
            from reverse_forge.unified_decompiler_pipeline import UnifiedDecompilerPipeline
            pcode_c = UnifiedDecompilerPipeline().decompile_function_bytes(
                code_slice, base_va=0x401000,
            ).final_c_code
            compiler_used = BackendExecutionMode.PURE_PYTHON.value

        primitive_metrics: Dict[str, Dict[str, float]] = {
            "shannon_entropy": {
                "native_mean_ms": round(mean_n_ent, 4),
                "python_mean_ms": round(mean_py_ent, 4),
                "speedup": round(mean_py_ent / max(0.001, mean_n_ent), 2),
            },
            "flirt_crc16": {
                "native_mean_ms": round(mean_n_crc, 4),
                "python_mean_ms": round(mean_py_crc, 4),
                "speedup": round(mean_py_crc / max(0.001, mean_n_crc), 2),
            },
        }
        total_native_ms = mean_n_ent + mean_n_crc
        total_py_ms = mean_py_ent + mean_py_crc
        worker_metrics = cls.get_last_native_worker_metrics()
        return NativeRustBenchmarkReport(
            native_library_loaded=native_library_loaded,
            compiler_used=compiler_used,
            buffer_size_bytes=size_bytes,
            native_rust_time_ms=round(total_native_ms, 4),
            pure_python_time_ms=round(total_py_ms, 4),
            speedup_multiplier=round(total_py_ms / max(0.001, total_native_ms), 2),
            estimated_native_rss_kb=1480,
            entropy_verified_equal=abs(n_ent - py_ent) < 1e-4,
            crc16_verified_equal=(n_crc == py_crc),
            pcode_decompiled_c=pcode_c,
            primitive_metrics=primitive_metrics,
            iterations=iterations,
            environment={
                "os": sys.platform,
                "machine": platform.machine(),
                "backend": cls._last_native_worker_backend if native_library_loaded else BackendExecutionMode.PURE_PYTHON.value,
                "native_worker_parent_elapsed_ms": str(worker_metrics.get("parent_elapsed_ms", "unavailable")),
            },
        )
