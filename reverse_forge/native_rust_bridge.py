"""
R3V3R53//F0RG3 — Phase 86: Zero-Copy Native Rust & C-ABI FFI Bridge (`native_rust_bridge.py`)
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

    @classmethod
    def get_active_backend(cls) -> BackendExecutionMode:
        """Explicitly returns the current active execution backend."""
        cls.ensure_compiled(force_backend=cls._forced_backend)
        return cls._current_backend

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
    def ensure_compiled(cls, force_backend: Optional[BackendExecutionMode] = None) -> Optional[ctypes.CDLL]:
        """
        Thread-safe native library compilation and loader with cache fingerprint validation.
        """
        with cls._compile_lock:
            if force_backend is not None:
                cls._forced_backend = force_backend

            if force_backend == BackendExecutionMode.PURE_PYTHON:
                cls._lib = None
                cls._compiler_used = "pure-python-reference"
                cls._current_backend = BackendExecutionMode.PURE_PYTHON
                return None

            if cls._lib is not None and force_backend is None:
                return cls._lib

            repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            rust_dir = os.path.join(repo_root, "rust_core")
            ext = ".dll" if sys.platform == "win32" else (".dylib" if sys.platform == "darwin" else ".so")

            cache_dir = os.path.join(repo_root, ".reverse_forge_workspace", "native_cache")
            os.makedirs(cache_dir, exist_ok=True)
            fingerprint = cls.compute_source_fingerprint(repo_root)

            # Check pre-compiled bin library
            bin_so = os.path.join(rust_dir, "bin", f"libreverse_forge_core{ext}")

            # 1. Try Rust compilation (if Cargo is present and force_backend is not C_FALLBACK)
            if force_backend != BackendExecutionMode.C_FALLBACK and shutil.which("cargo") and os.path.exists(os.path.join(rust_dir, "Cargo.toml")):
                rust_target_so = os.path.join(rust_dir, "target", "release", f"libreverse_forge_core{ext}")
                try:
                    proc = subprocess.run(
                        ["cargo", "build", "--release"],
                        cwd=rust_dir,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    if proc.returncode == 0 and os.path.exists(rust_target_so):
                        lib = cls._bind_signatures(ctypes.CDLL(rust_target_so))
                        if cls._validate_abi(lib):
                            cls._lib = lib
                            cls._compiler_used = "rustc-cargo-release-lto"
                            cls._current_backend = BackendExecutionMode.RUST_NATIVE
                            # Atomic copy to cache
                            cached_rust_so = os.path.join(cache_dir, f"libreverse_forge_{fingerprint[:12]}{ext}")
                            tmp_rust = cached_rust_so + f".tmp_{os.getpid()}"
                            shutil.copy2(rust_target_so, tmp_rust)
                            os.replace(tmp_rust, cached_rust_so)
                            return cls._lib
                    else:
                        diag = f"Cargo build failed (code {proc.returncode}): {proc.stderr[:300]}"
                        cls._last_build_diagnostics.append(diag)
                        logger.warning(diag)
                except Exception as exc:
                    cls._last_build_diagnostics.append(f"Cargo exception: {exc}")

            # 2. Try C Fallback compilation
            if force_backend != BackendExecutionMode.RUST_NATIVE:
                c_src = os.path.join(rust_dir, "c_fallback_bridge.c")
                if os.path.exists(c_src):
                    cached_c_so = os.path.join(cache_dir, f"libc_fallback_{fingerprint[:12]}{ext}")
                    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
                    if cc:
                        try:
                            tmp_c_so = cached_c_so + f".tmp_{os.getpid()}"
                            cmd = [cc, "-O3", "-shared", "-fPIC", c_src, "-o", tmp_c_so, "-lm"]
                            c_proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False)
                            if c_proc.returncode == 0 and os.path.exists(tmp_c_so):
                                os.replace(tmp_c_so, cached_c_so)
                                lib = cls._bind_signatures(ctypes.CDLL(cached_c_so))
                                if cls._validate_abi(lib):
                                    cls._lib = lib
                                    cls._compiler_used = "native-c-abi-gcc-clang"
                                    cls._current_backend = BackendExecutionMode.C_FALLBACK
                                    return cls._lib
                            else:
                                if os.path.exists(tmp_c_so):
                                    os.remove(tmp_c_so)
                                cls._last_build_diagnostics.append(f"C fallback compilation failed: {c_proc.stderr[:300]}")
                        except Exception as c_exc:
                            cls._last_build_diagnostics.append(f"C compiler exception: {c_exc}")

            # 3. Try pre-compiled repo binary if present
            if os.path.exists(bin_so) and force_backend is None:
                try:
                    lib = cls._bind_signatures(ctypes.CDLL(bin_so))
                    if cls._validate_abi(lib):
                        cls._lib = lib
                        # Detect backend identity from symbol if available
                        if hasattr(lib, "rf_native_backend_identity"):
                            ident = lib.rf_native_backend_identity().decode("utf-8")
                            cls._current_backend = BackendExecutionMode.RUST_NATIVE if "RUST" in ident else BackendExecutionMode.C_FALLBACK
                        else:
                            cls._current_backend = BackendExecutionMode.C_FALLBACK
                        cls._compiler_used = "precompiled-native-binary"
                        return cls._lib
                except Exception as exc:
                    cls._last_build_diagnostics.append(f"Failed to load precompiled binary: {exc}")

            # 4. Pure Python reference mode
            cls._compiler_used = "pure-python-reference"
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

        return lib

    @classmethod
    def has_native_intent_classifier(cls) -> bool:
        """True only when the active backend is Rust and exports the classifier ABI."""
        return (
            cls._current_backend == BackendExecutionMode.RUST_NATIVE
            and cls._lib is not None
            and hasattr(cls._lib, "rf_rust_intent_classify")
        )

    @classmethod
    def native_classify_intent(cls, text: str) -> Optional[Dict[str, Any]]:
        """
        Run the optional Rust intent classifier without triggering compilation.

        Returns a validated {objective, confidence} mapping, or None when the
        capability is unavailable or its response is invalid.
        """
        if not isinstance(text, str) or not text:
            return None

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
            result = json.loads(payload)
            if not isinstance(result, dict):
                return None

            allowed_objectives = {
                "CONFIG_EXTRACTION",
                "CRASH_ROOT_CAUSE",
                "INPUT_VALIDATION",
                "DATA_FLOW_TRACING",
                "SUSPICIOUS_BEHAVIOR",
                "BINARY_DIFFING",
                "VULNERABILITY_RESEARCH",
                "ARCHITECTURE_MAPPING",
                "GENERAL_RECON",
            }
            objective = result.get("objective")
            confidence = result.get("confidence")

            if objective not in allowed_objectives:
                return None
       