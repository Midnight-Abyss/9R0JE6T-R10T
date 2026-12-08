"""Load a native library and verify ABI vectors and runner platform."""
from __future__ import annotations
import argparse, ctypes, json, os, platform, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reverse_forge.native_rust_bridge import NativeRustAccelerator
SUPPORTED = {
    "linux-x86_64": ({"linux"}, {"x86_64", "amd64"}),
    "windows-x86_64": ({"win32"}, {"x86_64", "amd64"}),
    "macos-x86_64": ({"darwin"}, {"x86_64", "amd64"}),
    "macos-arm64": ({"darwin"}, {"arm64", "aarch64"}),
}
def verify(path: Path, expected_platform: str = "") -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Native artifact must be an existing regular non-symlink file")
    resolved = path.resolve(strict=True)
    if expected_platform:
        if expected_platform not in SUPPORTED:
            raise ValueError("Unsupported expected platform: " + expected_platform)
        systems, machines = SUPPORTED[expected_platform]
        if sys.platform not in systems or platform.machine().lower() not in machines:
            raise ValueError(f"Runner mismatch: expected {expected_platform}, got {sys.platform}/{platform.machine()}")
    dll_dir = os.add_dll_directory(str(resolved.parent)) if os.name == "nt" and hasattr(os, "add_dll_directory") else None
    try:
        lib = NativeRustAccelerator._bind_signatures(ctypes.CDLL(str(resolved)))
        if not NativeRustAccelerator._validate_abi(lib):
            raise ValueError("Native artifact failed required-symbol or ABI test-vector validation")
        identity_fn = getattr(lib, "rf_native_backend_identity", None)
        if identity_fn is None:
            raise ValueError("Native artifact does not export backend identity")
        raw = identity_fn()
        identity = raw.decode("utf-8", "replace") if raw else ""
        if identity != "RUST_NATIVE":
            raise ValueError(f"Expected RUST_NATIVE artifact identity, got {identity!r}")
    finally:
        if dll_dir is not None:
            dll_dir.close()
    return {"path": str(path), "size": path.stat().st_size, "identity": identity,
            "abi_valid": True, "platform": sys.platform, "machine": platform.machine()}
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--expected-platform", default="")
    args = parser.parse_args()
    print(json.dumps(verify(args.artifact, args.expected_platform), sort_keys=True))
