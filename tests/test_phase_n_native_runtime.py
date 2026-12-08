import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from reverse_forge.native_rust_bridge import (
    BackendExecutionMode, NativeRustAccelerator,
    native_library_asset_filename,
)


class TestPhaseNNativeRuntime(unittest.TestCase):
    def test_asset_names_cover_supported_platforms(self):
        self.assertEqual(native_library_asset_filename("linux", "x86_64"), "libreverse_forge_core-linux-x86_64.so")
        self.assertEqual(native_library_asset_filename("win32", "AMD64"), "reverse_forge_core-windows-x86_64.dll")
        self.assertEqual(native_library_asset_filename("darwin", "arm64"), "libreverse_forge_core-macos-arm64.dylib")

    def test_explicit_path_is_first_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            configured = Path(td) / "custom-native.so"
            with mock.patch.dict(os.environ, {"REVERSE_FORGE_NATIVE_LIBRARY": str(configured)}):
                candidates = NativeRustAccelerator._native_library_candidates(td)
            self.assertEqual(candidates[0], configured)

    def test_installed_package_native_directory_precedes_source_tree(self):
        candidates = NativeRustAccelerator._native_library_candidates("/opt/reverse-forge")
        self.assertEqual(candidates[0], Path("/opt/reverse-forge/reverse_forge/native") / native_library_asset_filename())
        self.assertTrue(any("rust_core/target/release" in str(p) for p in candidates))

    def test_installed_native_asset_loads_without_cargo(self):
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "native.so"
            artifact.write_bytes(b"test placeholder")
            fake_lib = mock.MagicMock()
            fake_lib.rf_native_backend_identity.return_value = b"RUST_NATIVE"
            saved = (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                     NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used)
            try:
                with mock.patch.dict(os.environ, {"REVERSE_FORGE_NATIVE_LIBRARY": str(artifact)}):
                    with mock.patch("reverse_forge.native_rust_bridge.ctypes.CDLL", return_value=fake_lib):
                        with mock.patch.object(NativeRustAccelerator, "_bind_signatures", return_value=fake_lib):
                            with mock.patch.object(NativeRustAccelerator, "_validate_abi", return_value=True):
                                with mock.patch("reverse_forge.native_rust_bridge.shutil.which", side_effect=AssertionError("must not compile")):
                                    NativeRustAccelerator._lib = None
                                    NativeRustAccelerator._forced_backend = None
                                    result = NativeRustAccelerator.ensure_compiled()
                                    self.assertIs(result, fake_lib)
                                    self.assertEqual(NativeRustAccelerator._current_backend, BackendExecutionMode.RUST_NATIVE)
                                    self.assertEqual(NativeRustAccelerator._compiler_used, "prebuilt-rust-native")
            finally:
                (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                 NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used) = saved

    def test_forced_rust_rejects_c_fallback_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "c-fallback.so"
            artifact.write_bytes(b"test placeholder")
            fake_lib = mock.MagicMock()
            fake_lib.rf_native_backend_identity.return_value = b"C_FALLBACK"
            saved = (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                     NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used)
            try:
                with mock.patch.dict(os.environ, {"REVERSE_FORGE_NATIVE_LIBRARY": str(artifact)}):
                    with mock.patch("reverse_forge.native_rust_bridge.ctypes.CDLL", return_value=fake_lib):
                        with mock.patch.object(NativeRustAccelerator, "_bind_signatures", return_value=fake_lib):
                            with mock.patch.object(NativeRustAccelerator, "_validate_abi", return_value=True):
                                with mock.patch("reverse_forge.native_rust_bridge.shutil.which", return_value=None):
                                    NativeRustAccelerator._lib = None
                                    NativeRustAccelerator._forced_backend = None
                                    result = NativeRustAccelerator.ensure_compiled(force_backend=BackendExecutionMode.RUST_NATIVE)
                                    self.assertIsNone(result)
                                    self.assertEqual(NativeRustAccelerator._current_backend, BackendExecutionMode.PURE_PYTHON)
                                    self.assertTrue(any("Rejected C fallback" in item for item in NativeRustAccelerator.get_build_diagnostics()))
            finally:
                (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                 NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used) = saved

    def test_invalid_native_candidate_falls_back_to_python_without_compiling(self):
        with tempfile.TemporaryDirectory() as td:
            artifact = Path(td) / "invalid.so"
            artifact.write_bytes(b"not a library")
            saved = (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                     NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used)
            try:
                with mock.patch.dict(os.environ, {"REVERSE_FORGE_NATIVE_LIBRARY": str(artifact)}):
                    with mock.patch("reverse_forge.native_rust_bridge.ctypes.CDLL", side_effect=OSError("bad image")):
                        with mock.patch("reverse_forge.native_rust_bridge.shutil.which", return_value=None):
                            NativeRustAccelerator._lib = None
                            NativeRustAccelerator._forced_backend = None
                            result = NativeRustAccelerator.ensure_compiled()
                            self.assertIsNone(result)
                            self.assertEqual(NativeRustAccelerator._current_backend, BackendExecutionMode.PURE_PYTHON)
                            self.assertTrue(NativeRustAccelerator.get_build_diagnostics())
            finally:
                (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                 NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used) = saved

    def test_clean_wheel_install_without_native_asset_uses_python(self):
        import reverse_forge.native_rust_bridge as bridge
        with tempfile.TemporaryDirectory() as td:
            package = Path(td) / "reverse_forge"
            package.mkdir()
            fake_module = package / "native_rust_bridge.py"
            fake_module.write_text("# isolated installed-package layout")
            saved = (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                     NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used)
            try:
                with mock.patch.object(bridge, "__file__", str(fake_module)):
                    with mock.patch.dict(os.environ, {}, clear=True):
                        with mock.patch("reverse_forge.native_rust_bridge.shutil.which", return_value=None):
                            NativeRustAccelerator._lib = None
                            NativeRustAccelerator._forced_backend = None
                            result = NativeRustAccelerator.ensure_compiled()
                            self.assertIsNone(result)
                            self.assertEqual(NativeRustAccelerator._current_backend, BackendExecutionMode.PURE_PYTHON)
            finally:
                (NativeRustAccelerator._lib, NativeRustAccelerator._forced_backend,
                 NativeRustAccelerator._current_backend, NativeRustAccelerator._compiler_used) = saved

    def test_symlinked_explicit_asset_is_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target.so"
            target.write_bytes(b"native")
            link = root / "link.so"
            link.symlink_to(target)
            self.assertIsNone(NativeRustAccelerator._load_native_candidate(link))


if __name__ == "__main__":
    unittest.main()
