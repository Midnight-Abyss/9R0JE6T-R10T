import unittest
from reverse_forge.native_rust_bridge import native_library_filename

class TestNativeLibraryPlatformNames(unittest.TestCase):
    def test_linux_name(self):
        self.assertEqual(native_library_filename("linux"), "libreverse_forge_core.so")
    def test_macos_name(self):
        self.assertEqual(native_library_filename("darwin"), "libreverse_forge_core.dylib")
    def test_windows_name_uses_cargo_cdylib_convention(self):
        self.assertEqual(native_library_filename("win32"), "reverse_forge_core.dll")

if __name__ == "__main__":
    unittest.main()
