import importlib.util
import io
import unittest
from pathlib import Path

import zstandard

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "reanalyze_assemblage_elf.py"
SPEC = importlib.util.spec_from_file_location("reanalyze_assemblage_elf", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

class AssemblageIndexTests(unittest.TestCase):
    def test_index_alias_fields_are_supported(self):
        row = {
            "github_url": "https://github.com/example/project",
            "repo_commit": "1234567890ab",
            "tar": "repos/example__project.tar",
            "dir": "example_project_1234567890ab-O2-llvm-Release",
        }
        self.assertEqual(MODULE.normalize_repo(MODULE.row_repo(row)), "https://github.com/example/project")
        self.assertEqual(MODULE.row_commit(row), "1234567890ab")
        self.assertEqual(MODULE.row_tar(row), "repos/example__project.tar")
        self.assertEqual(MODULE.row_build_dir(row), "example_project_1234567890ab-O2-llvm-Release")

    def test_tar_path_can_be_resolved_from_binary_path(self):
        row = {"path": "repos/example__project.tar/build/binaries/app.zst"}
        self.assertEqual(MODULE.row_tar(row), "repos/example__project.tar")

    def test_zstd_binary_decompression(self):
        payload = b"\x7fELF" + b"morrow-test" * 100
        compressed = zstandard.ZstdCompressor(level=3).compress(payload)
        self.assertEqual(MODULE.decompress_zstd(compressed), payload)

    def test_zstd_output_limit_is_enforced(self):
        payload = b"A" * 128
        compressed = zstandard.ZstdCompressor(level=1).compress(payload)
        original = MODULE.MAX_BINARY_BYTES
        try:
            MODULE.MAX_BINARY_BYTES = 64
            with self.assertRaisesRegex(ValueError, "decompressed_binary_exceeds_limit"):
                MODULE.decompress_zstd(compressed)
        finally:
            MODULE.MAX_BINARY_BYTES = original

if __name__ == "__main__":
    unittest.main()
