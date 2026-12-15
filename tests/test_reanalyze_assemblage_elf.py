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
    def test_analysis_revision_uses_actual_checkout(self):
        from unittest.mock import patch
        with patch.dict(MODULE.os.environ, {"GITHUB_SHA": "e" * 40}):
            self.assertEqual(MODULE.resolve_analysis_revision(), "e" * 40)
        self.assertEqual(MODULE.resolve_analysis_revision("f" * 40), "f" * 40)

    def test_pinned_dataset_index_sha256_is_enforced(self):
        import tempfile
        from pathlib import Path
        payload = b"pinned-index"
        expected = MODULE.EXPECTED_INDEX_SHA256
        try:
            MODULE.EXPECTED_INDEX_SHA256 = MODULE.sha256(payload)
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "index.jsonl"
                path.write_bytes(payload)
                self.assertEqual(MODULE.verify_index_snapshot(path), MODULE.sha256(payload))
                path.write_bytes(payload + b"tampered")
                with self.assertRaisesRegex(ValueError, "dataset_index_sha256_mismatch"):
                    MODULE.verify_index_snapshot(path)
        finally:
            MODULE.EXPECTED_INDEX_SHA256 = expected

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
