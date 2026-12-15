import importlib.util
import io
import tarfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "reanalyze_seed_corpus.py"
SPEC = importlib.util.spec_from_file_location("reanalyze_seed_corpus", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

class ReanalysisExtractionTests(unittest.TestCase):
    def test_analysis_revision_uses_actual_checkout(self):
        from unittest.mock import patch
        with patch.dict(MODULE.os.environ, {"GITHUB_SHA": "a" * 40}):
            self.assertEqual(MODULE.resolve_analysis_revision(), "a" * 40)
        self.assertEqual(MODULE.resolve_analysis_revision("b" * 40), "b" * 40)

    def test_zip_member_is_extracted_without_filesystem_unpack(self):
        payload = b"MZ\x90\x00test-pe"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("release/bin/app.exe", payload)
        self.assertEqual(MODULE.extract_member(buffer.getvalue(), "release/bin/app.exe", "release.zip"), payload)

    def test_nupkg_member_is_extracted(self):
        payload = b"BSJB\x01\x00metadata"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("lib/netstandard2.0/App.dll", payload)
        self.assertEqual(MODULE.extract_member(buffer.getvalue(), "lib/netstandard2.0/App.dll", "app.nupkg"), payload)

    def test_tar_member_is_extracted(self):
        payload = b"\xcf\xfa\xed\xfeMachO"
        buffer = io.BytesIO()
        info = tarfile.TarInfo("release/bin/app")
        info.size = len(payload)
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            archive.addfile(info, io.BytesIO(payload))
        self.assertEqual(MODULE.extract_member(buffer.getvalue(), "release/bin/app", "release.tar.gz"), payload)

    def test_oversized_member_is_rejected(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("large.bin", b"0123456789")
        original = MODULE.MAX_MEMBER_BYTES
        try:
            MODULE.MAX_MEMBER_BYTES = 5
            with self.assertRaisesRegex(ValueError, "member_exceeds_limit"):
                MODULE.extract_member(buffer.getvalue(), "large.bin", "large.zip")
        finally:
            MODULE.MAX_MEMBER_BYTES = original

    def test_direct_artifact_size_is_bounded(self):
        original = MODULE.MAX_MEMBER_BYTES
        try:
            MODULE.MAX_MEMBER_BYTES = 4
            with self.assertRaisesRegex(ValueError, "direct_artifact_exceeds_limit"):
                MODULE.extract_member(b"12345", None)
        finally:
            MODULE.MAX_MEMBER_BYTES = original

if __name__ == "__main__":
    unittest.main()
