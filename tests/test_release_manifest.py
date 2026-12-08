import json
import tempfile
import unittest
from pathlib import Path

from scripts.create_release_manifest import create_manifest


class TestReleaseManifest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "pyproject.toml").write_text(
            '[project]\nname="reverse-forge"\nversion="26.0.0"\n',
            encoding="utf-8",
        )
        self.dist = self.root / "dist"
        self.dist.mkdir()
        (self.dist / "reverse_forge-26.0.0-py3-none-any.whl").write_bytes(b"wheel")
        (self.dist / "reverse_forge-26.0.0.tar.gz").write_bytes(b"sdist")
        (self.dist / "libreverse_forge_core-linux-x86_64.so").write_bytes(b"native")
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({
            "schema_version": 1,
            "release_gates": {"ready_for_release_candidate": True},
            "reproducibility": {"stable_corpus_digest": "a" * 64},
        }), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_manifest_records_hashes_and_source_commit(self):
        manifest = create_manifest(
            self.root, self.dist, self.report,
            commit="0123456789abcdef0123456789abcdef01234567",
        )
        self.assertEqual(manifest["version"], "26.0.0")
        self.assertEqual(manifest["source_commit"], "0123456789abcdef0123456789abcdef01234567")
        self.assertEqual(len(manifest["artifacts"]), 3)
        self.assertIn("libreverse_forge_core-linux-x86_64.so", {
            item["name"] for item in manifest["artifacts"]
        })
        self.assertTrue(all(len(item["sha256"]) == 64 for item in manifest["artifacts"]))
        self.assertTrue(manifest["integrity"]["attestation_required"])
        self.assertEqual(manifest["integrity"]["predicate_type"], "https://slsa.dev/provenance/v1")

    def test_manifest_includes_windows_and_macos_native_assets(self):
        (self.dist / "reverse_forge_core-windows-x86_64.dll").write_bytes(b"windows")
        (self.dist / "libreverse_forge_core-macos-arm64.dylib").write_bytes(b"macos")
        manifest = create_manifest(
            self.root, self.dist, self.report,
            commit="0123456789abcdef0123456789abcdef01234567",
        )
        names = {item["name"] for item in manifest["artifacts"]}
        self.assertIn("reverse_forge_core-windows-x86_64.dll", names)
        self.assertIn("libreverse_forge_core-macos-arm64.dylib", names)

    def test_manifest_uses_new_distribution_identity(self):
        project_file = self.root / "pyproject.toml"
        project_file.write_text(
            "[project]" + chr(10) + 'name="abyssal-forge"' + chr(10)
            + 'version="26.0.0"' + chr(10),
            encoding="utf-8",
        )
        manifest = create_manifest(
            self.root, self.dist, self.report,
            commit="0123456789abcdef0123456789abcdef01234567",
        )
        self.assertEqual(manifest["project"], "abyssal-forge")

    def test_matching_tag_is_accepted(self):
        manifest = create_manifest(
            self.root, self.dist, self.report, tag="v26.0.0",
            commit="0123456789abcdef0123456789abcdef01234567",
        )
        self.assertEqual(manifest["version"], "26.0.0")

    def test_tag_must_match_project_version(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            create_manifest(self.root, self.dist, self.report, tag="v26.0.1")

    def test_failed_release_gate_blocks_manifest(self):
        data = json.loads(self.report.read_text())
        data["release_gates"]["ready_for_release_candidate"] = False
        self.report.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "does not pass"):
            create_manifest(self.root, self.dist, self.report)

    def test_missing_wheel_or_sdist_blocks_manifest(self):
        (self.dist / "reverse_forge-26.0.0.tar.gz").unlink()
        with self.assertRaisesRegex(ValueError, "wheel and one"):
            create_manifest(self.root, self.dist, self.report)


if __name__ == "__main__":
    unittest.main()
