import json, tempfile, unittest
from pathlib import Path
from unittest import mock
from reverse_forge.release_integrity import verify_manifest, verify_attestations
from scripts.create_release_manifest import create_manifest
from scripts.verify_native_artifact import verify as verify_native_artifact
COMMIT = "0123456789abcdef0123456789abcdef01234567"
class TestPhaseOSupplyChain(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / "pyproject.toml").write_text('[project]\nname="reverse-forge"\nversion="26.0.0"\n', encoding="utf-8")
        self.dist = self.root / "dist"; self.dist.mkdir()
        (self.dist / "reverse_forge-26.0.0-py3-none-any.whl").write_bytes(b"wheel")
        (self.dist / "reverse_forge-26.0.0.tar.gz").write_bytes(b"sdist")
        (self.dist / "libreverse_forge_core-linux-x86_64.so").write_bytes(b"native")
        self.report = self.root / "report.json"
        self.report.write_text(json.dumps({"schema_version": 1, "release_gates": {"ready_for_release_candidate": True},
            "reproducibility": {"stable_corpus_digest": "a" * 64}}), encoding="utf-8")
        self.manifest = create_manifest(self.root, self.dist, self.report, tag="v26.0.0", commit=COMMIT,
            source_ref="refs/tags/v26.0.0",
            workflow_ref="Midnight-Abyss/9R0JE6T-R10T/.github/workflows/release_and_benchmark.yml@refs/tags/v26.0.0",
            workflow_sha=COMMIT)
        self.manifest_path = self.dist / "RELEASE-MANIFEST.json"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
    def tearDown(self): self.temp.cleanup()
    def test_hashes_sizes_commit_and_tag_verify(self):
        result = verify_manifest(self.manifest_path, self.dist, expected_commit=COMMIT,
            expected_version="26.0.0", expected_tag="v26.0.0")
        self.assertTrue(result["hashes_valid"]); self.assertEqual(len(result["verified_artifacts"]), 3)
        self.assertEqual(result["source_ref"], "refs/tags/v26.0.0")
    def test_new_abyssal_forge_manifest_identity_is_accepted(self):
        self.manifest["project"] = "abyssal-forge"
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")
        result = verify_manifest(self.manifest_path, self.dist)
        self.assertEqual(result["project"], "abyssal-forge")
        self.assertTrue(result["hashes_valid"])

    def test_tampered_artifact_is_rejected(self):
        (self.dist / "reverse_forge-26.0.0-py3-none-any.whl").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "mismatch"): verify_manifest(self.manifest_path, self.dist)
    def test_wrong_commit_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "source commit"):
            verify_manifest(self.manifest_path, self.dist, expected_commit="f" * 40)
    def test_wrong_version_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "version"):
            verify_manifest(self.manifest_path, self.dist, expected_version="26.0.1")
    def test_wrong_tag_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "tag"):
            verify_manifest(self.manifest_path, self.dist, expected_tag="v26.0.1")
    def test_path_traversal_is_rejected(self):
        self.manifest["artifacts"][0]["name"] = "../outside.whl"
        self.manifest_path.write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "plain filename"): verify_manifest(self.manifest_path, self.dist)
    def test_unlisted_release_artifact_is_rejected(self):
        (self.dist / "unexpected.dll").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "Unlisted release artifacts"):
            verify_manifest(self.manifest_path, self.dist)

    def test_duplicate_entry_is_rejected(self):
        self.manifest["artifacts"].append(dict(self.manifest["artifacts"][0]))
        self.manifest_path.write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "Duplicate"): verify_manifest(self.manifest_path, self.dist)
    def test_attestation_policy_is_mandatory(self):
        self.manifest["integrity"]["attestation_required"] = False
        self.manifest_path.write_text(json.dumps(self.manifest))
        with self.assertRaisesRegex(ValueError, "does not require"): verify_manifest(self.manifest_path, self.dist)
    def test_attestation_verifier_pins_repo_workflow_and_ref(self):
        with mock.patch("reverse_forge.release_integrity.shutil.which", return_value="/usr/bin/gh"):
            with mock.patch("reverse_forge.release_integrity.subprocess.run") as run:
                verify_attestations([self.manifest_path], repository="Midnight-Abyss/9R0JE6T-R10T",
                    signer_workflow="Midnight-Abyss/9R0JE6T-R10T/.github/workflows/release_and_benchmark.yml",
                    source_ref="refs/tags/v26.0.0", source_digest=COMMIT)
        command = run.call_args.args[0]
        self.assertIn("--repo", command); self.assertIn("--signer-workflow", command)
        self.assertIn("--source-ref", command); self.assertIn("--source-digest", command)
        self.assertIn(COMMIT, command); self.assertTrue(run.call_args.kwargs["check"])

    def test_native_verifier_rejects_wrong_runner_platform_before_loading(self):
        fake = self.root / "fake-native.bin"
        fake.write_bytes(b"not a library")
        with self.assertRaisesRegex(ValueError, "Runner mismatch"):
            verify_native_artifact(fake, "windows-x86_64")

    def test_missing_gh_fails_closed(self):
        with mock.patch("reverse_forge.release_integrity.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "GitHub CLI"):
                verify_attestations([self.manifest_path], repository="owner/repo",
                    signer_workflow="owner/repo/.github/workflows/release.yml")
if __name__ == "__main__": unittest.main()
