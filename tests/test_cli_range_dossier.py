import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

from reverse_forge import cli


class TestRangeBackedCliDossier(unittest.TestCase):
    def test_verified_snapshot_reads_exact_ranges_and_enforces_bounds(self):
        payload = (b"firmware telemetry https://example.invalid/api\x00" * 128)
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(payload)
            path = target.name
        try:
            with cli._open_verified_cli_snapshot(path, chunk_bytes=37) as (
                size, digest, read_range, prefix,
            ):
                self.assertEqual(size, len(payload))
                self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
                self.assertEqual(prefix, payload[:64])
                self.assertEqual(read_range(31, 97), payload[31:128])
                with self.assertRaisesRegex(ValueError, "out_of_bounds"):
                    read_range(len(payload) - 1, 2)
                with self.assertRaisesRegex(ValueError, "out_of_bounds"):
                    read_range(True, 1)
        finally:
            os.unlink(path)

    def test_dossier_cli_uses_bounded_range_contract_not_whole_file_read(self):
        payload = (
            b"raw firmware telemetry https://telemetry.example.invalid/collect "
            b"HKLM\\Software\\Morrow\\Run\x00"
        ) * 32
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(payload)
            path = target.name
        captured = {}
        try:
            with (
                mock.patch.object(sys, "argv", [
                    "morrow", "dossier", "--input", path,
                    "--max-string-bytes", "256",
                    "--max-strings-per-category", "10",
                ]),
                mock.patch.object(cli, "_read_cli_input", side_effect=AssertionError("whole-file read used")),
                mock.patch.object(cli, "_write_or_print", side_effect=lambda result, *_args: captured.update(result)),
            ):
                cli.main()
            dossier = captured
            self.assertEqual(dossier["dossier_kind"], "bounded_range_evidence")
            self.assertEqual(dossier["size_bytes"], len(payload))
            self.assertEqual(dossier["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(dossier["coverage"]["string_scan_bytes"], 256)
            self.assertTrue(dossier["coverage"]["string_scan_truncated"])
            self.assertFalse(dossier["coverage"]["specialist_engines_executed"])
            self.assertIn("telemetry", " ".join(dossier["categorized_strings"]["general"] + dossier["categorized_strings"]["urls"]))
        finally:
            os.unlink(path)

    def test_snapshot_rejects_input_over_configured_limit(self):
        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"0123456789")
            path = target.name
        try:
            with self.assertRaises(SystemExit):
                with cli._open_verified_cli_snapshot(path, max_bytes=9):
                    self.fail("snapshot should not be created over limit")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
