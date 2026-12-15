import hashlib
import importlib.util
import struct
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "reanalyze_xex_corpus.py"
SPEC = importlib.util.spec_from_file_location("reanalyze_xex_corpus", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def make_xex():
    data = bytearray(512)
    data[:4] = b"XEX2"
    struct.pack_into(">5I", data, 4, 1, 256, 0, 128, 2)
    struct.pack_into(">II", data, 24, 0x00010100, 0x82000000)
    struct.pack_into(">II", data, 32, 0x00010201, 0x82000000)
    struct.pack_into(">II", data, 128, 32, 0x10000)
    return bytes(data)


class XEXReanalysisTests(unittest.TestCase):
    def test_analysis_revision_uses_actual_checkout_not_manifest_snapshot(self):
        with patch.dict(MODULE.os.environ, {"GITHUB_SHA": "a" * 40}):
            self.assertEqual(MODULE.resolve_analysis_revision(), "a" * 40)
        self.assertEqual(MODULE.resolve_analysis_revision("b" * 40), "b" * 40)

    def test_non_https_source_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non_https_download_url_rejected"):
            MODULE.download_sample("http://example.invalid/sample.xex")

    def test_static_reanalysis_checks_sha256_size_and_upstream_sha1(self):
        raw = make_xex()
        sha1 = hashlib.sha1(raw).hexdigest()
        evidence = {
            "evidence_id": "xex-test",
            "sha256": hashlib.sha256(raw).hexdigest(),
            "artifact": {"download_url": "https://example.invalid/sample.xex", "size_bytes": len(raw)},
            "source": {"revision_or_release": "ac0476dff778304e143ab706b1d5d0b30d2cdf58"},
            "oracle_checks": [{"details": f"SHA-1 {sha1} matches upstream README"}],
        }
        with patch.object(MODULE, "download_sample", return_value=raw):
            result = MODULE.analyze_one(evidence, "e6a7ed187b13ec8b007bf713b6db50d06f40cd48")
        self.assertEqual(result["analysis"]["format"], "Xbox 360 XEX2")
        self.assertEqual(result["analysis"]["optional_header_count"], 2)
        self.assertFalse(result["analysis"]["execution_performed"])
        self.assertEqual(result["oracle_checks"][0]["outcome"], "agree")

if __name__ == "__main__":
    unittest.main()
