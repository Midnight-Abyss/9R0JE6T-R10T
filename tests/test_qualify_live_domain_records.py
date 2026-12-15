import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qualify_live_domain_records.py"
SPEC = importlib.util.spec_from_file_location("qualify_live_domain_records", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

@unittest.skipUnless(importlib.util.find_spec('pandas'), 'pandas optional dependency is not installed')
class LiveDomainEvidenceTests(unittest.TestCase):
    def test_analysis_revision_uses_actual_checkout_not_historical_constant(self):
        from unittest.mock import patch
        with patch.dict(MODULE.os.environ, {"GITHUB_SHA": "c" * 40}):
            self.assertEqual(MODULE.resolve_analysis_revision(), "c" * 40)
        self.assertEqual(MODULE.resolve_analysis_revision("d" * 40), "d" * 40)

    def test_canonical_payload_hash_is_order_independent(self):
        left = {"A": "1", "B": "2"}
        right = {"B": "2", "A": "1"}
        self.assertEqual(MODULE.sha256(MODULE.canonical_payload(left)), MODULE.sha256(MODULE.canonical_payload(right)))

    def test_independent_psrcat_state_machine_oracle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "psrcat.db"
            path.write_text(
                "@------------------------------\\n"
                "PSRJ J1234+5678\\nBINARY DD\\nA1 1.234\\nPB 0.123\\nECC 0.01\\n"
                "@------------------------------\\n"
                "PSRB B9999+99\\nBINARY ELL1\\nA1 2.5\\nPB 0.5\\n",
                encoding="latin-1",
            )
            expected = {"PSRJ": "J1234+5678", "BINARY": "DD", "A1": "1.234", "PB": "0.123", "ECC": "0.01"}
            self.assertEqual(MODULE.independent_psrcat_payload(path, "J1234+5678"), expected)
            self.assertIsNone(MODULE.independent_psrcat_payload(path, "J0000+0000"))

    def test_pandas_oracle_matches_zenodo_csv_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alloys.csv"
            path.write_text("A,B,C\n1,steel,Fe\n2,bronze,CuSn\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "alloys.csv",
                "payload": {"A": "1", "B": "steel", "C": "Fe"},
            }
            manifest = {"snapshots": {"alloys.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(len(checks), 1)
            self.assertEqual(checks[0]["oracle"], "pandas.read_csv")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_normalizes_blank_first_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alloys.csv"
            path.write_text(",A,B,C\nCo17Ce2-1090,1,steel,Fe\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "alloys.csv",
                "payload": {"": "Co17Ce2-1090", "A": "1", "B": "steel", "C": "Fe"},
            }
            manifest = {"snapshots": {"alloys.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_detects_row_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "alloys.csv"
            path.write_text("A,B,C\n1,steel,Fe\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "alloys.csv",
                "payload": {"A": "1", "B": "bronze", "C": "Fe"},
            }
            manifest = {"snapshots": {"alloys.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(checks[0]["outcome"], "disagree")

if __name__ == "__main__":
    unittest.main()
