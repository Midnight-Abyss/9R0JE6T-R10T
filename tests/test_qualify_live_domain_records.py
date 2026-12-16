import importlib.util
import tempfile
import unittest
import zipfile
import json
from pathlib import Path

from reverse_forge.live_domain_data import collect_gaia_records, jarvis_binary_payload, oqmd_binary_payload, oqmd_optimade_structure_payload, parse_vizier_tsv

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qualify_live_domain_records.py"
SPEC = importlib.util.spec_from_file_location("qualify_live_domain_records", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

class GaiaAcquisitionHelperTests(unittest.TestCase):
    def test_collects_ten_records_with_snapshot_provenance(self):
        rows = ["Source\tNSSmodel"] + [f"{1000000000000000000 + index}\tSB1" for index in range(10)]
        payload = ("\n".join(rows) + "\n").encode()
        snapshots = {}
        added = []

        def fake_fetch(url, filename, **kwargs):
            self.assertEqual(filename, "gaia_dr3_sb1.tsv")
            self.assertEqual(kwargs["alternate_urls"], ("https://mirror.example/gaia",))
            snapshots[filename] = {"url": url, "sha256": "a" * 64}
            return payload

        summary = collect_gaia_records(
            fake_fetch,
            lambda *args: added.append(args),
            snapshots,
            "https://vizier.example/gaia",
            ("https://mirror.example/gaia",),
        )
        self.assertEqual(summary["records_added"], 10)
        self.assertEqual(summary["snapshot_name"], "gaia_dr3_sb1.tsv")
        self.assertEqual(len(added), 10)
        self.assertEqual(added[0][0], "binary_stars")
        self.assertEqual(added[0][3], "https://vizier.example/gaia")

    def test_rejects_fewer_than_ten_rows(self):
        payload = b"Source\tNSSmodel\n1234567890123456789\tSB1\n"
        snapshots = {"gaia_dr3_sb1.tsv": {"url": "https://vizier.example/gaia"}}
        with self.assertRaisesRegex(ValueError, "gaia_source_insufficient_rows:1"):
            collect_gaia_records(
                lambda *args, **kwargs: payload,
                lambda *args: None,
                snapshots,
                "https://vizier.example/gaia",
                (),
            )


class VizieRParsingTests(unittest.TestCase):
    def test_parses_header_data_and_skips_units_and_separator_rows(self):
        payload = """#Table I/357/tbosb1
Source\tNSSmodel\tConfPersp
-----\t--------\t---------
\t\t
1234567890123456789\tSB1\t0.99
9876543210987654321\tSB1\t0.98
"""
        header, rows = parse_vizier_tsv(payload)
        self.assertEqual(header, ["Source", "NSSmodel", "ConfPersp"])
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["Source"], "1234567890123456789")

    def test_empty_or_error_response_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "vizier_expected_header_not_found"):
            parse_vizier_tsv("# no table selected\nERROR: unknown table\n")

    def test_header_without_data_rows_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "vizier_header_found_but_no_data_rows"):
            parse_vizier_tsv("Source\tNSSmodel\n-----\t--------\n")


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
                "@------------------------------\n"
                "PSRJ J1234+5678\nBINARY DD\nA1 1.234\nPB 0.123\nECC 0.01\n"
                "@------------------------------\n"
                "PSRB B9999+99\nBINARY ELL1\nA1 2.5\nPB 0.5\n",
                encoding="latin-1",
            )
            expected = {"PSRJ": "J1234+5678", "BINARY": "DD", "A1": "1.234", "PB": "0.123", "ECC": "0.01"}
            self.assertEqual(MODULE.independent_psrcat_payload(path, "J1234+5678"), expected)
            self.assertIsNone(MODULE.independent_psrcat_payload(path, "J0000+0000"))

    def test_pandas_oracle_normalizes_padded_gaia_source_ids(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "gaia.tsv"
            path.write_text(
                "# VizieR catalogue\n"
                "Source\tNSSmodel\tPer\n"
                " 1234567890123456789\tSB1\t1.25\n",
                encoding="utf-8",
            )
            manifest = {"snapshots": {"gaia.tsv": {"path": str(path)}}}
            record = {
                "domain": "binary_stars",
                "source_snapshot": "gaia.tsv",
                "record_id": "1234567890123456789",
            }
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00Z")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_matches_jarvis_binary_record(self):
        row = {
            "jid": "JVASP-1", "formula": "AlNi",
            "atoms": {"elements": ["Al", "Ni", "Al"], "lattice_mat": [[3,0,0],[0,3,0],[0,0,3]], "coords": [[0,0,0],[0.5,0.5,0.5],[0.25,0.25,0.25]]},
            "ehull": 0.02, "formation_energy_peratom": -0.31,
            "optb88vdw_bandgap": 0.0, "spg": 221,
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "jarvis.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("jdft_3d.json", json.dumps([row]))
            record = {
                "domain": "binary_alloys",
                "record_id": "jarvis-JVASP-1",
                "source_snapshot": "jarvis_dft_3d_v10.zip",
                "payload": jarvis_binary_payload(row),
            }
            manifest = {"snapshots": {"jarvis_dft_3d_v10.zip": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00Z")
            self.assertEqual(checks[0]["outcome"], "agree")
            self.assertTrue(record["payload"]["structure_representation_sha256"])

    def test_pandas_oracle_matches_oqmd_binary_record(self):
        row = {
            "entry_id": 123, "name": "FeNi", "ntypes": 2,
            "stability": 0.01, "delta_e": -0.2, "band_gap": 0.0,
            "spacegroup": 225, "composition_generic": "AB",
            "duplicate_entry_id": 122,
        }
        structure_document = {"data": {"type": "structures", "id": "123", "attributes": {
            "lattice_vectors": [[3,0,0],[0,3,0],[0,0,3]],
            "cartesian_site_positions": [[0,0,0],[1.5,1.5,1.5]],
            "species": [{"name": "Fe", "chemical_symbols": ["Fe"], "concentration": [1.0]},
                        {"name": "Ni", "chemical_symbols": ["Ni"], "concentration": [1.0]}],
            "species_at_sites": ["Fe", "Ni"],
        }}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "oqmd.json"
            path.write_text(json.dumps({"data": [row]}), encoding="utf-8")
            structure_path = Path(directory) / "oqmd_structure_123.json"
            structure_raw = json.dumps(structure_document).encode("utf-8")
            structure_path.write_bytes(structure_raw)
            structure_snapshot = "oqmd_structure_123.json"
            payload = oqmd_binary_payload(row)
            payload.update(oqmd_optimade_structure_payload(structure_document))
            payload["structure_snapshot"] = structure_snapshot
            payload["structure_snapshot_sha256"] = MODULE.sha256(structure_raw)
            record = {
                "domain": "binary_alloys",
                "record_id": "oqmd-123",
                "source_snapshot": "oqmd_binary_metallic.json",
                "payload": payload,
            }
            manifest = {"snapshots": {
                "oqmd_binary_metallic.json": {"path": str(path)},
                structure_snapshot: {"path": str(structure_path), "sha256": MODULE.sha256(structure_raw)},
            }}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00Z")
            self.assertEqual(checks[0]["outcome"], "agree")
            self.assertTrue(record["payload"]["structure_representation_sha256"])
            self.assertEqual(record["payload"]["provider_duplicate_entry_id"], "122")

    def test_pandas_oracle_matches_zenodo_csv_record(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zenodo_7540840_binary_alloy.csv"
            path.write_text("A,B,C\n1,steel,Fe\n2,bronze,CuSn\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "zenodo_7540840_binary_alloy.csv",
                "payload": {"A": "1", "B": "steel", "C": "Fe"},
            }
            manifest = {"snapshots": {"zenodo_7540840_binary_alloy.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(len(checks), 1)
            self.assertEqual(checks[0]["oracle"], "pandas.read_csv")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_normalizes_blank_first_header(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zenodo_7540840_binary_alloy.csv"
            path.write_text(",A,B,C\nCo17Ce2-1090,1,steel,Fe\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "zenodo_7540840_binary_alloy.csv",
                "payload": {"": "Co17Ce2-1090", "A": "1", "B": "steel", "C": "Fe"},
            }
            manifest = {"snapshots": {"zenodo_7540840_binary_alloy.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_dispatches_csv_by_format_not_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "renamed_materials_snapshot.csv"
            path.write_text("A,B,C\n1,steel,Fe\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "jarvis-export-row-0001",
                "source_snapshot": "renamed_materials_snapshot.csv",
                "payload": {"A": "1", "B": "steel", "C": "Fe"},
            }
            manifest = {"snapshots": {"renamed_materials_snapshot.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(checks[0]["oracle"], "pandas.read_csv")
            self.assertEqual(checks[0]["outcome"], "agree")

    def test_pandas_oracle_detects_row_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zenodo_7540840_binary_alloy.csv"
            path.write_text("A,B,C\n1,steel,Fe\n", encoding="utf-8")
            record = {
                "domain": "binary_alloys",
                "record_id": "zenodo-7540840-row-0001",
                "source_snapshot": "zenodo_7540840_binary_alloy.csv",
                "payload": {"A": "1", "B": "bronze", "C": "Fe"},
            }
            manifest = {"snapshots": {"zenodo_7540840_binary_alloy.csv": {"path": str(path)}}}
            checks = MODULE.oracle_checks_for(record, manifest, "2026-12-16T00:00:00+00:00")
            self.assertEqual(checks[0]["outcome"], "disagree")

if __name__ == "__main__":
    unittest.main()
