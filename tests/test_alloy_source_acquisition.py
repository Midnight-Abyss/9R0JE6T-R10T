import hashlib
import io
import json
import unittest
import zipfile

import reverse_forge.live_domain_data as MODULE


class AlloySourceSelectionTests(unittest.TestCase):
    def test_binary_metal_pair_parser_rejects_nonmetal_compounds(self):
        self.assertEqual(MODULE.parse_binary_metal_pair("Co17Ce2"), ("Ce", "Co"))
        self.assertEqual(MODULE.parse_binary_metal_pair("Al3Ni"), ("Al", "Ni"))
        self.assertIsNone(MODULE.parse_binary_metal_pair("Fe2O3"))
        self.assertIsNone(MODULE.parse_binary_metal_pair("SiO2"))
        self.assertIsNone(MODULE.parse_binary_metal_pair("AlNiO"))

    def test_structure_fingerprint_is_deterministic_and_rejects_nonfinite_values(self):
        structure = {"lattice": [[1,0,0],[0,1,0],[0,0,1]], "sites": [{"element": "Fe", "xyz": [0,0,0]}]}
        self.assertEqual(MODULE._source_structure_fingerprint(structure), MODULE._source_structure_fingerprint(dict(reversed(list(structure.items())))))
        self.assertIsNone(MODULE._source_structure_fingerprint({"invalid": float("nan")}))

    def test_oqmd_query_requests_structure_and_provider_duplicate_fields(self):
        self.assertIn("duplicate_entry_id", MODULE.OQMD_QUERY_URL)
        self.assertIn("natoms", MODULE.OQMD_QUERY_URL)
        self.assertIn("/optimade/structures/{entry_id}", MODULE.OQMD_STRUCTURE_URL_TEMPLATE)


    def test_oqmd_optimade_structure_payload_preserves_geometry(self):
        document = {"data": {"type": "structures", "id": "123", "attributes": {
            "lattice_vectors": [[3,0,0],[0,3,0],[0,0,3]],
            "cartesian_site_positions": [[0,0,0],[1.5,1.5,1.5]],
            "species": [{"name": "Fe", "chemical_symbols": ["Fe"], "concentration": [1.0]},
                        {"name": "Ni", "chemical_symbols": ["Ni"], "concentration": [1.0]}],
            "species_at_sites": ["Fe", "Ni"],
        }}}
        payload = MODULE.oqmd_optimade_structure_payload(document)
        self.assertEqual(payload["structure_representation"]["source_format"], "oqmd_optimade_v1")
        self.assertEqual(len(payload["structure_representation_sha256"]), 64)
        self.assertIsNone(MODULE.oqmd_optimade_structure_payload({"data": {"attributes": {}}}))

    def test_jarvis_payload_requires_stable_metallic_binary(self):
        row = {
            "jid": "JVASP-1", "formula": "AlNi",
            "atoms": {"elements": ["Al", "Ni", "Al"], "lattice_mat": [[3,0,0],[0,3,0],[0,0,3]], "coords": [[0,0,0],[0.5,0.5,0.5],[0.25,0.25,0.25]]},
            "ehull": 0.02, "formation_energy_peratom": -0.31,
            "optb88vdw_bandgap": 0.0, "spg": 221,
        }
        payload = MODULE.jarvis_binary_payload(row)
        self.assertEqual(payload["element_pair"], "Al-Ni")
        self.assertEqual(payload["ehull_eV_per_atom"], 0.02)
        self.assertEqual(payload["spacegroup"], "221")
        self.assertEqual(payload["structure_fingerprint_kind"], "exact_source_representation_not_symmetry_normalized")
        self.assertEqual(len(payload["structure_representation_sha256"]), 64)
        self.assertIsNone(MODULE.jarvis_binary_payload({**row, "ehull": 0.5}))
        self.assertIsNone(MODULE.jarvis_binary_payload({**row, "atoms": {"elements": ["Fe", "O"]}}))

    def test_oqmd_payload_requires_stable_metallic_binary(self):
        row = {
            "entry_id": 123, "name": "FeNi", "ntypes": 2, "stability": 0.01,
            "delta_e": -0.2, "band_gap": 0.0, "spacegroup": 225,
            "composition_generic": "AB", "unit_cell": [[3,0,0],[0,3,0],[0,0,3]],
            "sites": [{"element": "Fe", "abc": [0,0,0]}, {"element": "Ni", "abc": [0.5,0.5,0.5]}],
            "duplicate_entry_id": 122,
        }
        payload = MODULE.oqmd_binary_payload(row)
        self.assertEqual(payload["source_record_id"], "123")
        self.assertEqual(payload["element_pair"], "Fe-Ni")
        self.assertEqual(payload["provider_duplicate_entry_id"], "122")
        self.assertIsNone(MODULE.oqmd_binary_payload({**row, "stability": 0.5}))
        self.assertIsNone(MODULE.oqmd_binary_payload({**row, "name": "FeO"}))


class AlloySourceAcquisitionTests(unittest.TestCase):
    def _jarvis_archive(self, rows):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("jdft_3d.json", json.dumps(rows))
        return buffer.getvalue()

    def _jarvis_rows(self):
        pairs = [
            ("Al", "Ni"), ("Fe", "Co"), ("Cu", "Zn"), ("Ti", "Mg"),
            ("Cr", "Mn"), ("Mo", "W"), ("Ag", "Au"), ("Pt", "Pd"),
            ("Nb", "Ta"), ("V", "Sc"), ("Zr", "Hf"), ("Ru", "Rh"),
            ("Os", "Ir"),
        ]
        return [
            {
                "jid": f"JVASP-{index}", "formula": "".join(pair),
                "atoms": {"elements": [pair[0], pair[1], pair[0]], "lattice_mat": [[3,0,0],[0,3,0],[0,0,3]], "coords": [[0,0,0],[0.5,0.5,0.5],[0.25,0.25,0.25]]},
                "ehull": 0.01 + index / 1000,
                "formation_energy_peratom": -0.2,
                "optb88vdw_bandgap": 0.0, "spg": 225,
            }
            for index, pair in enumerate(pairs, start=1)
        ]

    def test_collect_jarvis_pins_archive_and_excludes_existing_pairs(self):
        payload = self._jarvis_archive(self._jarvis_rows())
        old_size, old_md5 = MODULE.JARVIS_FIGSHARE_BYTES, MODULE.JARVIS_FIGSHARE_MD5
        try:
            MODULE.JARVIS_FIGSHARE_BYTES = len(payload)
            MODULE.JARVIS_FIGSHARE_MD5 = hashlib.md5(payload).hexdigest()
            snapshots, added = {}, []

            def fake_fetch(url, filename, **kwargs):
                snapshots[filename] = {"url": url, "sha256": hashlib.sha256(payload).hexdigest()}
                return payload

            pairs = MODULE.collect_jarvis_binary_records(
                fake_fetch, lambda *args, **kwargs: added.append((args, kwargs)),
                snapshots, {"Al", "Ni"},
            )
            self.assertEqual(len(added), 10)
            self.assertFalse(any(set(pair).intersection({"Al", "Ni"}) for pair in pairs))
            self.assertEqual(len(pairs), 10)
            self.assertEqual(len(set(element for pair in pairs for element in pair)), 20)
            self.assertTrue(all(item[1]["source_family_id"] == "jarvis_dft_3d:figshare:6815699:v10" for item in added))
            self.assertTrue(all(item[0][6]["structure_representation_sha256"] for item in added))
        finally:
            MODULE.JARVIS_FIGSHARE_BYTES, MODULE.JARVIS_FIGSHARE_MD5 = old_size, old_md5

    def test_jarvis_snapshot_md5_mismatch_fails_closed(self):
        payload = self._jarvis_archive(self._jarvis_rows())
        old_size, old_md5 = MODULE.JARVIS_FIGSHARE_BYTES, MODULE.JARVIS_FIGSHARE_MD5
        try:
            MODULE.JARVIS_FIGSHARE_BYTES = len(payload)
            MODULE.JARVIS_FIGSHARE_MD5 = "0" * 32
            with self.assertRaisesRegex(ValueError, "jarvis_figshare_v10_snapshot_integrity_mismatch"):
                MODULE.collect_jarvis_binary_records(lambda *args, **kwargs: payload, lambda *args, **kwargs: None, {}, set())
        finally:
            MODULE.JARVIS_FIGSHARE_BYTES, MODULE.JARVIS_FIGSHARE_MD5 = old_size, old_md5

    def test_collect_oqmd_pins_response_and_uses_distinct_pairs(self):
        rows = []
        for index, pair in enumerate([
            ("Al", "Ni"), ("Fe", "Co"), ("Cu", "Zn"), ("Ti", "Mg"),
            ("Cr", "Mn"), ("Mo", "W"), ("Ag", "Au"), ("Pt", "Pd"),
            ("Nb", "Ta"), ("V", "Sc"), ("Zr", "Hf"), ("Ru", "Rh"),
            ("Os", "Ir"),
        ], start=1):
            rows.append({
                "entry_id": index, "name": "".join(pair), "ntypes": 2,
                "stability": 0.01, "delta_e": -0.2, "band_gap": 0.0,
                "spacegroup": 225, "composition_generic": "AB",
                "unit_cell": [[3,0,0],[0,3,0],[0,0,3]],
                "sites": [{"element": pair[0], "abc": [0,0,0]}, {"element": pair[1], "abc": [0.5,0.5,0.5]}],
                "duplicate_entry_id": index,
            })
        payload = json.dumps({"data": rows}).encode()
        snapshots, added = {}, []

        def fake_fetch(url, filename, **kwargs):
            if filename == "oqmd_binary_metallic.json":
                raw = payload
            else:
                entry_id = int(filename.removeprefix("oqmd_structure_").removesuffix(".json"))
                raw = json.dumps({"data": {"type": "structures", "id": str(entry_id), "attributes": {
                    "lattice_vectors": [[3,0,0],[0,3,0],[0,0,3]],
                    "cartesian_site_positions": [[0,0,0],[1.5,1.5,1.5]],
                    "species": [{"name": "Fe", "chemical_symbols": ["Fe"], "concentration": [1.0]},
                                {"name": "Ni", "chemical_symbols": ["Ni"], "concentration": [1.0]}],
                    "species_at_sites": ["Fe", "Ni"],
                }}}).encode()
            snapshots[filename] = {"url": url, "sha256": hashlib.sha256(raw).hexdigest()}
            return raw

        pairs = MODULE.collect_oqmd_binary_records(
            fake_fetch, lambda *args, **kwargs: added.append((args, kwargs)),
            snapshots, {"Al", "Ni"},
        )
        self.assertEqual(len(added), 10)
        self.assertFalse(any(set(pair).intersection({"Al", "Ni"}) for pair in pairs))
        self.assertEqual(len(set(element for pair in pairs for element in pair)), 20)
        self.assertTrue(all(item[1]["source_family_id"] == "oqmd:rest-api:2026" for item in added))
        self.assertTrue(all(item[1]["source_revision_or_release"].startswith("api-snapshot-sha256:") for item in added))
        self.assertTrue(all(item[0][6]["structure_representation_sha256"] for item in added))
        self.assertTrue(all(item[0][6]["structure_snapshot_sha256"] for item in added))


if __name__ == "__main__":
    unittest.main()
