import hashlib
import io
import json
import os
import tempfile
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
        self.assertIn("unit_cell", MODULE.OQMD_QUERY_URL)
        self.assertIn("sites", MODULE.OQMD_QUERY_URL)


    def test_jarvis_payload_requires_stable_metallic_binary(self):
        row = {
            "jid": "JVASP-1", "formula": "AlNi",
            "atoms": {"elements": ["Al", "Ni", "Al"], "lattice_mat": [[3,0,0],[0,3,0],[0,0,3]], "coords": [[0,0,0],[0.5,0.5,0.5],[0.25,0.25,0.25]], "cartesian": True},
            "ehull": 0.02, "formation_energy_peratom": -0.31,
            "optb88vdw_bandgap": 0.0, "spg": 221,
        }
        payload = MODULE.jarvis_binary_payload(row)
        self.assertEqual(payload["element_pair"], "Al-Ni")
        self.assertEqual(payload["ehull_eV_per_atom"], 0.02)
        self.assertEqual(payload["spacegroup"], "221")
        self.assertEqual(payload["structure_fingerprint_kind"], "exact_source_representation_not_symmetry_normalized")
        self.assertEqual(len(payload["structure_representation_sha256"]), 64)
        self.assertTrue(payload["structure_representation"]["coordinates_are_cartesian"])
        self.assertIsNone(MODULE.jarvis_binary_payload({**row, "ehull": 0.5}))
        self.assertIsNone(MODULE.jarvis_binary_payload({**row, "atoms": {"elements": ["Fe", "O"]}}))

    def test_oqmd_payload_requires_stable_metallic_binary(self):
        row = {
            "entry_id": 123, "name": "FeNi", "ntypes": 2, "stability": 0.01,
            "delta_e": -0.2, "band_gap": 0.0, "spacegroup": 225,
            "composition_generic": "AB", "duplicate_entry_id": 122,
            "unit_cell": [[3,0,0],[0,3,0],[0,0,3]],
            "sites": ["Fe @ 0 0 0", "Ni @ 0.5 0.5 0.5"],
        }
        payload = MODULE.oqmd_binary_payload(row)
        self.assertEqual(payload["source_record_id"], "123")
        self.assertEqual(payload["element_pair"], "Fe-Ni")
        self.assertEqual(payload["provider_duplicate_entry_id"], "122")
        self.assertEqual(len(payload["structure_representation_sha256"]), 64)
        self.assertTrue(payload["structure_representation"]["coordinates_are_fractional"])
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
                "atoms": {"elements": [pair[0], pair[1], pair[0]], "lattice_mat": [[3,0,0],[0,3,0],[0,0,3]], "coords": [[0,0,0],[0.5,0.5,0.5],[0.25,0.25,0.25]], "cartesian": True},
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


    def test_oqmd_uses_only_hash_verified_fallback_after_upstream_error(self):
        rows = []
        pairs = [
            ("Al", "Ni"), ("Fe", "Co"), ("Cu", "Zn"), ("Ti", "Mg"),
            ("Cr", "Mn"), ("Mo", "W"), ("Ag", "Au"), ("Pt", "Pd"),
            ("Nb", "Ta"), ("V", "Sc"),
        ]
        for index, pair in enumerate(pairs, start=1):
            rows.append({
                "entry_id": index, "name": "".join(pair), "stability": 0.01,
                "delta_e": -0.2, "band_gap": 0.0, "spacegroup": 225,
                "composition_generic": "AB", "duplicate_entry_id": index,
                "unit_cell": [[3,0,0],[0,3,0],[0,0,3]],
                "sites": [f"{pair[0]} @ 0 0 0", f"{pair[1]} @ 0.5 0.5 0.5"],
            })
        raw = json.dumps({"data": rows}).encode()
        old_digest = MODULE.OQMD_FALLBACK_SHA256
        old_env = os.environ.get("MORROW_OQMD_FALLBACK_SNAPSHOT")
        try:
            with tempfile.NamedTemporaryFile() as stream:
                stream.write(raw)
                stream.flush()
                MODULE.OQMD_FALLBACK_SHA256 = hashlib.sha256(raw).hexdigest()
                os.environ["MORROW_OQMD_FALLBACK_SNAPSHOT"] = stream.name
                snapshots, added = {}, []

                def failed_fetch(*args, **kwargs):
                    raise MODULE.UpstreamFetchError("HTTP 502")

                pairs_out = MODULE.collect_oqmd_binary_records(
                    failed_fetch, lambda *args, **kwargs: added.append((args, kwargs)),
                    snapshots, set(),
                )
                self.assertEqual(len(added), 10)
                self.assertEqual(len(pairs_out), 10)
                self.assertEqual(snapshots["oqmd_binary_metallic.json"]["fallback"]["artifact_id"], MODULE.OQMD_FALLBACK_ARTIFACT_ID)
                self.assertEqual(snapshots["oqmd_binary_metallic.json"]["sha256"], hashlib.sha256(raw).hexdigest())
                MODULE.OQMD_FALLBACK_SHA256 = "0" * 64
                with self.assertRaisesRegex(ValueError, "oqmd_fallback_snapshot_sha256_mismatch"):
                    MODULE.collect_oqmd_binary_records(failed_fetch, lambda *args, **kwargs: None, {}, set())
        finally:
            MODULE.OQMD_FALLBACK_SHA256 = old_digest
            if old_env is None:
                os.environ.pop("MORROW_OQMD_FALLBACK_SNAPSHOT", None)
            else:
                os.environ["MORROW_OQMD_FALLBACK_SNAPSHOT"] = old_env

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
                "duplicate_entry_id": index,
                "unit_cell": [[3,0,0],[0,3,0],[0,0,3]],
                "sites": [f"{pair[0]} @ 0 0 0", f"{pair[1]} @ 0.5 0.5 0.5"],
            })
        payload = json.dumps({"data": rows}).encode()
        snapshots, added = {}, []

        def fake_fetch(url, filename, **kwargs):
            snapshots[filename] = {"url": url, "sha256": hashlib.sha256(payload).hexdigest()}
            return payload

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



if __name__ == "__main__":
    unittest.main()
