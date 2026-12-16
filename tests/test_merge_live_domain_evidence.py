import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from scripts.merge_live_domain_evidence import merge_live_evidence


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fixture():
    payload = {"record": "alloy-001", "composition": "Co17Ce2"}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    digest = sha(encoded)
    snapshot = b"source snapshot bytes"
    snapshot_hash = sha(snapshot)
    revision = "a" * 40
    sample = {
        "domain": "binary_alloys",
        "record_id": "zenodo-7540840-row-0001",
        "payload": payload,
        "source_snapshot": "alloys.csv",
        "source_snapshot_sha256": snapshot_hash,
        "collected_at_utc": "2026-12-16T00:00:00+00:00",
        "source_url": "https://zenodo.org/records/7540840",
        "license_status": "Zenodo record license: cc-by-4.0; attribution required",
        "training_eligible": False,
        "security_label_status": "unreviewed",
    }
    evidence = {
        "evidence_id": f"live-binary_alloys-{digest[:16]}",
        "evidence_class": "live_dataset",
        "sha256": digest,
        "artifact": {
            "name": sample["record_id"],
            "size_bytes": len(snapshot),
            "format": "third_party_materials_dataset_record",
            "architecture": "not_applicable",
            "download_url": sample["source_url"],
            "source_snapshot_sha256": snapshot_hash,
        },
        "source": {
            "uri": sample["source_url"],
            "repository": "Zenodo record 7540840",
            "revision_or_release": "10.5281/zenodo.7540840",
            "build_recipe": None,
            "toolchain": None,
        },
        "license": {"status": "verified", "identifier_or_basis": "CC-BY-4.0"},
        "collected_at": sample["collected_at_utc"],
        "analysis_runs": [{
            "morrow_commit": revision,
            "engine": "LiveDomainDatasetValidator",
            "engine_version": revision,
            "outcome": "completed",
            "completed_at": sample["collected_at_utc"],
        }],
        "oracle_checks": [{
            "oracle": "independent_fixture_oracle",
            "oracle_version": "1",
            "outcome": "agree",
            "checked_at": sample["collected_at_utc"],
            "details": "fixture comparison agrees",
        }],
        "lineage": {
            "source_family_id": f"binary_alloys:{snapshot_hash}",
            "build_family_id": None,
            "package_release_id": "10.5281/zenodo.7540840",
            "parent_evidence_ids": [],
        },
    }
    manifest = {
        "analysis_revision": "b" * 40,
        "domains": [{
            "capability_id": "binary_alloys",
            "analysis_revision": revision,
            "domain_kind": "materials",
            "evidence_policy": {
                "required_classes": ["live_dataset"],
                "minimum_distinct_evidence": 10,
                "minimum_analyzed_evidence": 10,
                "minimum_oracle_checked": 10,
                "license_required": True,
                "maximum_oracle_disagreements": 0,
            },
            "evidence": [],
        }],
    }
    live_manifest = {
        "record_count": 1,
        "domain_counts": {"binary_alloys": 1},
        "snapshots": {"alloys.csv": {"bytes": len(snapshot), "sha256": snapshot_hash}},
    }
    evidence_document = {
        "analysis_revision": revision,
        "record_count": 1,
        "evidence": [evidence],
    }
    return manifest, live_manifest, [sample], evidence_document, snapshot


class MergeLiveEvidenceTests(unittest.TestCase):
    def test_merges_verified_live_record_after_snapshot_and_payload_checks(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot)
            merged, summary = merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)
        self.assertEqual(len(merged["domains"][0]["evidence"]), 1)
        self.assertEqual(summary["added"], 1)
        self.assertEqual(summary["added_by_license_status"], {"verified": 1})

    def test_preview_updates_empty_domain_pin_to_actual_analysis_commit(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        actual = "c" * 40
        evidence_doc["analysis_revision"] = actual
        evidence_doc["evidence"][0]["analysis_runs"][0]["morrow_commit"] = actual
        evidence_doc["evidence"][0]["analysis_runs"][0]["engine_version"] = actual
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot)
            merged, _ = merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)
        self.assertEqual(merged["domains"][0]["analysis_revision"], actual)

    def test_revision_migration_refuses_to_invalidate_existing_domain_evidence(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        manifest["domains"][0]["evidence"].append({"evidence_id": "preexisting-fixture"})
        actual = "c" * 40
        evidence_doc["analysis_revision"] = actual
        evidence_doc["evidence"][0]["analysis_runs"][0]["morrow_commit"] = actual
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot)
            with self.assertRaisesRegex(ValueError, "analysis_revision_migration_requires_reanalysis"):
                merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)

    def test_rejects_modified_snapshot(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot + b"tamper")
            with self.assertRaisesRegex(ValueError, "snapshot_integrity_mismatch"):
                merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)

    def test_rejects_manifest_revision_mismatch(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        evidence_doc["analysis_revision"] = "b" * 40
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot)
            with self.assertRaisesRegex(ValueError, "analysis_revision_mismatch"):
                merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)

    def test_merge_is_idempotent_for_identical_evidence(self):
        manifest, live_manifest, samples, evidence_doc, snapshot = fixture()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "alloys.csv").write_bytes(snapshot)
            merged, _ = merge_live_evidence(manifest, live_manifest, samples, evidence_doc, root)
            merged_again, summary = merge_live_evidence(merged, live_manifest, samples, evidence_doc, root)
        self.assertEqual(summary["added"], 0)
        self.assertEqual(summary["skipped_identical"], 1)
        self.assertEqual(len(merged_again["domains"][0]["evidence"]), 1)


if __name__ == "__main__":
    unittest.main()
