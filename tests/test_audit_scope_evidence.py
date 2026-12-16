import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit_scope_evidence.py"
SPEC = importlib.util.spec_from_file_location("audit_scope_evidence", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

def sample(evidence_class="upstream_binary", evidence_id="sample-1", digest="a" * 64):
    return {
        "evidence_id": evidence_id,
        "evidence_class": evidence_class,
        "sha256": digest,
        "source": {"uri": "https://example.invalid/release/file", "revision_or_release": "v1.0"},
        "license": {"status": "verified", "identifier_or_basis": "MIT"},
        "collected_at": "2026-12-16T00:00:00Z",
        "analysis_runs": [{
            "morrow_commit": "1234567890abcdef", "engine": "PEAnalyzer",
            "engine_version": "1.2.3", "outcome": "completed",
            "completed_at": "2026-12-16T00:01:00Z"
        }],
        "oracle_checks": [{
            "oracle": "independent-parser", "oracle_version": "1.0",
            "outcome": "agree", "checked_at": "2026-12-16T00:02:00Z"
        }],
        "lineage": {
            "source_family_id": "family-1",
            "build_family_id": None,
            "package_release_id": None,
            "parent_evidence_ids": []
        }
    }

class ScopeEvidenceAuditTests(unittest.TestCase):
    def setUp(self):
        self.doc = {
            "schema_version": "2.0", "analysis_revision": "1234567890abcdef", "title": "test", "created_at_utc": "2026-12-16",
            "status": "in_progress", "counting_rules": {},
            "domains": [{
                "capability_id": f"domain-{i}", "domain_kind": "executable",
                "evidence_policy": {"required_classes": ["upstream_binary"],
                    "minimum_distinct_evidence": 1, "minimum_analyzed_evidence": 1,
                    "minimum_oracle_checked": 1, "minimum_distinct_source_families": 1,
                    "license_required": True},
                "evidence": []
            } for i in range(45)]
        }

    def audit_doc(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps(self.doc), encoding="utf-8")
            return MODULE.audit(path)

    def test_empty_ledger_is_valid_but_not_ready(self):
        result = self.audit_doc()
        self.assertTrue(result["ok"])
        self.assertEqual(result["domain_count"], 45)
        self.assertEqual(result["ready_domains"], 0)
        self.assertEqual(result["pending_domains"], 45)

    def test_compiled_source_requires_pinned_toolchain(self):
        domain = self.doc["domains"][0]
        domain["evidence_policy"]["required_classes"] = ["compiled_upstream_source"]
        item = sample("compiled_upstream_source")
        item["source"].update({
            "revision_or_release": "848bc0e9b4cfbc07905b95acd63d7a08f82f89dc",
            "repository": "example/project",
            "build_recipe": "make release",
            "toolchain": "clang 18.1.8; lld 18.1.8"
        })
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 1)

        item["source"]["toolchain"] = "clang/LLD; exact version not yet pinned"
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 0)
        self.assertIn("compiled_source_toolchain_not_pinned:sample-1",
                      result["domains"][0]["evidence_warnings"])

    def test_content_addressed_and_doi_dataset_revisions_are_immutable(self):
        item = sample()
        item["source"]["revision_or_release"] = "sha256:" + ("a" * 64)
        self.doc["domains"][0]["evidence"] = [item]
        self.assertEqual(self.audit_doc()["ready_domains"], 1)

        item["source"]["revision_or_release"] = "10.5281/zenodo.7540840"
        self.assertEqual(self.audit_doc()["ready_domains"], 1)

    def test_immutable_figshare_and_api_snapshot_revisions_are_accepted(self):
        item = sample()
        item["source"]["revision_or_release"] = "10.6084/m9.figshare.6815699.v10"
        self.doc["domains"][0]["evidence"] = [item]
        self.assertEqual(self.audit_doc()["ready_domains"], 1)

        item["source"]["revision_or_release"] = "api-snapshot-sha256:" + ("b" * 64)
        self.assertEqual(self.audit_doc()["ready_domains"], 1)

    def test_mutable_branch_reference_does_not_count_as_real_world(self):
        item = sample()
        item["source"]["revision_or_release"] = "main"
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["domains"][0]["distinct_eligible_real_world"], 0)
        self.assertIn("mutable_or_unpinned_source_revision:sample-1",
                      result["domains"][0]["evidence_warnings"])

    def test_generated_fixture_never_satisfies_real_world_gate(self):
        self.doc["domains"][0]["evidence"] = [sample("generated_fixture")]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 0)
        self.assertFalse(result["domains"][0]["ready"])
        self.assertEqual(result["domains"][0]["generated_or_adversarial_hashes"], 1)
        self.assertEqual(result["domains"][0]["fixtures_analyzed_by_expected_commit"], 1)
        self.assertEqual(result["domains"][0]["fixtures_with_oracle_checks"], 1)

    def test_environment_sample_is_tracked_but_never_counts_as_real_world(self):
        self.doc["domains"][0]["evidence"] = [sample("environment_sample")]
        result = self.audit_doc()
        domain = result["domains"][0]
        self.assertEqual(domain["distinct_eligible_real_world"], 0)
        self.assertEqual(domain["environment_sample_hashes"], 1)
        self.assertEqual(domain["environment_samples_analyzed_by_expected_commit"], 1)

    def test_real_evidence_requires_analysis_and_oracle(self):
        self.doc["domains"][0]["evidence"] = [sample()]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 1)
        self.assertEqual(result["domains"][0]["distinct_eligible_real_world"], 1)

    def test_duplicate_hash_does_not_inflate_distinct_count(self):
        self.doc["domains"][0]["evidence"] = [
            sample(evidence_id="sample-1"), sample(evidence_id="sample-2")
        ]
        result = self.audit_doc()
        self.assertEqual(result["domains"][0]["distinct_eligible_real_world"], 1)

    def test_three_independent_source_families_are_required_when_policy_says_three(self):
        policy = self.doc["domains"][0]["evidence_policy"]
        policy["minimum_distinct_source_families"] = 3
        items = [
            sample(evidence_id=f"sample-{index}", digest=f"{index:064x}")
            for index in range(1, 4)
        ]
        self.doc["domains"][0]["evidence"] = items
        result = self.audit_doc()
        domain = result["domains"][0]
        self.assertEqual(domain["distinct_eligible_real_world"], 3)
        self.assertEqual(domain["distinct_eligible_source_families"], 1)
        self.assertFalse(domain["ready"])
        self.assertIn("source_family_diversity_below_minimum:domain-0:1<3", result["warnings"])

        items[1]["lineage"]["source_family_id"] = "family-2"
        items[2]["lineage"]["source_family_id"] = "family-3"
        result = self.audit_doc()
        self.assertEqual(result["domains"][0]["distinct_eligible_source_families"], 3)
        self.assertTrue(result["domains"][0]["ready"])

    def test_real_evidence_without_source_family_is_not_eligible(self):
        item = sample()
        item.pop("lineage")
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        domain = result["domains"][0]
        self.assertEqual(domain["distinct_eligible_real_world"], 0)
        self.assertIn("missing_source_family_id:sample-1", domain["evidence_warnings"])

    def test_oracle_disagreement_blocks_real_world_readiness(self):
        item = sample()
        item["oracle_checks"][0]["outcome"] = "disagree"
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 0)
        self.assertEqual(result["domains"][0]["oracle_disagreed_real_world"], 1)

    def test_domain_specific_analysis_revision_overrides_manifest_default(self):
        domain = self.doc["domains"][0]
        domain_revision = "fedcba9876543210"
        domain["analysis_revision"] = domain_revision
        item = sample()
        item["analysis_runs"][0]["morrow_commit"] = domain_revision
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 1)
        self.assertEqual(result["domains"][0]["expected_morrow_commit"], domain_revision)

    def test_analysis_from_different_revision_does_not_count(self):
        item = sample()
        item["analysis_runs"][0]["morrow_commit"] = "ffffffffffffffff"
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 0)
        self.assertEqual(result["domains"][0]["analyzed_by_expected_commit"], 0)

    def test_unverified_license_blocks_readiness(self):
        item = sample()
        item["license"]["status"] = "unknown"
        self.doc["domains"][0]["evidence"] = [item]
        result = self.audit_doc()
        self.assertEqual(result["ready_domains"], 0)

if __name__ == "__main__":
    unittest.main()
