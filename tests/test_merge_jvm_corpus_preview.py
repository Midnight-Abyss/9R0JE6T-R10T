import importlib.util
import pathlib

import pytest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "merge_jvm_corpus_preview", ROOT / "scripts" / "merge_jvm_corpus_preview.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _base_documents():
    return (
        {
            "schema_version": "2.0",
            "analysis_revision": "base-revision",
            "domains": [
                {"capability_id": "jvm_jar", "evidence": []},
                {"capability_id": "jvm_class", "evidence": []},
            ],
        },
        {
            "schema_version": "1.0",
            "evidence_units": 20,
            "source_manifests": [],
            "capabilities": [
                {"capability_id": "jvm_jar", "current_evidence_units": 10, "upstream_binary_samples": 0, "generated_binary_fixtures": 10},
                {"capability_id": "jvm_class", "current_evidence_units": 10, "upstream_binary_samples": 0, "generated_binary_fixtures": 10},
            ],
        },
    )


def _corpus():
    evidence = []
    for fmt, domain, prefix in (("JAR", "jvm_jar", "jar"), ("JVM Class", "jvm_class", "class")):
        for index in range(10):
            evidence.append({
                "evidence_id": f"{prefix}-{index}",
                "artifact": {"format": fmt},
                "lineage": {"source_family_id": f"https://example.test/source-{index}"},
            })
    return {
        "analysis_revision": "new-revision",
        "created_at_utc": "2026-12-16T00:00:00Z",
        "evidence": evidence,
    }


def test_merge_adds_ten_upstream_samples_to_each_jvm_domain():
    ledger, scope = _base_documents()
    ledger, scope = MODULE.merge_documents(ledger, scope, _corpus())
    domains = {item["capability_id"]: item for item in ledger["domains"]}
    capabilities = {item["capability_id"]: item for item in scope["capabilities"]}
    assert len(domains["jvm_jar"]["evidence"]) == 10
    assert len(domains["jvm_class"]["evidence"]) == 10
    assert domains["jvm_jar"]["analysis_revision"] == "new-revision"
    assert capabilities["jvm_jar"]["upstream_binary_samples"] == 10
    assert capabilities["jvm_class"]["current_evidence_units"] == 20
    assert capabilities["jvm_class"]["evidence_class"] == "mixed"
    assert "training_data/manifests/jvm_upstream_corpus.json" in scope["source_manifests"]
    assert scope["evidence_units"] == 40


def test_merge_rejects_duplicate_evidence_ids():
    ledger, scope = _base_documents()
    ledger["domains"][0]["evidence"].append({"evidence_id": "jar-0"})
    with pytest.raises(ValueError, match="duplicate JVM evidence ID"):
        MODULE.merge_documents(ledger, scope, _corpus())
