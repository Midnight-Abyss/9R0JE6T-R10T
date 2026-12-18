import importlib.util
import pathlib

import pytest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "merge_uf2_corpus_preview", ROOT / "scripts" / "merge_uf2_corpus_preview.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _base_documents():
    return (
        {
            "schema_version": "2.0",
            "analysis_revision": "base-revision",
            "domains": [{"capability_id": "uf2", "evidence": []}],
        },
        {
            "schema_version": "1.0",
            "evidence_units": 10,
            "source_manifests": [],
            "capabilities": [{
                "capability_id": "uf2",
                "current_evidence_units": 10,
                "upstream_binary_samples": 0,
                "generated_binary_fixtures": 10,
                "status": "target_met",
            }],
        },
    )


def _corpus(rows=14, families=4, organisations=3, warnings=()):
    evidence = []
    for index in range(rows):
        evidence.append({
            "evidence_id": f"uf2-{index}",
            "evidence_class": "upstream_binary",
            "sha256": f"{index:064x}",
            "license": {"status": "verified", "identifier_or_basis": "MIT"},
            "lineage": {"source_family_id": f"https://example.test/family-{index % families}"},
        })
    return {
        "analysis_revision": "new-revision",
        "created_at_utc": "2026-12-18T00:00:00Z",
        "counts": {
            "distinct_source_families": families,
            "distinct_organisations": organisations,
        },
        "warnings": list(warnings),
        "evidence": evidence,
    }


def test_merge_adds_fourteen_upstream_uf2_samples():
    ledger, scope = _base_documents()
    ledger, scope = MODULE.merge_documents(ledger, scope, _corpus())
    domains = {item["capability_id"]: item for item in ledger["domains"]}
    capabilities = {item["capability_id"]: item for item in scope["capabilities"]}
    assert len(domains["uf2"]["evidence"]) == 14
    assert domains["uf2"]["analysis_revision"] == "new-revision"
    assert capabilities["uf2"]["upstream_binary_samples"] == 14
    assert capabilities["uf2"]["current_evidence_units"] == 24
    assert capabilities["uf2"]["evidence_class"] == "mixed"
    assert capabilities["uf2"]["status"] == "target_met"
    assert "training_data/manifests/uf2_upstream_corpus.json" in scope["source_manifests"]
    assert scope["evidence_units"] == 24


def test_merge_rejects_duplicate_evidence_ids():
    ledger, scope = _base_documents()
    ledger["domains"][0]["evidence"].append({"evidence_id": "uf2-0"})
    with pytest.raises(ValueError, match="duplicate UF2 evidence ID"):
        MODULE.merge_documents(ledger, scope, _corpus())


def test_merge_rejects_insufficient_family_diversity():
    ledger, scope = _base_documents()
    with pytest.raises(ValueError, match="three source families"):
        MODULE.merge_documents(ledger, scope, _corpus(families=2))


def test_merge_rejects_insufficient_organisation_diversity():
    ledger, scope = _base_documents()
    with pytest.raises(ValueError, match="three source organisations"):
        MODULE.merge_documents(ledger, scope, _corpus(organisations=2))


def test_merge_rejects_outstanding_warnings():
    ledger, scope = _base_documents()
    with pytest.raises(ValueError, match="no outstanding warnings"):
        MODULE.merge_documents(ledger, scope, _corpus(warnings=["two organisations"]))


def test_merge_rejects_wrong_evidence_class():
    ledger, scope = _base_documents()
    corpus = _corpus()
    corpus["evidence"][0]["evidence_class"] = "generated_fixture"
    with pytest.raises(ValueError, match="upstream_binary"):
        MODULE.merge_documents(ledger, scope, corpus)


def test_merge_rejects_unverified_license():
    ledger, scope = _base_documents()
    corpus = _corpus()
    corpus["evidence"][0]["license"]["status"] = "unknown"
    with pytest.raises(ValueError, match="verified licenses"):
        MODULE.merge_documents(ledger, scope, corpus)
