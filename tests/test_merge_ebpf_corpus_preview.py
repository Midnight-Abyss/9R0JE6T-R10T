import importlib.util
import pathlib

import pytest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "merge_ebpf_corpus_preview", ROOT / "scripts" / "merge_ebpf_corpus_preview.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _base_documents():
    return (
        {
            "schema_version": "2.0",
            "analysis_revision": "base-revision",
            "domains": [{"capability_id": "ebpf", "evidence": []}],
        },
        {
            "schema_version": "1.0",
            "evidence_units": 13,
            "source_manifests": [],
            "capabilities": [{
                "capability_id": "ebpf",
                "current_evidence_units": 13,
                "upstream_binary_samples": 3,
                "compiled_binary_samples": 0,
                "generated_binary_fixtures": 10,
                "status": "shortfall",
            }],
        },
    )


def _corpus(rows=15, families=3):
    evidence = []
    for index in range(rows):
        evidence.append({
            "evidence_id": f"ebpf-{index}",
            "evidence_class": "reproducible_build",
            "artifact": {"format": "eBPF ELF object"},
            "lineage": {"source_family_id": f"https://example.test/family-{index % families}"},
        })
    return {
        "analysis_revision": "new-revision",
        "created_at_utc": "2026-12-18T00:00:00Z",
        "counts": {"distinct_source_families": families},
        "evidence": evidence,
    }


def test_merge_adds_fifteen_upstream_ebpf_samples():
    ledger, scope = _base_documents()
    ledger, scope = MODULE.merge_documents(ledger, scope, _corpus())
    domains = {item["capability_id"]: item for item in ledger["domains"]}
    capabilities = {item["capability_id"]: item for item in scope["capabilities"]}
    assert len(domains["ebpf"]["evidence"]) == 15
    assert domains["ebpf"]["analysis_revision"] == "new-revision"
    assert capabilities["ebpf"]["compiled_binary_samples"] == 15
    assert capabilities["ebpf"]["upstream_binary_samples"] == 3
    assert capabilities["ebpf"]["current_evidence_units"] == 28
    assert capabilities["ebpf"]["evidence_class"] == "mixed"
    assert capabilities["ebpf"]["status"] == "target_met"
    assert "training_data/manifests/ebpf_upstream_corpus.json" in scope["source_manifests"]
    assert scope["evidence_units"] == 28


def test_merge_rejects_duplicate_evidence_ids():
    ledger, scope = _base_documents()
    ledger["domains"][0]["evidence"].append({"evidence_id": "ebpf-0"})
    with pytest.raises(ValueError, match="duplicate eBPF evidence ID"):
        MODULE.merge_documents(ledger, scope, _corpus())


def test_merge_rejects_insufficient_family_diversity():
    ledger, scope = _base_documents()
    with pytest.raises(ValueError, match="three source families"):
        MODULE.merge_documents(ledger, scope, _corpus(families=2))


def test_merge_rejects_wrong_evidence_class():
    ledger, scope = _base_documents()
    corpus = _corpus()
    corpus["evidence"][0]["evidence_class"] = "generated_fixture"
    with pytest.raises(ValueError, match="reproducible_build"):
        MODULE.merge_documents(ledger, scope, corpus)
