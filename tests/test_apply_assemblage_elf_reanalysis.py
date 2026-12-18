import importlib.util
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "apply_assemblage_elf_reanalysis",
    ROOT / "scripts" / "apply_assemblage_elf_reanalysis.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

REVISION = "a" * 40


def _ledger():
    evidence = []
    for index in range(10):
        evidence.append({
            "evidence_id": f"legacy-elf-{index}",
            "evidence_class": "upstream_binary",
            "sha256": f"{index:064x}",
            "license": {"status": "verified", "identifier_or_basis": "MIT License"},
            "analysis_runs": [],
            "oracle_checks": [],
        })
    return {
        "schema_version": "2.0",
        "analysis_revision": "b" * 40,
        "domains": [
            {"capability_id": "elf", "evidence": evidence},
            {"capability_id": "pe", "evidence": []},
        ],
    }


def _summary():
    results = []
    for index in range(10):
        results.append({
            "evidence_id": f"legacy-elf-{index}",
            "sha256": f"{index:064x}",
            "analysis_revision": REVISION,
            "analysis_run": {
                "morrow_commit": REVISION,
                "engine": "ELFAnalyzer",
                "engine_version": REVISION,
                "outcome": "completed",
                "completed_at": "2026-12-18T00:00:00+00:00",
            },
            "oracle_checks": [
                {"oracle": "file(1)", "oracle_version": "file 5.45", "outcome": "agree",
                 "checked_at": "2026-12-18T00:00:00+00:00", "details": "ELF 64-bit"},
                {"oracle": "readelf -h", "oracle_version": "GNU readelf 2.42", "outcome": "agree",
                 "checked_at": "2026-12-18T00:00:00+00:00", "details": "ELF header"},
            ],
        })
    return {
        "analysis_revision": REVISION,
        "dataset_revision": "c" * 40,
        "failed": 0,
        "results": results,
    }


def test_apply_adds_current_analysis_run_and_oracle_checks():
    ledger = MODULE.apply_reanalysis(_ledger(), _summary())
    domain = next(item for item in ledger["domains"] if item["capability_id"] == "elf")
    assert domain["analysis_revision"] == REVISION
    for row in domain["evidence"]:
        assert [run["morrow_commit"] for run in row["analysis_runs"]] == [REVISION]
        assert len(row["oracle_checks"]) == 2


def test_apply_is_idempotent():
    ledger = MODULE.apply_reanalysis(_ledger(), _summary())
    ledger = MODULE.apply_reanalysis(ledger, _summary())
    domain = next(item for item in ledger["domains"] if item["capability_id"] == "elf")
    for row in domain["evidence"]:
        assert len(row["analysis_runs"]) == 1
        assert len(row["oracle_checks"]) == 2


def test_apply_rejects_sha_mismatch():
    summary = _summary()
    summary["results"][0]["sha256"] = "f" * 64
    with pytest.raises(ValueError, match="sha256 mismatch"):
        MODULE.apply_reanalysis(_ledger(), summary)


def test_apply_rejects_missing_target():
    summary = _summary()
    summary["results"].pop()
    with pytest.raises(ValueError, match="ten successful results"):
        MODULE.apply_reanalysis(_ledger(), summary)
