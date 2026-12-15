from __future__ import annotations

import importlib.util
import json
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "audit_training_corpus.py"
SPEC = importlib.util.spec_from_file_location("audit_training_corpus", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)


def _record(record_id: str, digest: str, split_group: str) -> dict:
    return {
        "schema_version": "1.0",
        "record_id": record_id,
        "record_type": "differential_case",
        "artifact": {
            "sha256": digest,
            "size_bytes": 1,
            "format": "ELF",
            "source_id": "test-fixture",
            "raw_artifact_committed": False,
        },
        "provenance": {
            "source_type": "test",
            "license_status": "MIT",
            "tool": "test",
            "tool_version": "1",
            "collected_at": "2026-12-15T00:00:00Z",
        },
        "label": {
            "status": "unreviewed",
            "value": None,
            "basis": "test only",
        },
        "split_group": split_group,
    }


def _write_corpus(root: Path, rows: list[dict], split_groups: int) -> None:
    data = root / "training_data"
    data.mkdir(parents=True)
    records = data / "records.jsonl"
    records.write_text("".join(json.dumps(row) + "\n" for row in rows))
    manifest = {
        "versions": [
            {
                "version": "test",
                "records": "training_data/records.jsonl",
                "record_count": len(rows),
                "artifact_count": len({row["artifact"]["sha256"] for row in rows}),
            }
        ],
        "total_records": len(rows),
        "total_artifacts": len({row["artifact"]["sha256"] for row in rows}),
        "split_group_count": split_groups,
    }
    (data / "manifest.json").write_text(json.dumps(manifest))


def test_audit_accepts_clean_corpus(tmp_path: Path) -> None:
    _write_corpus(
        tmp_path,
        [_record("r1", "a" * 64, "project-a")],
        split_groups=1,
    )
    result = MODULE.audit(tmp_path)
    assert result["ok"] is True
    assert result["total_records"] == 1
    assert result["unique_artifacts"] == 1
    assert result["artifact_split_conflicts"] == 0


def test_audit_rejects_artifact_split_leakage(tmp_path: Path) -> None:
    _write_corpus(
        tmp_path,
        [
            _record("r1", "b" * 64, "train-project"),
            _record("r2", "b" * 64, "test-project"),
        ],
        split_groups=2,
    )
    result = MODULE.audit(tmp_path)
    assert result["ok"] is False
    assert result["artifact_split_conflicts"] == 1
    assert any("artifact_split_group_conflict" in error for error in result["errors"])

