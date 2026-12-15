from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILDER = ROOT / "scripts" / "build_fixture_corpus.py"


def _build(output: Path) -> tuple[bytes, dict]:
    env = dict(os.environ)
    env["SOURCE_DATE_EPOCH"] = "0"
    result = subprocess.run(
        [sys.executable, str(BUILDER), "--out", str(output)],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return output.read_bytes(), json.loads(result.stdout)


def test_fixture_corpus_is_deterministic_and_provenance_complete(tmp_path: Path) -> None:
    first, summary = _build(tmp_path / "first" / "records.jsonl")
    second, _ = _build(tmp_path / "second" / "records.jsonl")
    assert first == second
    rows = [json.loads(line) for line in first.decode().splitlines()]
    assert rows
    assert summary["records"] == len(rows)
    assert summary["artifacts"] * 2 == len(rows)
    assert summary["formats"].get("ELF", 0) >= 1

    groups = {}
    for row in rows:
        groups.setdefault(row["artifact"]["repository_path"], row["split_group"])
    elf_groups = {group for path, group in groups.items() if Path(path).name.startswith("known_control_flow_")}
    assert len(elf_groups) == 1
    assert summary["formats"].get("PE", 0) >= 1
    assert summary["formats"].get("Mach-O", 0) >= 1
    assert len(set(groups.values())) >= 3
    for row in rows:
        assert row["schema_version"] == "1.0"
        assert len(row["artifact"]["sha256"]) == 64
        assert row["artifact"]["raw_artifact_committed"] is True
        assert row["provenance"]["source_type"] == "first_party_repository_test_fixture"
        assert row["provenance"]["license_status"]
        assert row["provenance"]["tool_version"] == "1.0"
        assert row["label"]["status"] == "unreviewed"
        assert row["label"]["value"] is None
        assert isinstance(row["split_group"], str) and row["split_group"]
        assert row["limitations"]
