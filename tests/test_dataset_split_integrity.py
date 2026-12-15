from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def test_no_artifact_hash_can_appear_in_multiple_split_groups():
    manifest=json.loads((ROOT/"training_data/manifest.json").read_text())
    by_hash={}
    arch_groups=set()
    for version in manifest["versions"]:
        rows=[json.loads(x) for x in (ROOT/version["records"]).read_text().splitlines() if x.strip()]
        for row in rows:
            by_hash.setdefault(row["artifact"]["sha256"],set()).add(row["split_group"])
            if "arch_matrix" in row["artifact"].get("repository_path",""):
                arch_groups.add(row["split_group"])
    assert all(len(groups)==1 for groups in by_hash.values())
    assert len(arch_groups)==1
def test_split_normalizer_is_idempotent_and_clean():
    first=subprocess.run([sys.executable,str(ROOT/"scripts/normalize_dataset_split_groups.py"),"--check"],cwd=ROOT,capture_output=True,text=True)
    assert first.returncode==0, first.stdout+first.stderr
