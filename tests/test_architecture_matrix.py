from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def test_architecture_matrix_rebuilds_and_matches_independent_oracles(tmp_path):
    subprocess.run([str(ROOT/"scripts/build_architecture_fixtures.sh")],cwd=ROOT,check=True)
    out=tmp_path/"architecture.jsonl"
    result=subprocess.run([sys.executable,str(ROOT/"scripts/compare_architecture_fixtures.py"),"--out",str(out)],cwd=ROOT,capture_output=True,text=True,check=True)
    manifest=json.loads(result.stdout)
    rows=[json.loads(line) for line in out.read_text().splitlines()]
    assert manifest["record_count"]==4
    assert manifest["outcomes"]=={"all_checks_match":4}
    assert {row["artifact"]["architecture"] for row in rows}=={"AArch64 (ARM 64-bit)","ARM (32-bit)","RISC-V","wasm32"}
    assert all(row["label"]["status"]=="unreviewed" and row["label"]["value"] is None for row in rows)
    assert len({row["split_group"] for row in rows})==1
