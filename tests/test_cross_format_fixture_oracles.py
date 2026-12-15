from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def test_cross_format_oracle_records_match_independent_tools(tmp_path):
    script=ROOT/"scripts"/"compare_cross_format_oracles.py"
    out=tmp_path/"cross-format.jsonl"
    run=subprocess.run([sys.executable,str(script),"--out",str(out)],cwd=ROOT,capture_output=True,text=True,check=True)
    manifest=json.loads(run.stdout)
    records=[json.loads(x) for x in out.read_text().splitlines()]
    assert manifest["record_count"]==2
    assert manifest["outcomes"]=={"all_checks_match":2}
    assert {x["artifact"]["format"] for x in records}=={"PE","Mach-O"}
    assert all(x["analysis"]["comparison_outcome"]=="all_checks_match" for x in records)
    assert all(x["label"]["status"]=="unreviewed" and x["label"]["value"] is None for x in records)
