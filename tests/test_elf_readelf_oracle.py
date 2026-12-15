from __future__ import annotations
import json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def test_elf_readelf_oracle_corpus_is_reproducible_and_leakage_grouped(tmp_path):
    script=ROOT/"scripts"/"compare_elf_readelf_oracle.py"
    out=tmp_path/"records.jsonl"
    run=subprocess.run([sys.executable,str(script),"--out",str(out)],cwd=ROOT,capture_output=True,text=True,check=True)
    manifest=json.loads(run.stdout)
    rows=[json.loads(x) for x in out.read_text().splitlines()]
    assert len(rows)==manifest["record_count"] and len(rows)>=80
    assert sum(manifest["outcomes"].values())==len(rows)
    assert all(x["split_group"]=="source-family:morrow-fuzz-regression-corpus" for x in rows)
    assert all(x["label"]["status"]=="unreviewed" and x["label"]["value"] is None for x in rows)
    assert any(x["analysis"]["comparison_outcome"]=="all_header_fields_match" for x in rows)
    assert not any(x["analysis"]["comparison_outcome"]=="header_field_mismatch" for x in rows)
