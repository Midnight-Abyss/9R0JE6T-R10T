from __future__ import annotations
import json, os, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]; BUILDER=ROOT/"scripts"/"build_fuzz_corpus_dataset.py"
def build(out):
    env=dict(os.environ); env.pop("SOURCE_DATE_EPOCH", None)
    p=subprocess.run([sys.executable,str(BUILDER),"--out",str(out)],cwd=ROOT,env=env,capture_output=True,text=True,check=True)
    return out.read_bytes(),json.loads(p.stdout)
def test_fuzz_corpus_dataset_is_deterministic_and_provenance_complete(tmp_path):
    a,m=build(tmp_path/"a"/"records.jsonl"); b,_=build(tmp_path/"b"/"records.jsonl")
    assert a==b
    rows=[json.loads(x) for x in a.decode().splitlines()]
    assert len(rows)==m["record_count"] and len(rows)>=150
    assert m["source"]=="Git-tracked tests/fuzz_corpus only"
    assert sum(m["bounded_replay_status"].values())==len(rows)
    for fmt in ("ELF","PE","Mach-O","ZIP"): assert any(x["artifact"]["format"]==fmt for x in rows)
    for x in rows:
        assert len(x["artifact"]["sha256"])==64 and x["artifact"]["raw_artifact_committed"] is True
        assert x["provenance"]["source_type"]=="first_party_repository_fuzz_regression_corpus"
        assert x["label"]["status"]=="unreviewed" and x["label"]["value"] is None
        assert x["split_group"]=="source-family:morrow-fuzz-regression-corpus" and x["limitations"]
def test_schema_raw_artifact_flag_is_boolean():
    s=json.loads((ROOT/"training_data"/"schema.json").read_text())
    assert s["properties"]["artifact"]["properties"]["raw_artifact_committed"]=={"type":"boolean"}
