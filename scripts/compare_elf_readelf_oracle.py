#!/usr/bin/env python3
"""Compare Morrow ELF header observations with GNU readelf on tracked fuzz seeds."""
from __future__ import annotations
import argparse, hashlib, json, re, subprocess
from datetime import datetime, timezone
from pathlib import Path
from reverse_forge.elf_analyzer import ELFAnalyzer

ROOT=Path(__file__).resolve().parents[1]
ARCH_TO_MACHINE={"x86":3,"x86-64 (amd64)":62,"arm":40,"aarch64":183,"risc-v":243}
MACHINE_TO_ARCH={v:k for k,v in ARCH_TO_MACHINE.items()}
TYPE_NAMES={0:"NONE",1:"REL",2:"EXEC",3:"DYN",4:"CORE"}
def get_field(text,name):
    m=re.search(r"^\s*"+re.escape(name)+r":\s*(.*?)\s*$",text,re.M)
    return m.group(1) if m else None
def normalize_readelf_type(value):
    if not value: return None
    token=value.split()[0]
    if token in TYPE_NAMES.values(): return token
    m=re.search(r"<unknown>:\s*([0-9a-fA-F]+)",value)
    return f"UNKNOWN({int(m.group(1),16)})" if m else None
def normalize_morrow_type(value):
    if not value: return None
    m=re.search(r"\(ET_(NONE|REL|EXEC|DYN|CORE)\)",value)
    if m: return m.group(1)
    m=re.search(r"Unknown\s*\((\d+)\)",value,re.I)
    return f"UNKNOWN({int(m.group(1))})" if m else None
def machine_from_readelf(value):
    if not value: return None
    v=value.lower()
    for key,num in (("x86-64",62),("80386",3),("aarch64",183),("arm",40),("risc-v",243)):
        if key in v: return num
    return None
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",type=Path,default=Path("training_data/seed/v0.5-elf-oracle/records.jsonl"))
    a=ap.parse_args()
    names=subprocess.check_output(["git","ls-files","-z","tests/fuzz_corpus"],cwd=ROOT).decode().split("\0")
    paths=sorted((ROOT/n for n in names if n),key=lambda p:p.as_posix())
    rev=subprocess.check_output(["git","log","-1","--format=%H","--","tests/fuzz_corpus"],cwd=ROOT,text=True).strip()
    stamp=datetime.fromtimestamp(int(subprocess.check_output(["git","log","-1","--format=%ct","--","tests/fuzz_corpus"],cwd=ROOT,text=True).strip()),timezone.utc).isoformat()
    rows=[]; outcomes={}
    for p in paths:
        if p.is_symlink() or not p.is_file(): continue
        raw=p.read_bytes()
        if not raw.startswith(b"\x7fELF"): continue
        digest=hashlib.sha256(raw).hexdigest()
        try: morrow=ELFAnalyzer(raw).analyze(); analyzer_error=None
        except Exception as exc: morrow={}; analyzer_error=type(exc).__name__+":"+str(exc)[:160]
        try:
            proc=subprocess.run(["readelf","-h",str(p)],capture_output=True,text=True,timeout=5,check=False)
            readelf_exit=proc.returncode; stdout=proc.stdout; stderr=proc.stderr[:1000]
        except subprocess.TimeoutExpired:
            readelf_exit=None; stdout=""; stderr="timeout_after_5_seconds"
        fields={k:get_field(stdout,n) for k,n in {
            "class":"Class","data":"Data","type":"Type","machine":"Machine","entry_point":"Entry point address"
        }.items()}
        checks={}
        if fields["class"] and raw[4] in (1,2):
            expected="ELF64" if raw[4]==2 else "ELF32" if raw[4]==1 else None
            checks["class"]=fields["class"]==expected and morrow.get("class")==("64-bit" if raw[4]==2 else "32-bit" if raw[4]==1 else "Unknown")
        if fields["data"] and raw[5] in (1,2):
            expected="little endian" if raw[5]==1 else "big endian" if raw[5]==2 else None
            checks["endianness"]=bool(expected and expected in fields["data"].lower() and morrow.get("endianness")==("Little-Endian" if raw[5]==1 else "Big-Endian" if raw[5]==2 else "Unknown"))
        if fields["type"] and raw[5] in (1,2):
            raw_type=int.from_bytes(raw[16:18],"little" if raw[5]==1 else "big") if raw[5] in (1,2) else -1
            expected=TYPE_NAMES.get(raw_type,f"UNKNOWN({raw_type})")
            checks["type"]=normalize_readelf_type(fields["type"])==expected and normalize_morrow_type(morrow.get("type"))==expected
        if fields["machine"] and raw[5] in (1,2):
            machine=int.from_bytes(raw[18:20],"little" if raw[5]==1 else "big") if raw[5] in (1,2) else -1
            checks["machine"]=machine_from_readelf(fields["machine"])==machine and ARCH_TO_MACHINE.get(str(morrow.get("architecture","")).lower())==machine
        if fields["entry_point"] and raw[4] in (1,2) and raw[5] in (1,2):
            width=8 if raw[4]==2 else 4
            raw_entry=int.from_bytes(raw[24:24+width],"little" if raw[5]==1 else "big") if raw[5] in (1,2) else -1
            try: checks["entry_point"]=int(fields["entry_point"],16)==raw_entry and int(str(morrow.get("entry_point")),16)==raw_entry
            except (TypeError,ValueError): checks["entry_point"]=False
        if readelf_exit not in (0,): outcome="readelf_rejected_or_failed"
        elif analyzer_error: outcome="morrow_analyzer_exception"
        elif len(checks)<5: outcome="partially_comparable"
        elif all(checks.values()): outcome="all_header_fields_match"
        else: outcome="header_field_mismatch"
        outcomes[outcome]=outcomes.get(outcome,0)+1
        rel=p.relative_to(ROOT).as_posix()
        rows.append({
            "schema_version":"1.0","record_id":hashlib.sha256((digest+":readelf-oracle:"+rel).encode()).hexdigest()[:24],"record_type":"differential_case",
            "artifact":{"sha256":digest,"size_bytes":len(raw),"format":"ELF","architecture":morrow.get("architecture"),"source_id":"morrow-fuzz-regression:"+rel,"raw_artifact_committed":True,"repository_path":rel},
            "provenance":{"source_type":"first_party_repository_fuzz_regression_corpus","source_url":None,"license_status":"Morrow repository test corpus; first-party provenance recorded in repository history","tool":"compare_elf_readelf_oracle.py","tool_version":"1.0","builder_revision":rev,"collected_at":stamp},
            "analysis":{"oracle":"GNU readelf -h","readelf_exit_code":readelf_exit,"readelf_fields":fields,"readelf_stderr":stderr,"morrow_fields":{k:morrow.get(k) for k in ("class","endianness","architecture","type","entry_point")},"field_checks":checks,"comparison_outcome":outcome,"morrow_analyzer_error":analyzer_error},
            "evidence":[{"type":"independent_header_oracle_comparison","observation":outcome,"fields_compared":sorted(checks),"matched_fields":sorted(k for k,v in checks.items() if v),"mismatched_fields":sorted(k for k,v in checks.items() if not v)}],
            "label":{"status":"unreviewed","value":None,"basis":"Header-level differential observation only; no security verdict.","reviewer_or_oracle":"GNU readelf plus raw ELF identification/header fields","confidence":None,"scope":"ELF identification and header fields only."},
            "limitations":["GNU readelf is an independent parser, not an infallible ground truth.","A nonzero readelf exit or partial comparison is not automatically a Morrow defect.","Header agreement does not validate section/segment semantics or vulnerability status.","All records remain unreviewed; no negative security claim is made."],
            "split_group":"source-family:morrow-fuzz-regression-corpus"})
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+"\n" for x in rows),encoding="utf-8")
    manifest={"dataset_version":"0.5-elf-oracle","records_file":a.out.as_posix(),"record_count":len(rows),"artifact_count":len(rows),"source_revision":rev,"collected_at":stamp,"oracle":"GNU readelf -h","outcomes":outcomes,"security_labels":"none; all unreviewed","raw_artifacts_copied":False}
    (a.out.parent/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps(manifest,indent=2,sort_keys=True))
if __name__=="__main__": raise SystemExit(main())
