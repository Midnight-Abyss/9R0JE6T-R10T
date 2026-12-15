#!/usr/bin/env python3
"""Compare first-party PE and Mach-O fixtures with independent format tools."""
from __future__ import annotations
import argparse, hashlib, json, re, subprocess
from datetime import datetime, timezone
from pathlib import Path
import pefile
from reverse_forge.pe_analyzer import PEAnalyzer
from reverse_forge.macho_analyzer import MachOAnalyzer

ROOT=Path(__file__).resolve().parents[1]
def fixture_split_group(path: Path) -> str:
    family_key=str(path.parent.relative_to(ROOT)/path.stem)
    return "first-party-cross-format-fixtures"
def run_file(path: Path) -> str:
    proc=subprocess.run(["file","-b",str(path)],capture_output=True,text=True,timeout=5,check=False)
    if proc.returncode: raise RuntimeError(f"file_oracle_failed:{path.name}:{proc.stderr[:200]}")
    return proc.stdout.strip()
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--out",type=Path,default=Path("training_data/seed/v0.7-cross-format-oracle/records.jsonl")); args=ap.parse_args()
    fixtures=[
        (ROOT/"tests/fixtures/pe_minimal_x64.exe","PE"),
        (ROOT/"tests/fixtures/macho_x86_64_fixture.o","Mach-O"),
    ]
    rev=subprocess.check_output(["git","log","-1","--format=%H","--","tests/fixtures/pe_minimal_x64.exe","tests/fixtures/macho_x86_64_fixture.o"],cwd=ROOT,text=True).strip()
    stamp=datetime.fromtimestamp(int(subprocess.check_output(["git","log","-1","--format=%ct","--","tests/fixtures/pe_minimal_x64.exe","tests/fixtures/macho_x86_64_fixture.o"],cwd=ROOT,text=True).strip()),timezone.utc).isoformat()
    rows=[]; outcomes={}
    for path,fmt in fixtures:
        raw=path.read_bytes(); digest=hashlib.sha256(raw).hexdigest(); file_output=run_file(path)
        if fmt=="PE":
            morrow=PEAnalyzer(raw).analyze(); pe=pefile.PE(data=raw,fast_load=False)
            checks={
                "format":bool(morrow.get("is_pe") and file_output.startswith("PE32+ executable")),
                "architecture":morrow.get("architecture")=="x64 (64-bit AMD64)" and pe.FILE_HEADER.Machine==0x8664 and "x86-64" in file_output,
                "entry_point":int(str(morrow.get("entry_point")),16)==pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                "image_base":int(str(morrow.get("image_base")),16)==pe.OPTIONAL_HEADER.ImageBase,
                "section_count":len(morrow.get("sections",[]))==len(pe.sections)==1,
            }
            oracle="pefile plus file(1)"
            morrow_fields={k:morrow.get(k) for k in ("is_pe","architecture","entry_point","image_base","subsystem")}
            oracle_fields={"machine":pe.FILE_HEADER.Machine,"entry_point":pe.OPTIONAL_HEADER.AddressOfEntryPoint,"image_base":pe.OPTIONAL_HEADER.ImageBase,"section_count":len(pe.sections),"file":file_output}
        else:
            morrow=MachOAnalyzer(raw).analyze()
            checks={
                "format":bool(morrow.get("is_macho") and "Mach-O" in file_output),
                "architecture":morrow.get("architecture")=="x86_64" and "x86_64" in file_output,
                "file_type":morrow.get("file_type")=="MH_OBJECT" and "object" in file_output,
            }
            oracle="file(1)"
            morrow_fields={k:morrow.get(k) for k in ("is_macho","is_fat","architecture","file_type","entry_point")}
            oracle_fields={"file":file_output}
        outcome="all_checks_match" if all(checks.values()) else "oracle_mismatch"
        outcomes[outcome]=outcomes.get(outcome,0)+1
        rel=path.relative_to(ROOT).as_posix()
        rows.append({
          "schema_version":"1.0","record_id":hashlib.sha256((digest+":cross-format-oracle").encode()).hexdigest()[:24],"record_type":"differential_case",
          "artifact":{"sha256":digest,"size_bytes":len(raw),"format":fmt,"architecture":morrow_fields.get("architecture"),"source_id":"morrow-first-party-fixture:"+rel,"raw_artifact_committed":True,"repository_path":rel},
          "provenance":{"source_type":"first_party_repository_test_fixture","source_url":None,"license_status":"Morrow repository fixture; first-party provenance","tool":"compare_cross_format_oracles.py","tool_version":"1.0","builder_revision":rev,"collected_at":stamp},
          "analysis":{"oracle":oracle,"morrow_fields":morrow_fields,"oracle_fields":oracle_fields,"field_checks":checks,"comparison_outcome":outcome},
          "evidence":[{"type":"independent_cross_format_oracle","observation":outcome,"matched_fields":sorted(k for k,v in checks.items() if v),"mismatched_fields":sorted(k for k,v in checks.items() if not v)}],
          "label":{"status":"unreviewed","value":None,"basis":"Format/header oracle agreement only; no security verdict.","reviewer_or_oracle":oracle,"confidence":None,"scope":"PE/Mach-O format identification and selected header metadata only."},
          "limitations":["Independent parser/tool agreement is limited to listed fields.","No binary execution was performed.","No vulnerability-positive or verified-negative label is asserted."],
          "split_group":fixture_split_group(path)})
    out=args.out if args.out.is_absolute() else ROOT/args.out
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+chr(10) for x in rows),encoding="utf-8")
    manifest={"dataset_version":"0.7-cross-format-oracle","records_file":out.relative_to(ROOT).as_posix() if out.is_relative_to(ROOT) else str(out),"record_count":len(rows),"artifact_count":len(rows),"source_revision":rev,"collected_at":stamp,"oracles":["pefile","file(1)"],"outcomes":outcomes,"security_labels":"none; all unreviewed","raw_artifacts_copied":False}
    (out.parent/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+chr(10),encoding="utf-8")
    print(json.dumps(manifest,indent=2,sort_keys=True))
if __name__=="__main__": main()
