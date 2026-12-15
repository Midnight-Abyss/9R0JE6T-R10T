#!/usr/bin/env python3
"""Compare cross-architecture ELF/WASM fixtures against independent format tools."""
from __future__ import annotations
import argparse, hashlib, json, subprocess
from datetime import datetime, timezone
from pathlib import Path
from reverse_forge.elf_analyzer import ELFAnalyzer
from reverse_forge.bytecode_clr_dex_wasm_engine import BytecodeManagedEngine

ROOT=Path(__file__).resolve().parents[1]
def arch_split_group() -> str:
    family_key="arch-matrix/morrow_arch_fixture"
    return "arch-matrix:morrow_arch_fixture"
EXPECTED={"aarch64":"AArch64","armv7":"ARM","riscv64":"RISC-V"}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--out",type=Path,default=Path("training_data/seed/v0.8-architecture-matrix/records.jsonl")); args=ap.parse_args()
    rev=subprocess.check_output(["git","log","-1","--format=%H","--","tests/fixtures/arch_matrix"],cwd=ROOT,text=True).strip() or subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
    epoch=subprocess.check_output(["git","log","-1","--format=%ct","--","tests/fixtures/arch_matrix"],cwd=ROOT,text=True).strip() or subprocess.check_output(["git","show","-s","--format=%ct","HEAD"],cwd=ROOT,text=True).strip()
    stamp=datetime.fromtimestamp(int(epoch),timezone.utc).isoformat()
    rows=[]; outcomes={}
    for arch,expected in EXPECTED.items():
        path=ROOT/"tests/fixtures/arch_matrix"/arch/"morrow_arch_fixture.o"
        raw=path.read_bytes()
        readelf=subprocess.run(["readelf","-h",str(path)],capture_output=True,text=True,timeout=5,check=True).stdout
        machine=next((line.split(":",1)[1].strip() for line in readelf.splitlines() if "Machine:" in line),"")
        morrow=ELFAnalyzer(raw).analyze()
        checks={"format":bool(morrow.get("is_elf") and readelf.startswith("ELF Header:")),
                "architecture":expected.lower() in str(morrow.get("architecture","")).lower() and expected.lower() in machine.lower(),
                "relocatable": "Relocatable (ET_REL)" in str(morrow.get("type","")) and "REL" in next((line for line in readelf.splitlines() if "Type:" in line),"")}
        outcome="all_checks_match" if all(checks.values()) else "oracle_mismatch"
        outcomes[outcome]=outcomes.get(outcome,0)+1
        digest=hashlib.sha256(raw).hexdigest(); rel=path.relative_to(ROOT).as_posix()
        rows.append({"schema_version":"1.0","record_id":hashlib.sha256((digest+":arch-oracle").encode()).hexdigest()[:24],"record_type":"differential_case",
          "artifact":{"sha256":digest,"size_bytes":len(raw),"format":"ELF","architecture":morrow.get("architecture"),"source_id":"morrow-first-party-arch-fixture:"+rel,"raw_artifact_committed":True,"repository_path":rel},
          "provenance":{"source_type":"first_party_architecture_matrix_fixture","source_url":None,"license_status":"Morrow first-party fixture source; compiled reproducibly with Clang","tool":"compare_architecture_fixtures.py","tool_version":"1.0","builder_revision":rev,"collected_at":stamp},
          "analysis":{"oracle":"GNU readelf -h","morrow_fields":{k:morrow.get(k) for k in ("is_elf","class","architecture","type")},"oracle_fields":{"machine":machine},"field_checks":checks,"comparison_outcome":outcome},
          "evidence":[{"type":"independent_architecture_header_oracle","observation":outcome,"matched_fields":sorted(k for k,v in checks.items() if v),"mismatched_fields":sorted(k for k,v in checks.items() if not v)}],
          "label":{"status":"unreviewed","value":None,"basis":"Architecture/header oracle agreement only; no security verdict.","reviewer_or_oracle":"GNU readelf","confidence":None,"scope":"ELF class, architecture, and ET_REL identification only."},
          "limitations":["ELF header agreement does not validate relocation semantics or instruction correctness.","No binary execution was performed.","No vulnerability-positive or verified-negative label is asserted."],"split_group":arch_split_group()})
    path=ROOT/"tests/fixtures/arch_matrix/wasm32/morrow_arch_fixture.wasm"; raw=path.read_bytes()
    report=BytecodeManagedEngine().analyze_binary(raw); file_out=subprocess.run(["file","-b",str(path)],capture_output=True,text=True,timeout=5,check=True).stdout.strip()
    checks={"format":report.runtime_format=="WEBASSEMBLY" and file_out.startswith("WebAssembly"),
            "version":report.format_version=="WASM v1",
            "code_section":"Code" in report.metadata_summary.get("sections",[]),
            "instructions":len(report.instructions)>0}
    outcome="all_checks_match" if all(checks.values()) else "oracle_mismatch"
    outcomes[outcome]=outcomes.get(outcome,0)+1
    digest=hashlib.sha256(raw).hexdigest(); rel=path.relative_to(ROOT).as_posix()
    rows.append({"schema_version":"1.0","record_id":hashlib.sha256((digest+":arch-oracle").encode()).hexdigest()[:24],"record_type":"differential_case",
      "artifact":{"sha256":digest,"size_bytes":len(raw),"format":"WASM","architecture":"wasm32","source_id":"morrow-first-party-arch-fixture:"+rel,"raw_artifact_committed":True,"repository_path":rel},
      "provenance":{"source_type":"first_party_architecture_matrix_fixture","source_url":None,"license_status":"Morrow first-party fixture source; compiled reproducibly with Clang","tool":"compare_architecture_fixtures.py","tool_version":"1.0","builder_revision":rev,"collected_at":stamp},
      "analysis":{"oracle":"file(1) plus WASM runtime parser","morrow_fields":{"runtime_format":report.runtime_format,"format_version":report.format_version,"metadata_summary":report.metadata_summary,"instruction_count":len(report.instructions)},"oracle_fields":{"file":file_out},"field_checks":checks,"comparison_outcome":outcome},
      "evidence":[{"type":"independent_wasm_format_and_parser_check","observation":outcome,"matched_fields":sorted(k for k,v in checks.items() if v),"mismatched_fields":sorted(k for k,v in checks.items() if not v)}],
      "label":{"status":"unreviewed","value":None,"basis":"WASM format and bounded parser observations only; no security verdict.","reviewer_or_oracle":"file(1) plus Morrow BytecodeManagedEngine","confidence":None,"scope":"WASM v1 module, Code section, and decoded instruction presence only."},
      "limitations":["No external wasm validation engine was installed; file(1) validates container identity only.","Morrow's WASM disassembler is not a full WebAssembly specification validator.","No vulnerability-positive or verified-negative label is asserted."],"split_group":arch_split_group()})
    out=args.out if args.out.is_absolute() else ROOT/args.out; out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+"\n" for x in rows),encoding="utf-8")
    manifest={"dataset_version":"0.8-architecture-matrix","records_file":out.relative_to(ROOT).as_posix() if out.is_relative_to(ROOT) else str(out),"record_count":len(rows),"artifact_count":len(rows),"source_revision":rev,"collected_at":stamp,"oracles":["GNU readelf -h","file(1)","Morrow BytecodeManagedEngine"],"outcomes":outcomes,"security_labels":"none; all unreviewed","raw_artifacts_copied":False}
    (out.parent/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps(manifest,indent=2,sort_keys=True))
if __name__=="__main__": main()
