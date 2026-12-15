from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from reverse_forge.parser_fuzz_harness import MAX_FUZZ_INPUT_BYTES, MAX_ELF_INPUT_BYTES, fuzz_one_input
ARCH={3:"x86",62:"x86_64",40:"ARM",183:"AArch64",243:"RISC-V"}
MACHO={b"\xfe\xed\xfa\xce",b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xcf\xfa\xed\xfe"}
def identify(data,suffix):
    targets=[]; arch=None
    if data.startswith(b"\x7fELF"):
        fmt="ELF"
        if len(data)>=20 and data[5] in (1,2):
            m=int.from_bytes(data[18:20],"little" if data[5]==1 else "big"); arch=ARCH.get(m,f"e_machine:{m}")
        if len(data)<=MAX_ELF_INPUT_BYTES: targets.append("ELFAnalyzer")
        else: return fmt,arch,targets,"oversized_for_elf_parser"
    elif data.startswith(b"MZ"):
        peoff=int.from_bytes(data[0x3C:0x40],"little") if len(data)>=0x40 else -1
        if peoff>=0 and peoff+6<=len(data) and data[peoff:peoff+4]==b"PE\0\0":
            machine=int.from_bytes(data[peoff+4:peoff+6],"little")
            fmt="PE"
            arch=({0x14C:"x86",0x8664:"x86_64",0x1C0:"ARM",0xAA64:"AArch64"}.get(machine))
        else: fmt="MZ-signature-not-validated-as-PE"
        targets.append("PEAnalyzer")
    elif len(data)>=4 and data[:4] in MACHO: fmt="Mach-O"; targets.append("MachOAnalyzer")
    elif data.startswith(b"\xca\xfe\xba\xbe"): fmt="ambiguous:Mach-O-fat-or-JVM-class"
    elif data.startswith(b"PK\x03\x04"): fmt="ZIP"; targets.append("ArchiveContainerTriageEngine")
    elif data.startswith(b"%PDF-"): fmt="PDF"; targets.append("ArchiveContainerTriageEngine")
    elif data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"): fmt="OLE2"; targets.append("ArchiveContainerTriageEngine")
    elif suffix==".class": fmt="JVM-class"
    elif suffix==".dex" and data.startswith(b"dex\n"): fmt="DEX"
    else: fmt="unknown-or-unclassified"
    if not targets and b"PYINST" in data[-4096:]: targets.append("ArchiveContainerTriageEngine:PyInstaller-signature")
    return fmt,arch,targets,("eligible" if targets and len(data)<=MAX_FUZZ_INPUT_BYTES else "no_supported_parser_dispatch")
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--out",type=Path,default=Path("training_data/seed/v0.4-fuzz-corpus/records.jsonl")); a=ap.parse_args()
    names=subprocess.check_output(["git","ls-files","-z","tests/fuzz_corpus"],cwd=ROOT).decode().split("\0")
    paths=sorted((ROOT/n for n in names if n),key=lambda p:p.as_posix())
    rev=subprocess.check_output(["git","log","-1","--format=%H","--","tests/fuzz_corpus"],cwd=ROOT,text=True).strip()
    epoch=subprocess.check_output(["git","show","-s","--format=%ct","HEAD"],cwd=ROOT,text=True).strip()
    stamp=datetime.fromtimestamp(int(epoch),timezone.utc).isoformat()
    rows=[]; formats={}; replay={}
    for p in paths:
        if p.is_symlink() or not p.is_file(): continue
        raw=p.read_bytes(); digest=hashlib.sha256(raw).hexdigest(); fmt,arch,targets,status=identify(raw,p.suffix.lower())
        if len(raw)>MAX_FUZZ_INPUT_BYTES: status="skipped_oversized"
        elif status=="eligible": fuzz_one_input(raw); status="completed_without_uncaught_exception"
        formats[fmt]=formats.get(fmt,0)+1; replay[status]=replay.get(status,0)+1
        rel=p.relative_to(ROOT).as_posix()
        rows.append({"schema_version":"1.0","record_id":hashlib.sha256((digest+":parser-replay:"+rel).encode()).hexdigest()[:24],"record_type":"parser_case",
          "artifact":{"sha256":digest,"size_bytes":len(raw),"format":fmt,"architecture":arch,"source_id":"morrow-fuzz-regression:"+rel,"raw_artifact_committed":True,"repository_path":rel},
          "provenance":{"source_type":"first_party_repository_fuzz_regression_corpus","source_url":None,"license_status":"Morrow repository test corpus; first-party provenance recorded in repository history","tool":"build_fuzz_corpus_dataset.py","tool_version":"1.0","builder_revision":rev,"collected_at":stamp},
          "analysis":{"parser_targets":targets,"bounded_replay_status":status,"max_input_bytes":MAX_FUZZ_INPUT_BYTES,"input_within_global_size_limit":len(raw)<=MAX_FUZZ_INPUT_BYTES,"magic_prefix_hex":raw[:16].hex(),"file_suffix":p.suffix.lower()},
          "evidence":[{"type":"deterministic_parser_fuzz_replay","observation":status,"interpretation":"No uncaught exception escaped the bounded fuzz target." if status=="completed_without_uncaught_exception" else "No successful parser result is asserted."}],
          "label":{"status":"unreviewed","value":None,"basis":"Parser regression input and bounded replay metadata only; no security verdict.","reviewer_or_oracle":None,"confidence":None,"scope":"Input classification and bounded parser replay behavior only."},
          "limitations":["Replay without an uncaught exception does not prove semantic parsing correctness.","Parser dispatch may contain expected malformed-input failures or budget cancellation.","No vulnerability-positive or verified-negative label is asserted.","Magic-byte classification may be ambiguous and is not a complete format validator."],
          "split_group":"source-family:morrow-fuzz-regression-corpus"})
    a.out.parent.mkdir(parents=True,exist_ok=True); a.out.write_text("".join(json.dumps(x,sort_keys=True,separators=(",",":"))+"\n" for x in rows),encoding="utf-8")
    manifest={"dataset_version":"0.4-fuzz-corpus","schema":"training_data/schema.json","records_file":a.out.as_posix(),"record_count":len(rows),"artifact_count":len(rows),"unique_artifact_count":len({x["artifact"]["sha256"] for x in rows}),"source_revision":rev,"collected_at":stamp,"raw_artifacts_copied":False,"security_labels":"none; all records unreviewed","formats":formats,"bounded_replay_status":replay,"source":"Git-tracked tests/fuzz_corpus only"}
    (a.out.parent/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8"); print(json.dumps(manifest,indent=2,sort_keys=True))
if __name__=="__main__": raise SystemExit(main())
