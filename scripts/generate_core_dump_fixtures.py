#!/usr/bin/env python3
"""Generate small synthetic ELF ET_CORE fixtures for static parser regression."""
from __future__ import annotations
import hashlib
import json
import pathlib
import struct
import sys

REPO_ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO_ROOT))
from reverse_forge.core_dump_engine import CoreDumpAnalyzer

ROOT=pathlib.Path("/home/reforge/morrow-external/core-generated")
ROOT.mkdir(parents=True,exist_ok=True)

def note(owner,kind,desc):
    name=owner.encode("ascii")+b"\x00"
    pad=lambda value:value+b"\x00"*((-len(value))%4)
    return struct.pack("<III",len(name),len(desc),kind)+pad(name)+pad(desc)

def build_core(machine,variant):
    records=[
      note("CORE",1,b"register-state-"+bytes([variant])),
      note("CORE",3,b"process-info-"+bytes([variant])),
      note("CORE",6,b"auxv-"+bytes([variant])),
      note("GNU",3,b"build-id-"+bytes([variant])*8),
    ]
    if variant==2:
      records.append(note("CORE",0x46494c45,b"file-mapping-table"))
    if variant==3:
      records.append(note("CORE",0x53494749,b"signal-info"))
    notes=b"".join(records)
    note_offset=64+56*2
    load_offset=note_offset+len(notes)
    memory=bytes((variant*31+i)&0xff for i in range(32))
    ph_note=struct.pack("<IIQQQQQQ",4,0,note_offset,0,0,len(notes),len(notes),4)
    ph_load=struct.pack("<IIQQQQQQ",1,6,load_offset,0x400000+variant*0x10000,
      0x400000+variant*0x10000,len(memory),64,4096)
    ident=b"\x7fELF"+bytes([2,1,1,0,0])+bytes(7)
    header=ident+struct.pack("<HHIQQQIHHHHHH",4,machine,1,0,64,0,0,64,56,2,64,0,0)
    return header+ph_note+ph_load+notes+memory

specs=[("core_x86_64.core",62,1),("core_aarch64.core",183,2),("core_riscv.core",243,3)]
records=[]
for filename,machine,variant in specs:
    blob=build_core(machine,variant)
    report=CoreDumpAnalyzer.analyze(blob)
    path=ROOT/filename
    path.write_bytes(blob)
    records.append({"file":filename,"bytes":len(blob),"sha256":hashlib.sha256(blob).hexdigest(),
      "architecture":report["architecture"],"note_count":report["note_count"],
      "note_summary":report["note_summary"],"memory_segment_count":report["memory_segment_count"],
      "file_backed_memory_bytes":report["file_backed_memory_bytes"],
      "parser_accepted":True,"evidence_class":"synthetic_elf_core_fixture",
      "execution_status":"not_executed"})
manifest={"schema_version":"1.0","policy":"Synthetic ELF ET_CORE fixtures for static parser regression; not upstream dumps, not vulnerability labels, and no process or dump was executed.",
 "record_count":len(records),"unique_sha256_count":len({r["sha256"] for r in records}),"records":records}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"root":str(ROOT),"record_count":len(records),"unique_sha256":manifest["unique_sha256_count"],
 "all_accepted":all(r["parser_accepted"] for r in records)},indent=2))
