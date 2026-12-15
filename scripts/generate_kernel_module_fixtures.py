#!/usr/bin/env python3
"""Generate synthetic ELF module-shaped fixtures for static parser tests only."""
from __future__ import annotations
import hashlib
import json
import pathlib
import struct
import sys

REPO_ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO_ROOT))
from reverse_forge.kernel_module_engine import KernelModuleAnalyzer

ROOT=pathlib.Path("/home/reforge/morrow-external/module-fixtures")
ROOT.mkdir(parents=True,exist_ok=True)

def build_module(name,machine,btf=False,depends=""):
    names=["", ".text", ".modinfo", ".shstrtab", ".strtab", ".symtab",
           ".rela.text", ".gnu.linkonce.this_module", "__versions"]
    if btf:
        names.extend([".BTF",".BTF.ext"])
    shstr=bytearray(b"\x00")
    name_offsets={}
    for n in names[1:]:
        name_offsets[n]=len(shstr)
        shstr.extend(n.encode()+b"\x00")
    modinfo=(f"name={name}\x00license=GPL\x00description=synthetic module fixture\x00"
             f"vermagic=7.0.0-1021-aws SMP mod_unload modversions\x00"
             f"depends={depends}\x00intree=Y\x00retpoline=Y\x00srcversion={name.upper()}\x00").encode()
    blobs={".text":bytes([0x90,machine&0xff,0xc3]),
      ".modinfo":modinfo,".shstrtab":bytes(shstr),
      ".strtab":b"\x00init_module\x00cleanup_module\x00",
      ".symtab":bytes(48),".rela.text":bytes(24),
      ".gnu.linkonce.this_module":bytes(64),"__versions":bytes(64)}
    if btf:
        blobs[".BTF"]=b"BTF\x00"+bytes(12)
        blobs[".BTF.ext"]=b"BTFE"+bytes(12)
    data=bytearray(64)
    meta=[(0,0,0,0,0,0,0,0,0,0)]
    offsets={}
    for n in names[1:]:
        while len(data)%8: data.append(0)
        offsets[n]=len(data)
        data.extend(blobs[n])
    while len(data)%8: data.append(0)
    shoff=len(data)
    for n in names[1:]:
        typ=2 if n==".symtab" else (4 if n==".rela.text" else (3 if n in {".shstrtab",".strtab"} else 1))
        flags=6 if n==".text" else (3 if n==".gnu.linkonce.this_module" else 0)
        link=4 if n==".symtab" else (5 if n==".rela.text" else 0)
        info=1 if n in {".symtab",".rela.text"} else 0
        entsize=24 if n in {".symtab",".rela.text"} else 0
        align=8 if n not in {".modinfo",".shstrtab",".strtab"} else 1
        meta.append((name_offsets[n],typ,flags,0,offsets[n],len(blobs[n]),link,info,align,entsize))
    for row in meta: data.extend(struct.pack("<IIQQQQIIQQ",*row))
    ident=b"\x7fELF"+bytes([2,1,1,0,0])+bytes(7)
    data[:64]=ident+struct.pack("<HHIQQQIHHHHHH",1,machine,1,0,0,shoff,0,64,56,0,64,len(meta),3)
    return bytes(data)

machines=[62,183,40,8,21,243,62]
records=[]
for i,machine in enumerate(machines,1):
    name=f"morrow_mod_fixture_{i:02d}"
    blob=build_module(name,machine,btf=(i in {2,5,6}),depends=("morrow_dep" if i%2==0 else ""))
    report=KernelModuleAnalyzer.analyze(blob)
    path=ROOT/f"{name}.ko.fixture"
    path.write_bytes(blob)
    records.append({"file":path.name,"bytes":len(blob),"sha256":hashlib.sha256(blob).hexdigest(),
      "architecture":report["architecture"],"module_name":report["module_name"],
      "license":report["license"],"vermagic":report["vermagic"],
      "has_btf":report["has_btf"],"has_symbol_versions":report["has_symbol_versions"],
      "parser_accepted":True,"loadability_claimed":False,
      "evidence_class":"synthetic_module_elf_fixture","execution_status":"not_executed"})
manifest={"schema_version":"1.0","policy":"Synthetic ELF ET_REL fixtures with kernel-module section and modinfo structure; not claimed loadable, not upstream samples, and not vulnerability labels. No module was loaded or executed.",
 "record_count":len(records),"unique_sha256_count":len({r["sha256"] for r in records}),
 "records":records}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"root":str(ROOT),"record_count":len(records),"unique_sha256":manifest["unique_sha256_count"],
 "all_accepted":all(r["parser_accepted"] for r in records)},indent=2))
