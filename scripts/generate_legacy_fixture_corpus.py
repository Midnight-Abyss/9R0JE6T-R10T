#!/usr/bin/env python3
"""Generate bounded legacy-format binary fixtures and validate them with Morrow."""
from __future__ import annotations
import hashlib
import json
import pathlib
import struct
import sys

REPO_ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO_ROOT))
from reverse_forge.aout_engine import PDP11AOutAnalyzer
from reverse_forge.legacy_exe_engine import LegacyExecutableAnalyzer

ROOT=pathlib.Path("/home/reforge/morrow-external/legacy-generated")
ROOT.mkdir(parents=True,exist_ok=True)
records=[]

def store(domain,name,data,parser):
    path=ROOT/domain/name
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(data)
    result=parser(data)
    records.append({"domain":domain,"file":name,"bytes":len(data),
      "sha256":hashlib.sha256(data).hexdigest(),
      "evidence_class":"synthetic_generated_binary_fixture",
      "execution_status":"not_executed","morrow_result":result})

# PDP-11 16-bit a.out: supported magic variants, even text/data extents.
magics=[0o405,0o407,0o410,0o411,0o430,0o431,0o407]
for i,magic in enumerate(magics):
    text_size=4+2*i
    data_size=2*(i+1)
    text=(b"\x00\x00\x01\x00"*((text_size+3)//4))[:text_size]
    data=bytes((i*17+j)&0xff for j in range(data_size))
    header=struct.pack("<8H",magic,text_size,data_size,8+i,0,0x100+2*i,0,1)
    store("aout",f"pdp11_{i+1:02d}.aout",header+text+data,
      lambda blob:PDP11AOutAnalyzer.analyze(blob))

# NE: valid MZ stub, bounded NE header, segment table and in-file segments.
for i in range(8):
    offset=0x40
    seg_count=1+(i%2)
    image=bytearray(1056)
    image[:2]=b"MZ"
    struct.pack_into("<I",image,0x3c,offset)
    h=bytearray(64)
    h[:2]=b"NE"
    h[2:4]=bytes([5+i,1])
    struct.pack_into("<HHH",h,28,seg_count,0,0)
    struct.pack_into("<HHHHH",h,34,64,0,0,0,0)
    struct.pack_into("<I",h,44,0)
    struct.pack_into("<HHH",h,48,0,9,0)
    h[54]=2
    image[offset:offset+64]=h
    for j in range(seg_count):
        length=16+2*i
        sector=1+j
        struct.pack_into("<HHHH",image,offset+64+j*8,sector,length,1+j,16+j)
        start=sector<<9
        image[start:start+length]=bytes(((i+j+k)&0xff) for k in range(length))
    store("ne",f"ne_{i+1:02d}.exe",bytes(image),
      lambda blob:LegacyExecutableAnalyzer.analyze(blob))

# LE/LX: object table, page map and bounded page payloads.
linear_specs=[("LE",1),("LE",2),("LX",1),("LX",2),("LX",3)]
for i,(fmt,page_count) in enumerate(linear_specs):
    offset=0x40
    entry_size=8 if fmt=="LX" else 4
    page_file_offset=512
    image=bytearray(page_file_offset+page_count*4096)
    image[:2]=b"MZ"
    struct.pack_into("<I",image,0x3c,offset)
    h=bytearray(196)
    h[:2]=fmt.encode("ascii")
    h[2:4]=b"\x00\x00"
    struct.pack_into("<I",h,4,1)
    struct.pack_into("<HH",h,8,3,1)
    struct.pack_into("<III",h,12,1,0,page_count)
    struct.pack_into("<II",h,24,1,0)
    struct.pack_into("<II",h,32,1,0)
    struct.pack_into("<II",h,40,4096,12)
    struct.pack_into("<III",h,64,196,1,220)
    struct.pack_into("<I",h,128,page_file_offset)
    image[offset:offset+196]=h
    struct.pack_into("<IIIIII",image,offset+196,page_count*4096,0x10000+i*0x10000,7,1,page_count,0)
    for page in range(page_count):
        pos=offset+220+page*entry_size
        if fmt=="LX":
            struct.pack_into("<II",image,pos,page+1,0)
        else:
            struct.pack_into("<I",image,pos,page+1)
        start=page_file_offset+page*4096
        image[start:start+4096]=bytes(((i+page+k)&0xff) for k in range(4096))
    store("le_lx",f"{fmt.lower()}_{i+1:02d}.bin",bytes(image),
      lambda blob:LegacyExecutableAnalyzer.analyze(blob))

manifest={"schema_version":"1.0","evidence_class":"synthetic_generated_binary_fixture",
 "policy":"Fixtures are generated for parser regression and coverage only; they are not upstream binaries or vulnerability labels. No target was executed.",
 "counts":{d:sum(1 for r in records if r["domain"]==d) for d in sorted({r["domain"] for r in records})},
 "record_count":len(records),"records":records}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"root":str(ROOT),"record_count":len(records),"counts":manifest["counts"],
 "unique_sha256":len({r["sha256"] for r in records}),"all_accepted":all(r["morrow_result"] for r in records)},indent=2))
