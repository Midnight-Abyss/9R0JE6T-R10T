#!/usr/bin/env python3
from __future__ import annotations
import argparse, struct
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def build() -> bytes:
    data=bytearray(0x400); data[:2]=b"MZ"; struct.pack_into("<I",data,0x3C,0x80); data[0x80:0x84]=b"PE\0\0"
    struct.pack_into("<HHIIIHH",data,0x84,0x8664,1,0,0,0,0xF0,0x0022)
    opt=0x98; struct.pack_into("<H",data,opt,0x20B); data[opt+2]=14
    struct.pack_into("<I",data,opt+4,0x200); struct.pack_into("<I",data,opt+16,0x1000); struct.pack_into("<I",data,opt+20,0x1000)
    struct.pack_into("<Q",data,opt+24,0x140000000); struct.pack_into("<I",data,opt+32,0x1000); struct.pack_into("<I",data,opt+36,0x200)
    struct.pack_into("<HHHHHH",data,opt+40,6,0,0,0,6,0); struct.pack_into("<I",data,opt+52,0)
    struct.pack_into("<II",data,opt+56,0x2000,0x200); struct.pack_into("<I",data,opt+64,0)
    struct.pack_into("<HH",data,opt+68,3,0x8160); struct.pack_into("<QQQQII",data,opt+72,0x100000,0x1000,0x100000,0x1000,0,16)
    sec=opt+0xF0; data[sec:sec+8]=b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI",data,sec+8,0x10,0x1000,0x200,0x200,0,0,0,0,0x60000020)
    data[0x200]=0xC3
    return bytes(data)
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--out",type=Path,default=ROOT/"tests/fixtures/pe_minimal_x64.exe"); a=ap.parse_args()
    a.out.parent.mkdir(parents=True,exist_ok=True); raw=build(); a.out.write_bytes(raw); print(f"wrote {len(raw)} bytes to {a.out}")
if __name__=="__main__": raise SystemExit(main())
