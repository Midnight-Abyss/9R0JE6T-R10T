#!/usr/bin/env python3
"""Acquire pinned static-analysis fixtures from radareorg/radare2-testbins.

The upstream repository has no root LICENSE file/license declaration surfaced by
its repository metadata. Artifacts are kept outside Git for local research only.
No executable, module, dump, firmware image or bytecode sample is run or loaded.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
import urllib.request

COMMIT = "c3a4762f6d9b36b8c949d8cd4fce5bb963798fd4"
BASE = f"https://raw.githubusercontent.com/radareorg/radare2-testbins/{COMMIT}/"
ROOT = pathlib.Path("/home/reforge/morrow-external/radare2-testbins")
UA = "Morrow-Research-Corpus/1.0 (pinned static-analysis fixtures)"
SAMPLES = {
    "aout": ["pdp11/hello", "pdp11/hello2", "pdp11/tiny"],
    "elf_legacy": ["vax/a.out", "vax/b.out"],
    "ne": ["ne/anim8.exe", "ne/necrash", "ne/ordinal-traversal.exe"],
    "le_lx": ["le/DOOM.LE", "le/GCC.EXE", "le/GNUGREP.DLL", "le/WSSFILL.EXE", "le/cdogs.exe", "le/lx-iterated-page-bomb"],
    "kernel_modules": ["elf/linux-example-x86-32.ko", "elf/ppc64v1-crc32_generic.ko", "elf/test.ko"],
    "core_dumps": [
        "elf/analysis/core.1159", "elf/core65k.gz", "mach0/core.dwarf",
        "mdmp/calc.dmp", "mdmp/hello.dmp", "mdmp/hello64.dmp",
        "mdmp/radare2.exe.12964.dmp", "mdmp/trunc_memory64.dmp", "dmp/bmp.dmp",
    ],
    "firmware": [
        "firmware/arduino_avr.bin", "firmware/bios_128k.bin", "firmware/bios_16M.bin",
        "firmware/bios_1M.bin", "firmware/bios_256k.bin", "firmware/bios_2M.bin",
        "firmware/bios_4M.bin", "firmware/bios_512k.bin", "firmware/bios_64k.bin",
        "firmware/bios_8M.bin", "8051/MP_8192E_FW_NIC.bin",
    ],
    "ebpf": [
        "bpf/IEEE802_11_tcp_LE.bin", "bpf/bpf.bin",
        "bpf/hello_sbpf.so", "bpf/memo_v2.solana.so",
        "bpf/solana-accounts.o", "bpf/solana-hello.o",
    ],
    "intel_hex": [
        "ihex/bad-checksum-last-record.hex", "ihex/many-records.hex",
        "ihex/overlapping-records.hex", "ihex/shuffled-records.hex",
        "ihex/unknown-record-type.hex", "other/example.hex",
        "other/td.hex", "pic18c/FreeRTOS-pic18c.hex",
    ],
    "srec": ["srec/seq.srec"],
    "xbe": ["xbe/crash.xbe"],
}
ROOT.mkdir(parents=True, exist_ok=True)
records = []
for domain, paths in SAMPLES.items():
    for rel in paths:
        url = BASE + rel
        destination = ROOT / domain / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_file():
            body = destination.read_bytes()
        else:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as response:
                if response.status != 200:
                    raise RuntimeError(f"HTTP {response.status}: {url}")
                body = response.read()
            destination.write_bytes(body)
        import subprocess
        file_identification = subprocess.run(["file", "-b", str(destination)], capture_output=True, text=True, check=False).stdout.strip()
        records.append({
            "domain": domain, "upstream_path": rel, "source_repo": "radareorg/radare2-testbins",
            "source_commit": COMMIT, "source_url": url, "bytes": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "license_status": "unknown; no root LICENSE file or repository license declaration found; local research only",
            "execution_status": "not_executed",
        })
manifest = {
    "schema_version": "1.0", "collected_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    "source_repo": "https://github.com/radareorg/radare2-testbins",
    "source_commit": COMMIT, "source_license": "unknown",
    "policy": "Pinned upstream artifacts retained outside Git; static inspection only; do not redistribute pending rights review.",
    "record_count": len(records), "domain_counts": {},
    "excluded_candidates": [{"path": "bpf/IEEE802_11_tcp_BE.bin", "reason": "file(1) identifies it as an aria2 control file, not eBPF bytecode"}],
    "records": records,
}
for r in records:
    manifest["domain_counts"][r["domain"]] = manifest["domain_counts"].get(r["domain"], 0) + 1
(ROOT / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
print(json.dumps({"root": str(ROOT), "record_count": len(records),
                  "domain_counts": manifest["domain_counts"],
                  "total_bytes": sum(x["bytes"] for x in records)}, indent=2, sort_keys=True))
