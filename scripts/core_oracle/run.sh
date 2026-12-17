#!/bin/bash
# Live differential CO-RE oracle run on a Linux host with bpftool + kernel BTF.
# Static only: compiles the fixture and inspects BTF; never loads or executes BPF.
set -euo pipefail
cd /tmp/core
clang -target bpf -g -O2 -c fixture.c -o fixture.o
llvm-objdump -h fixture.o | grep -E "BTF" || true
bpftool gen min_core_btf /sys/kernel/btf/vmlinux min.btf fixture.o
OBJCOPY=$(command -v llvm-objcopy || command -v llvm-objcopy-18 || true)
if [ -z "$OBJCOPY" ]; then apt-get install -y -qq llvm >/dev/null; OBJCOPY=$(command -v llvm-objcopy); fi
"$OBJCOPY" --dump-section .BTF=local.btf --dump-section .BTF.ext=local.btf.ext fixture.o fixture.copy.o
bpftool btf dump file local.btf format raw > local.btf.raw.txt
bpftool btf dump file min.btf format raw > min.btf.raw.txt
bpftool btf dump file /sys/kernel/btf/vmlinux format raw > /tmp/vmlinux.btf.raw.txt
wc -l local.btf.raw.txt min.btf.raw.txt
/home/ubuntu/Morrow/.venv/bin/python recon.py
/home/ubuntu/Morrow/.venv/bin/python core_diff.py
