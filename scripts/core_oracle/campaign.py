#!/usr/bin/env python3
"""Auto-generated differential CO-RE campaign over real kernel BTF.

Generates N fixture objects per campaign type from the live kernel BTF dump,
compiles each with clang, builds a minimal target BTF with bpftool, and runs
the differential oracle (core_diff.py) per object. Static only: objects are
compiled and inspected, never loaded or executed.

Campaign types:
  struct_member - local shadow struct with a deliberately wrong layout,
                  accessing a real kernel member (INT/PTR/STRUCT/ENUM/bitfield)
  enum_value    - ENUMVAL_EXISTS / ENUMVAL_VALUE for a real kernel enumerator
"""
import os
import random
import subprocess
import sys

CORE = "/tmp/core"
CAMPAIGN = "/tmp/campaign"
RAW = "/tmp/vmlinux.btf.raw.txt"
OBJECTS_PER_TYPE = int(os.environ.get("OBJECTS_PER_TYPE", "100"))
SEED = 20261217

sys.path.insert(0, CORE)
from core_diff import parse_dump, skip_mods  # noqa: E402

IDENT = __import__("re").compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SKIP_STRUCT = {"(anon)"}


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def is_ident(name):
    return bool(name and IDENT.match(name))


def member_decl(types, member, counter):
    """A compatible local declaration for a target member."""
    tid = skip_mods(types, member["type_id"])
    t = types.get(tid) or {}
    kind = t["kind"]
    name = member["name"]
    bitfield = member["bitfield_size"] > 0
    if kind == "INT":
        return f"unsigned long long {name}{' : ' + str(member['bitfield_size']) if bitfield else ''};"
    if kind in ("ENUM", "ENUM64"):
        ename = t["name"]
        if not is_ident(ename) or not t.get("values"):
            return None
        first = t["values"][0]["name"]
        if not is_ident(first):
            return None
        decl = f"enum {ename} {{ {first} = 0 }};\n"
        decl += f"enum {ename} {name}{' : ' + str(member['bitfield_size']) if bitfield else ''};"
        return decl
    if kind == "PTR":
        return f"void *{name};"
    if kind in ("STRUCT", "UNION"):
        dummy = f"morrow_dummy_{counter}"
        return f"struct {dummy} {{ char c; }} {name};"
    return None  # ARRAY/FWD and others are out of campaign scope


def generate_struct_fixture(types, rng, index):
    structs = [t for t in types.values()
               if t["kind"] == "STRUCT" and is_ident(t["name"]) and "___" not in (t["name"] or "")
               and t["members"]]
    for _ in range(200):
        target = rng.choice(structs)
        member = rng.choice(target["members"])
        if not is_ident(member["name"]):
            continue
        decl = member_decl(types, member, index)
        if decl is None:
            continue
        pre = ""
        if decl.startswith("enum "):
            pre, decl = decl.rsplit("\n", 1)
        tid = skip_mods(types, member["type_id"])
        member_kind = (types.get(tid) or {}).get("kind")
        if member_kind in ("STRUCT", "UNION"):
            expression = f"(long)&s->{member['name']}"
        else:
            expression = f"(long)s->{member['name']}"
        source = f"""// campaign fixture {index}: {target['name']}.{member['name']}
{pre}
#define __preserve __attribute__((preserve_access_index))
struct {target['name']} {{
    unsigned char morrow_pad[5];
    {decl}
}} __preserve;
__attribute__((section("kprobe/campaign"), used))
int campaign_probe(void *ctx)
{{
    struct {target['name']} *s = (struct {target['name']} *)ctx;
    long acc = {expression};
    return (int)acc;
}}
char _license[] __attribute__((section("license"), used)) = "GPL";
"""
        return source, f"{target['name']}.{member['name']}"
    return None, None


def generate_enum_fixture(types, rng, index):
    enums = [t for t in types.values()
             if t["kind"] in ("ENUM", "ENUM64") and is_ident(t["name"]) and "___" not in (t["name"] or "")
             and t.get("values")]
    for _ in range(200):
        target = rng.choice(enums)
        value = rng.choice(target["values"])
        if not is_ident(value["name"]):
            continue
        source = f"""// campaign fixture {index}: enum {target['name']}::{value['name']}
enum {target['name']} {{
    MORROW_LOCAL_ZERO = 0,
    {value['name']} = 1,
}};
__attribute__((section("kprobe/campaign"), used))
int campaign_probe(void *ctx)
{{
    (void)ctx;
    long acc = 0;
    acc += __builtin_preserve_enum_value(*(enum {target['name']} *){value['name']}, 0);
    acc += __builtin_preserve_enum_value(*(enum {target['name']} *){value['name']}, 1);
    return (int)acc;
}}
char _license[] __attribute__((section("license"), used)) = "GPL";
"""
        return source, f"enum {target['name']}::{value['name']}"
    return None, None


def run_one(kind, index, source, label):
    workdir = f"{CAMPAIGN}/{kind}/{index:03d}"
    os.makedirs(workdir, exist_ok=True)
    with open(f"{workdir}/fixture.c", "w") as handle:
        handle.write(source)
    steps = [
        ["clang", "-target", "bpf", "-g", "-O2", "-c", "fixture.c", "-o", "fixture.o"],
        ["bpftool", "gen", "min_core_btf", "/sys/kernel/btf/vmlinux", "min.btf", "fixture.o"],
        ["sh", "-c", "llvm-objcopy --dump-section .BTF=local.btf --dump-section .BTF.ext=local.btf.ext fixture.o fixture.copy.o"],
        ["sh", "-c", "bpftool btf dump file local.btf format raw > local.btf.raw.txt"],
        ["sh", "-c", "bpftool btf dump file min.btf format raw > min.btf.raw.txt"],
    ]
    for step in steps:
        result = subprocess.run(step, cwd=workdir, capture_output=True, text=True)
        if result.returncode != 0:
            return {"label": label, "error": f"{step[0]} failed: {result.stderr[-400:]}"}
    oracle = subprocess.run([sys.executable, f"{CORE}/core_diff.py", workdir],
                            capture_output=True, text=True)
    rows = [line for line in oracle.stdout.splitlines() if "MISMATCH" in line]
    summary = [line for line in oracle.stdout.splitlines() if line.startswith("compared=")]
    return {
        "label": label,
        "exit": oracle.returncode,
        "summary": summary[0] if summary else "compared=0",
        "mismatches": rows,
        "tail": oracle.stdout[-800:] if oracle.returncode != 0 else "",
    }


def main():
    if not os.path.exists(RAW):
        with open(RAW, "w") as handle:
            subprocess.run(["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "raw"],
                           stdout=handle, check=True)
    types = parse_dump(RAW)
    rng = random.Random(SEED)
    totals = {"objects": 0, "failed": 0, "mismatch_objects": 0, "relos": 0, "agree": 0, "mismatch": 0}
    problems = []
    for kind, generator in (("struct_member", generate_struct_fixture), ("enum_value", generate_enum_fixture)):
        for index in range(OBJECTS_PER_TYPE):
            source, label = generator(types, rng, index)
            if source is None:
                continue
            outcome = run_one(kind, index, source, label)
            totals["objects"] += 1
            if outcome.get("error"):
                totals["failed"] += 1
                problems.append((kind, index, label, outcome["error"]))
                continue
            summary = outcome["summary"]
            parts = dict(p.split("=") for p in summary.replace("compared=", "").split(" ") if "=" in p)
            totals["relos"] += int(parts.get("compared", 0))
            totals["agree"] += int(parts.get("agree", 0))
            totals["mismatch"] += int(parts.get("mismatch", 0))
            if outcome["exit"] != 0:
                totals["mismatch_objects"] += 1
                problems.append((kind, index, label, outcome["mismatches"]))
    print(f"campaign objects={totals['objects']} relos={totals['relos']} "
          f"agree={totals['agree']} mismatch={totals['mismatch']} "
          f"failed_objects={totals['failed']} mismatch_objects={totals['mismatch_objects']}")
    for kind, index, label, detail in problems[:40]:
        print(f"PROBLEM {kind} #{index:03d} {label}: {detail}")
    return 0 if totals["mismatch"] == 0 and totals["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
