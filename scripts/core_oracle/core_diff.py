#!/usr/bin/env python3
"""Differential CO-RE oracle for Morrow's conservative resolver.

Compares Morrow's resolve_core_relocations() output against an independent
walker that re-implements libbpf's documented CO-RE relocation semantics
(src/relo_core.c) over bpftool raw BTF dumps. bpftool is the only type-table
reader used by the oracle; Morrow's own parser feeds only the system under
test.

Inputs (produced by run.sh in /tmp/core):
  local.btf, local.btf.ext  - compiled fixture BTF + CO-RE relocations
  local.btf.raw.txt        - bpftool raw dump of local.btf
  min.btf                  - bpftool min_core_btf output for the fixture
  min.btf.raw.txt          - bpftool raw dump of min.btf

Exit code 0 when every compared relocation agrees, 1 otherwise.
Nothing is executed: all inputs are parsed as inert data.
"""
import re
import sys

CORE = "/tmp/core"
POINTER_SIZE = 8
WRAPPER_KINDS = {"TYPEDEF", "CONST", "VOLATILE", "RESTRICT", "TYPE_TAG"}

HEADER_RE = re.compile(r"^\[(\d+)\] (\w+) '(.*?)'(.*)$")
MEMBER_RE = re.compile(r"^\t'(.*?)' type_id=(\d+) bits_offset=(\d+)(?: bitfield_size=(\d+))?")
VALUE_RE = re.compile(r"^\t'(.*?)' val=(-?\d+)$")


def parse_dump(path):
    """Parse a bpftool 'format raw' BTF dump into a minimal type table."""
    types = {}
    cur = None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = HEADER_RE.match(line)
        if m:
            tid, kind, name, rest = int(m.group(1)), m.group(2), m.group(3), m.group(4)
            rec = {"id": tid, "kind": kind, "name": name, "members": [],
                   "size": 0, "signed": False, "ref": None, "elems": None, "values": []}
            sm = re.search(r"size=(\d+)", rest)
            if kind in ("INT", "STRUCT", "UNION", "ENUM", "ENUM64", "FLOAT") and sm:
                rec["size"] = int(sm.group(1))
            if kind == "INT":
                em = re.search(r"encoding=\(([^)]*)\)", rest)
                rec["signed"] = bool(em and "signed" in em.group(1))
            if kind in ("ENUM", "ENUM64"):
                rec["signed"] = "kflag=1" in rest
            tm = re.search(r"type_id=(\d+)", rest)
            if tm and kind in WRAPPER_KINDS | {"PTR"}:
                rec["ref"] = int(tm.group(1))
            if kind == "ARRAY":
                am = re.search(r"type_id=(\d+) index_type_id=\d+ nr_elems=(\d+)", rest)
                if am:
                    rec["ref"] = int(am.group(1))
                    rec["elems"] = int(am.group(2))
            types[tid] = rec
            cur = rec
        else:
            mm = MEMBER_RE.match(line)
            if mm and cur is not None and cur["kind"] in ("STRUCT", "UNION"):
                member_name = mm.group(1)
                if member_name == "(anon)":
                    member_name = ""
                cur["members"].append({
                    "name": member_name,
                    "type_id": int(mm.group(2)),
                    "bit_offset": int(mm.group(3)),
                    "bitfield_size": int(mm.group(4) or 0),
                })
                continue
            vm = VALUE_RE.match(line)
            if vm and cur is not None and cur["kind"] in ("ENUM", "ENUM64"):
                cur["values"].append({"name": vm.group(1), "value": int(vm.group(2))})
    return types


def skip_mods(types, type_id):
    seen = set()
    while type_id and type_id not in seen:
        seen.add(type_id)
        t = types.get(type_id)
        if t is None or t["kind"] not in WRAPPER_KINDS:
            return type_id
        type_id = t["ref"] or 0
    return type_id


def resolve_size(types, type_id):
    """libbpf btf__resolve_size for the subset reachable from our fixtures."""
    type_id = skip_mods(types, type_id)
    t = types.get(type_id)
    if t is None:
        return None
    if t["kind"] in ("INT", "STRUCT", "UNION", "ENUM", "ENUM64", "FLOAT"):
        return t["size"]
    if t["kind"] == "PTR":
        return POINTER_SIZE
    if t["kind"] == "ARRAY":
        elem = resolve_size(types, t["ref"])
        return None if elem is None or t["elems"] is None else elem * t["elems"]
    return None


def essential_name(name):
    return (name or "").split("___", 1)[0]


def fields_compatible(local_types, local_id, target_types, target_id):
    """bpf_core_fields_are_compat, simplified to the reachable subset."""
    local_types_visit = 0
    while True:
        local_types_visit += 1
        if local_types_visit > 32:
            return False
        local_id = skip_mods(local_types, local_id)
        target_id = skip_mods(target_types, target_id)
        lt, tt = local_types.get(local_id), target_types.get(target_id)
        if lt is None or tt is None:
            return False
        composite = {"STRUCT", "UNION"}
        if lt["kind"] in composite and tt["kind"] in composite:
            return True
        lk, tk = lt["kind"], tt["kind"]
        if lk != tk and not ({lk, tk} <= {"ENUM", "ENUM64"}):
            return False
        if lk in ("PTR", "FLOAT"):
            return True
        if lk in ("FWD", "ENUM", "ENUM64"):
            ln, tn = essential_name(lt["name"]), essential_name(tt["name"])
            return not ln or not tn or ln == tn
        if lk == "INT":
            return True
        if lk == "ARRAY":
            local_id, target_id = lt["ref"], tt["ref"]
            continue
        return False


def parse_spec(local_types, root_id, access_str):
    """libbpf bpf_core_parse_spec: high-level spec + target-side bit offset."""
    try:
        raw = [int(part) for part in access_str.split(":")]
    except ValueError:
        return None
    if not raw or any(v < 0 for v in raw):
        return None
    spec = []
    id_ = skip_mods(local_types, root_id)
    t = local_types.get(id_)
    if t is None:
        return None
    spec.append({"type_id": id_, "idx": raw[0], "name": None})
    size = resolve_size(local_types, id_)
    if size is None:
        return None
    bit_offset = raw[0] * size * 8
    for idx in raw[1:]:
        id_ = skip_mods(local_types, id_)
        t = local_types.get(id_)
        if t is None:
            return None
        if t["kind"] in ("STRUCT", "UNION"):
            if idx >= len(t["members"]):
                return None
            member = t["members"][idx]
            bit_offset += member["bit_offset"]
            if member["name"]:
                spec.append({"type_id": id_, "idx": idx, "name": member["name"]})
            id_ = member["type_id"]
        elif t["kind"] == "ARRAY":
            if t["elems"] is not None and idx >= t["elems"]:
                return None
            id_ = skip_mods(local_types, t["ref"])
            spec.append({"type_id": id_, "idx": idx, "name": None})
            elem_size = resolve_size(local_types, id_)
            if elem_size is None:
                return None
            bit_offset += idx * elem_size * 8
        else:
            return None
    return {"spec": spec, "bit_offset": bit_offset, "root_type_id": root_id}


def find_target_candidates(target_types, local_root):
    """Named target types with the same essential name and core-compatible kind."""
    name = essential_name(local_root["name"])
    composite = {"STRUCT", "UNION"}
    kinds = {"STRUCT": composite, "UNION": composite, "ENUM": {"ENUM", "ENUM64"},
             "ENUM64": {"ENUM", "ENUM64"}}.get(local_root["kind"], {local_root["kind"]})
    return [t for t in target_types.values()
            if t["name"] and essential_name(t["name"]) == name and t["kind"] in kinds]


def match_member(local_types, local_acc, target_types, target_id, targ_spec):
    """libbpf bpf_core_match_member: name search with anonymous-member descent."""
    target_id = skip_mods(target_types, target_id)
    targ_type = target_types.get(target_id)
    if targ_type is None or targ_type["kind"] not in ("STRUCT", "UNION"):
        return False, None
    local_type = local_types.get(skip_mods(local_types, local_acc["type_id"]))
    if local_type is None or local_acc["idx"] >= len(local_type["members"]):
        return False, None
    local_member = local_type["members"][local_acc["idx"]]
    for i, member in enumerate(targ_type["members"]):
        targ_spec["bit_offset"] += member["bit_offset"]
        if not member["name"]:
            found, next_id = match_member(local_types, local_acc, target_types, member["type_id"], targ_spec)
            if found:
                return True, next_id
        elif member["name"] == local_member["name"]:
            if fields_compatible(local_types, local_member["type_id"], target_types, member["type_id"]):
                targ_spec["spec"].append({"type_id": target_id, "idx": i, "name": member["name"]})
                return True, member["type_id"]
            return False, None
        targ_spec["bit_offset"] -= member["bit_offset"]
    return False, None


def spec_match(local_types, local_spec, target_types, target_root_id):
    """libbpf bpf_core_spec_match for field-based relocations."""
    targ_spec = {"spec": [], "bit_offset": 0, "root_type_id": target_root_id}
    target_id = target_root_id
    for i, local_acc in enumerate(local_spec["spec"]):
        target_id = skip_mods(target_types, target_id)
        if local_acc["name"]:
            found, target_id = match_member(local_types, local_acc, target_types, target_id, targ_spec)
            if not found:
                return None
        else:
            if i > 0:
                t = target_types.get(target_id)
                if t is None or t["kind"] != "ARRAY":
                    return None
                if t["elems"] is not None and local_acc["idx"] >= t["elems"]:
                    return None
                target_id = skip_mods(target_types, t["ref"])
            targ_spec["spec"].append({"type_id": target_id, "idx": local_acc["idx"], "name": None})
            if i > 0:
                size = resolve_size(target_types, target_id)
                if size is None:
                    return None
                targ_spec["bit_offset"] += local_acc["idx"] * size * 8
    return targ_spec


def calc_field(target_types, targ_spec, kind):
    """libbpf bpf_core_calc_field_relo for the supported relocation kinds."""
    if kind == "FIELD_EXISTS":
        return True
    if targ_spec is None:
        return "UNRESOLVED"
    acc = targ_spec["spec"][-1]
    t = target_types.get(skip_mods(target_types, acc["type_id"]))
    if t is None:
        return "UNRESOLVED"
    if not acc["name"]:
        if kind == "FIELD_BYTE_OFFSET":
            return targ_spec["bit_offset"] // 8
        if kind == "FIELD_BYTE_SIZE":
            return resolve_size(target_types, acc["type_id"])
        return "UNRESOLVED"
    if acc["idx"] >= len(t["members"]):
        return "UNRESOLVED"
    member = t["members"][acc["idx"]]
    mt_id = skip_mods(target_types, member["type_id"])
    mt = target_types.get(mt_id)
    if mt is None:
        return "UNRESOLVED"
    bit_off = targ_spec["bit_offset"]
    bit_sz = member["bitfield_size"]
    if bit_sz > 0:
        byte_sz = mt["size"]
        if byte_sz <= 0:
            return "UNRESOLVED"
        byte_off = bit_off // 8 // byte_sz * byte_sz
        while bit_off + bit_sz - byte_off * 8 > byte_sz * 8:
            if byte_sz >= 8:
                return "UNRESOLVED"
            byte_sz *= 2
            byte_off = bit_off // 8 // byte_sz * byte_sz
    else:
        size = resolve_size(target_types, mt_id)
        if size is None:
            return "UNRESOLVED"
        byte_sz = size
        byte_off = bit_off // 8
        bit_sz = byte_sz * 8
    if kind == "FIELD_BYTE_OFFSET":
        return byte_off
    if kind == "FIELD_BYTE_SIZE":
        return byte_sz
    if kind == "FIELD_SIGNED":
        return (mt["kind"] in ("ENUM", "ENUM64") and mt["signed"]) or \
               (mt["kind"] == "INT" and mt["signed"])
    if kind == "FIELD_LSHIFT_U64":
        return 64 - (bit_off + bit_sz - byte_off * 8)
    if kind == "FIELD_RSHIFT_U64":
        return 64 - bit_sz
    return "UNRESOLVED"


def main(root=CORE):
    local_types = parse_dump(f"{root}/local.btf.raw.txt")
    target_types = parse_dump(f"{root}/min.btf.raw.txt")

    from reverse_forge.ebpf_engine import EBPFAnalyzer as E

    local_bytes = open(f"{root}/local.btf", "rb").read()
    local_btf, strings = E._parse_btf(local_bytes)
    ext = E.parse_btf_ext(open(f"{root}/local.btf.ext", "rb").read(), strings)
    target_btf = E.parse_btf(open(f"{root}/min.btf", "rb").read())
    relos = ext["core_relocations"]
    morrow = E.resolve_core_relocations(local_btf, target_btf, relos,
                                        pointer_size=POINTER_SIZE,
                                        target_byteorder="little")

    print(f"Morrow status: {morrow['status']}  resolved={morrow['resolved_count']} "
          f"unresolved={morrow['unresolved_count']} of {morrow['relocation_count']}")
    print(f"{'kind':22} {'access':10} {'Morrow':18} {'oracle':10} verdict")
    agree = mismatch = compared = 0
    for relo, record in zip(relos, morrow["relocations"]):
        kind = relo.get("kind", "?")
        access = relo.get("access_string", "")
        local_root = local_types.get(skip_mods(local_types, int(relo["type_id"])))
        candidates = find_target_candidates(target_types, local_root) if local_root else []
        oracle_value = None
        if kind.startswith("FIELD_"):
            local_spec = parse_spec(local_types, int(relo["type_id"]), access)
            if kind == "FIELD_EXISTS":
                matched = local_spec is not None and any(
                    spec_match(local_types, local_spec, target_types, c["id"]) is not None
                    for c in candidates)
                oracle_value = matched
            elif local_spec is not None:
                values = set()
                for cand in candidates:
                    targ_spec = spec_match(local_types, local_spec, target_types, cand["id"])
                    values.add(calc_field(target_types, targ_spec, kind))
                if len(values) == 1:
                    oracle_value = values.pop()
                elif len(values) > 1:
                    oracle_value = "AMBIGUOUS"
                else:
                    oracle_value = "UNRESOLVED"
        elif kind == "TYPE_ID_LOCAL":
            oracle_value = int(relo["type_id"])
        elif kind in ("TYPE_EXISTS", "TYPE_SIZE", "TYPE_ID_TARGET"):
            if kind == "TYPE_EXISTS":
                oracle_value = bool(candidates)
            elif not candidates:
                oracle_value = "UNRESOLVED"
            else:
                values = {resolve_size(target_types, c["id"]) if kind == "TYPE_SIZE" else c["id"]
                          for c in candidates}
                oracle_value = values.pop() if len(values) == 1 else "AMBIGUOUS"
        elif kind in ("ENUMVAL_EXISTS", "ENUMVAL_VALUE", "ENUMVAL64_EXISTS", "ENUMVAL64_VALUE"):
            index = None
            try:
                parts = [int(part) for part in access.split(":")]
                # libbpf requires exactly one component: the enumerator index.
                index = parts[0] if len(parts) == 1 else None
            except ValueError:
                pass
            local_enum = local_types.get(skip_mods(local_types, int(relo["type_id"])))
            local_values = local_enum["values"] if local_enum else []
            found = []
            if index is not None and index < len(local_values):
                wanted = essential_name(local_values[index]["name"])
                for cand in candidates:
                    found += [v["value"] for v in cand["values"] if essential_name(v["name"]) == wanted]
            if kind.endswith("EXISTS"):
                oracle_value = bool(found)
            elif not found:
                oracle_value = "UNRESOLVED"
            else:
                oracle_value = found[0] if len(set(found)) == 1 else "AMBIGUOUS"
        else:
            continue  # TYPE_MATCHES and unknown kinds are not compared
        compared += 1
        morrow_value = record["value"] if record["status"] == "resolved" else f"UNRESOLVED({record['reason']})"
        verdict = "AGREE" if (morrow_value == oracle_value or
                              (morrow_value is None and oracle_value == "UNRESOLVED")) else "MISMATCH"
        if verdict == "AGREE":
            agree += 1
        else:
            mismatch += 1
        print(f"{kind:22} {access:10} {str(morrow_value):18} {str(oracle_value):10} {verdict}")

    print(f"\ncompared={compared} agree={agree} mismatch={mismatch}")
    print("note: oracle covers libbpf field-relo semantics on bpftool-parsed BTF;")
    print("      it is not kernel verifier equivalence (no program is loaded).")
    return 0 if mismatch == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else CORE))
