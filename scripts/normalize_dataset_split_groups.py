#!/usr/bin/env python3
"""Normalize split groups globally so duplicate artifacts cannot cross data splits."""
from __future__ import annotations
import argparse, hashlib, json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def normalize(check_only: bool=False) -> dict:
    manifest=json.loads((ROOT/"training_data/manifest.json").read_text())
    records_by_file={}; parent={}
    def find(x):
        parent.setdefault(x,x)
        if parent[x]!=x: parent[x]=find(parent[x])
        return parent[x]
    def union(a,b):
        ra,rb=find(a),find(b)
        if ra!=rb:
            lo,hi=sorted((ra,rb)); parent[hi]=lo
    artifact_groups={}
    for version in manifest["versions"]:
        path=ROOT/version["records"]
        rows=[json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        records_by_file[path]=rows
        for row in rows:
            group=row.get("split_group")
            if not isinstance(group,str) or not group: raise ValueError(f"missing_split_group:{row.get('record_id')}")
            find(group)
            artifact_groups.setdefault(row["artifact"]["sha256"],set()).add(group)
    for groups in artifact_groups.values():
        ordered=sorted(groups)
        for group in ordered[1:]: union(ordered[0],group)
    members={}
    for group in parent: members.setdefault(find(group),[]).append(group)
    canonical={group:min(members[find(group)]) for group in parent}
    changed=0
    for path,rows in records_by_file.items():
        for row in rows:
            replacement=canonical[row["split_group"]]
            if row["split_group"]!=replacement:
                row["split_group"]=replacement; changed+=1
        if not check_only:
            path.write_text("".join(json.dumps(row,sort_keys=True,separators=(",",":"))+"\n" for row in rows),encoding="utf-8")
    conflicts={}
    for path,rows in records_by_file.items():
        for row in rows: conflicts.setdefault(row["artifact"]["sha256"],set()).add(row["split_group"])
    unresolved=sum(len(v)>1 for v in conflicts.values())
    if unresolved: raise AssertionError(f"split_group_conflicts_remaining:{unresolved}")
    return {"artifact_hashes":len(conflicts),"original_groups":len(parent),"normalized_groups":len(members),"records_changed":changed,"unresolved_artifact_conflicts":unresolved,"check_only":check_only}
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--check",action="store_true"); args=ap.parse_args()
    result=normalize(args.check); print(json.dumps(result,indent=2,sort_keys=True))
    if args.check and result["records_changed"]: raise SystemExit(1)
if __name__=="__main__": main()
