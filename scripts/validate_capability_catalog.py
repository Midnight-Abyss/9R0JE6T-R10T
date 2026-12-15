#!/usr/bin/env python3
"""Validate Morrow's multi-domain capability catalog."""
import json, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
CATALOG=ROOT/"capabilities"/"catalog.json"
VALID_STATUS={"existing_partial","planned","planned_research","separate_domain"}
VALID_PRIORITY={"P0","P1","P2","P3"}
REQUIRED={"id","kind","name","platform","engine","status","priority","scope"}
def validate(path=CATALOG):
    data=json.loads(Path(path).read_text(encoding="utf-8"))
    errors=[]
    if not isinstance(data,dict) or data.get("schema_version")!="1.0" or not isinstance(data.get("capabilities"),list):
        return ["invalid catalog root/schema"]
    seen=set()
    for i,item in enumerate(data["capabilities"]):
        if not isinstance(item,dict):
            errors.append(f"entry[{i}] is not an object"); continue
        missing=REQUIRED-item.keys()
        if missing:
            errors.append(f"entry[{i}] missing {sorted(missing)}"); continue
        if not all(isinstance(item[k],str) and item[k].strip() for k in REQUIRED):
            errors.append(f"entry[{i}] has blank/non-string required fields")
        if item["id"] in seen: errors.append(f"duplicate id: {item['id']}")
        seen.add(item["id"])
        if item["status"] not in VALID_STATUS: errors.append(f"{item['id']}: invalid status")
        if item["priority"] not in VALID_PRIORITY: errors.append(f"{item['id']}: invalid priority")
        if item["status"]=="existing_partial" and not item.get("evidence"):
            errors.append(f"{item['id']}: existing_partial requires evidence")
        if item["status"]!="existing_partial" and item.get("evidence"):
            errors.append(f"{item['id']}: non-existing entry cannot claim implementation evidence")
    return errors
if __name__=="__main__":
    errors=validate()
    if errors: print("\\n".join(errors)); sys.exit(1)
    data=json.loads(CATALOG.read_text())
    print(f"OK: {len(data['capabilities'])} capability entries; unique IDs; schema valid")

