#!/usr/bin/env python3
"""Acquire and statically parse a diverse, commit-pinned S-record corpus."""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
import sys
import urllib.request

REPO_ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO_ROOT))
from reverse_forge.firmware_record_engine import parse_motorola_srec, FirmwareRecordError

ROOT=pathlib.Path("/home/reforge/morrow-external/srec-diverse")
SAMPLES=[
 ("markqvist/MicroModem","8d66322629f8957fd90d7aeeb16fc065f71c8304","images/Modem.s19","NOASSERTION"),
 ("ukign/UDSDemo","a6c9713873e49af6dd21765209f2cd0de124066c","bin/Project.abs.s19","Apache-2.0"),
 ("semerad/gt3b","6977fb77031392c8e370d090e2630a632c9a2409","Releases/gt3b-0.6.1.s19","GPL-3.0"),
 ("ZiB/STM8S-USB","1844b1bc4d40433e264c68cd51c8f76a3d349eb6","target/target.s19","GPL-2.0"),
 ("turbo9team/turbo9","158cd1b68e43cdecac037939c7f50c7b77ebbdbc","asm/sim_boot.s19","NOASSERTION"),
 ("turbo9team/turbo9","158cd1b68e43cdecac037939c7f50c7b77ebbdbc","asm/turbo_boot.s19","NOASSERTION"),
 ("turbo9team/turbo9","158cd1b68e43cdecac037939c7f50c7b77ebbdbc","asm/byte_sieve_6809.s19","NOASSERTION"),
 ("74hc595/Ultim809","9c81cb300499b9c02ee9fd717130826c3c4ab7ad","code/rom/rom.s19","unknown"),
 ("douggilliland/Retro-Computers","39f0de2bdf5cb93888f7bc90ad69e3cfeeba5adf","6809/examples/ex1.s19","unknown"),
 ("douggilliland/Retro-Computers","39f0de2bdf5cb93888f7bc90ad69e3cfeeba5adf","6809/examples/ex2.s19","unknown"),
 ("douggilliland/Retro-Computers","39f0de2bdf5cb93888f7bc90ad69e3cfeeba5adf","6809/examples/ex8.s19","unknown"),
]
records=[]
for repo,commit,rel,license_id in SAMPLES:
 url=f"https://raw.githubusercontent.com/{repo}/{commit}/{rel}"
 req=urllib.request.Request(url,headers={"User-Agent":"Morrow-Research-Corpus/1.0"})
 with urllib.request.urlopen(req,timeout=120) as response: body=response.read()
 name=repo.replace("/","__")+"__"+pathlib.PurePosixPath(rel).name
 ROOT.mkdir(parents=True,exist_ok=True)
 (ROOT/name).write_bytes(body)
 item={"file":name,"domain":"srec","source_repo":repo,"source_commit":commit,
  "source_path":rel,"source_url":url,"bytes":len(body),"sha256":hashlib.sha256(body).hexdigest(),
  "repository_license":license_id,"redistribution_status":"not established; local research copy only",
  "execution_status":"not_executed"}
 try:
  report=parse_motorola_srec(body.decode("ascii"))
  item["morrow_result"]={"accepted":True,"record_count":report.record_count,
   "data_record_count":report.data_record_count,"data_bytes":report.data_bytes,
   "segment_count":len(report.segments),"start_address":report.start_address}
 except (UnicodeDecodeError,FirmwareRecordError) as exc:
  item["morrow_result"]={"accepted":False,"error":str(exc)}
 records.append(item)
manifest={"schema_version":"1.0","collected_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
 "collection_method":"HTTPS fetch from pinned Git commits",
 "policy":"Static parsing only. Repository license metadata is not a substitute for binary provenance or redistribution review.",
 "record_count":len(records),"accepted_count":sum(r["morrow_result"]["accepted"] for r in records),
 "records":records}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"root":str(ROOT),"record_count":len(records),"accepted_count":manifest["accepted_count"],
 "bytes":sum(x["bytes"] for x in records),"unique_sha256":len({x["sha256"] for x in records})},indent=2))
