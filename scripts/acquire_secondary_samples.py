#!/usr/bin/env python3
"""Fetch pinned secondary S-record and XBE samples for static analysis only."""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
import urllib.request

ROOT=pathlib.Path("/home/reforge/morrow-external/secondary-corpus")
UA="Morrow-Research-Corpus/1.0"
SOURCES=[
 ("srec","jack-mil/srec","ea2c397d488c25c284667b3943bbaa7fd38e239f",
  ["hello.s19","lab9.s19","lab10.s19","lab11.s19","lab12.s19"],
  "unknown; repository tree has no LICENSE file; local research only"),
 ("xbe","sp00nznet/xboxrecomp","e71693bb389e604cefd2f39dc35cc18b1a8ff5c2",
  ["tools/conformance/test.xbe"],
  "MIT repository license; binary-level provenance/reuse review required"),
]
records=[]
for domain,repo,commit,paths,license_status in SOURCES:
 for rel in paths:
  url=f"https://raw.githubusercontent.com/{repo}/{commit}/{rel}"
  req=urllib.request.Request(url,headers={"User-Agent":UA})
  with urllib.request.urlopen(req,timeout=120) as response:
   if response.status!=200: raise RuntimeError(f"HTTP {response.status}: {url}")
   body=response.read()
  dest=ROOT/domain/rel
  dest.parent.mkdir(parents=True,exist_ok=True)
  dest.write_bytes(body)
  records.append({"domain":domain,"source_repo":repo,"source_commit":commit,
   "source_path":rel,"source_url":url,"bytes":len(body),
   "sha256":hashlib.sha256(body).hexdigest(),"license_status":license_status,
   "execution_status":"not_executed"})
manifest={"schema_version":"1.0","collected_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
 "policy":"Pinned upstream samples; static inspection only; no target execution.",
 "record_count":len(records),"records":records}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"root":str(ROOT),"record_count":len(records)},indent=2))
