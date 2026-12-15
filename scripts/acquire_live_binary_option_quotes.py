#!/usr/bin/env python3
"""Acquire a live Yahoo option-chain snapshot and derive explicit digital payoff scenarios.

Yahoo's public options endpoint is unofficial and subject to its terms/rate limits.
The collected contracts are ordinary listed options, not traded binary-option contracts.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import http.cookiejar
import json
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO_ROOT))
from reverse_forge.domain_data_engine import BinaryDomainEngine

ROOT=pathlib.Path("/home/reforge/morrow-external/domain-data/binary-options-live")
ROOT.mkdir(parents=True,exist_ok=True)
SYMBOL="SPY"
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130 Safari/537.36"
jar=http.cookiejar.CookieJar()
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
opener.addheaders=[("User-Agent",UA),("Accept","application/json,text/plain,*/*"),("Accept-Language","en-US,en;q=0.9")]

def request(url,timeout=45):
    req=urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"application/json,text/plain,*/*","Referer":"https://finance.yahoo.com/"})
    with opener.open(req,timeout=timeout) as response:
        body=response.read()
        return body,response.status,response.headers.get("Content-Type","")

# Yahoo's options endpoint currently uses a cookie + crumb flow.
try:
    request("https://fc.yahoo.com",timeout=20)
except urllib.error.HTTPError:
    pass
crumb_raw,crumb_status,crumb_type=request("https://query1.finance.yahoo.com/v1/test/getcrumb",timeout=30)
crumb=crumb_raw.decode("utf-8").strip()
if not crumb or len(crumb)>256 or "\n" in crumb:
    raise RuntimeError("yahoo_crumb_invalid")
url="https://query1.finance.yahoo.com/v7/finance/options/"+urllib.parse.quote(SYMBOL)+"?"+urllib.parse.urlencode({"crumb":crumb})
last_error=None
for attempt in range(3):
    try:
        raw,status,content_type=request(url,timeout=60)
        break
    except (urllib.error.URLError,TimeoutError,urllib.error.HTTPError) as exc:
        last_error=exc
        if attempt==2: raise RuntimeError(f"yahoo_options_fetch_failed:{last_error}")
        time.sleep(2**attempt)
payload=json.loads(raw)
chain=payload.get("optionChain",{}).get("result") or []
if not chain:
    raise RuntimeError(f"yahoo_options_empty:{payload.get('optionChain',{}).get('error')}")
root=chain[0]
quote=root.get("quote") or {}
spot=quote.get("regularMarketPrice") or quote.get("regularMarketPreviousClose")
if not isinstance(spot,(int,float)) or spot<=0:
    raise RuntimeError("underlying_spot_missing")
option_groups=root.get("options") or []
if not option_groups:
    raise RuntimeError("option_chain_has_no_expiry_group")
group=option_groups[0]
expiry=group.get("expirationDate")
contracts=[]
for side,key in (("CALL","calls"),("PUT","puts")):
    candidates=[]
    for item in group.get(key,[]):
        strike=item.get("strike")
        bid=item.get("bid")
        ask=item.get("ask")
        if not isinstance(strike,(int,float)) or strike<=0:
            continue
        if not isinstance(bid,(int,float)) or not isinstance(ask,(int,float)) or bid<0 or ask<bid:
            continue
        candidates.append(item)
    candidates.sort(key=lambda x:(abs(float(x["strike"])-float(spot)),-int(x.get("openInterest") or 0),-int(x.get("volume") or 0)))
    for item in candidates[:5]:
        strike=float(item["strike"])
        scenarios=[]
        for terminal in (strike*0.99,strike*1.01):
            payoff=BinaryDomainEngine.binary_option_payoff(
                spot=terminal,strike=strike,direction=side,payout=1.0,premium=0.0
            )
            scenarios.append({"terminal_price":terminal,"payout_unit":1.0,
                              "premium_assumption":0.0,"payoff":payoff,
                              "label_kind":"deterministic_synthetic_digital_payoff"})
        contracts.append({
            "symbol":SYMBOL,"expiration_epoch":expiry,"side":side,
            "contract_symbol":item.get("contractSymbol"),"strike":strike,
            "currency":item.get("currency"),"bid":item.get("bid"),"ask":item.get("ask"),
            "last_price":item.get("lastPrice"),"volume":item.get("volume"),
            "open_interest":item.get("openInterest"),
            "implied_volatility":item.get("impliedVolatility"),
            "last_trade_epoch":item.get("lastTradeDate"),
            "underlying_spot":float(spot),"scenarios":scenarios,
            "market_source":"Yahoo Finance public options chain",
            "execution_status":"not_executed"
        })
if len(contracts)<10:
    raise RuntimeError(f"insufficient_liquid_contracts:{len(contracts)}")
contracts=contracts[:10]
timestamp=dt.datetime.now(dt.timezone.utc).isoformat()
raw_path=ROOT/f"{SYMBOL.lower()}_options_chain.json"
raw_path.write_bytes(raw)
jsonl_path=ROOT/"binary_option_live_observations.jsonl"
jsonl_path.write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in contracts))
manifest={
 "schema_version":"1.0","collected_at_utc":timestamp,"collection_mode":"live_http",
 "domain":"binary_options","symbol":SYMBOL,"underlying_spot":spot,
 "expiration_epoch":expiry,"records":len(contracts),
 "raw_snapshot":{"file":raw_path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
                 "http_status":status,"content_type":content_type,"url":url.split("?")[0]},
 "normalized_jsonl":{"file":jsonl_path.name,"bytes":jsonl_path.stat().st_size,
                     "sha256":hashlib.sha256(jsonl_path.read_bytes()).hexdigest()},
 "source_terms":"Yahoo Finance terms apply; local research only pending review; redistribution not cleared.",
 "semantic_warning":"Observed contracts are ordinary calls/puts. Binary/cash-or-nothing payoff scenarios are deterministic derived labels with unit payout and zero premium assumption; they are not observed binary-option quotes or pricing.",
 "training_readiness":{"records_unreviewed":True,"fine_tuning_allowed":False,
                       "security_labels":"none","reason":"Financial observations and deterministic payoff scenarios are not vulnerability labels."}
}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"manifest":str(ROOT/"manifest.json"),"jsonl":str(jsonl_path),
 "records":len(contracts),"spot":spot,"expiry_epoch":expiry,
 "raw_sha256":manifest["raw_snapshot"]["sha256"],
 "normalized_sha256":manifest["normalized_jsonl"]["sha256"]},indent=2))
