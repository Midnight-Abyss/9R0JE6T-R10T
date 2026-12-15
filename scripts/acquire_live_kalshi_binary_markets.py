#!/usr/bin/env python3
"""Acquire public Kalshi yes/no market snapshots as live binary-outcome data.

Read-only public market-data requests only. No authentication, orders, or trading actions.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import pathlib
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT=pathlib.Path("/home/reforge/morrow-external/domain-data/kalshi-binary-live")
ROOT.mkdir(parents=True,exist_ok=True)
BASE="https://api.elections.kalshi.com/trade-api/v2"
UA="Morrow-Research-Corpus/1.0 (read-only public market data)"
url=BASE+"/markets?"+urllib.parse.urlencode({
 "status":"open","limit":1000,"mve_filter":"exclude"
})
req=urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"application/json"})
last_error=None
for attempt in range(3):
    try:
        with urllib.request.urlopen(req,timeout=90) as response:
            raw=response.read()
            status=response.status
            content_type=response.headers.get("Content-Type","")
        break
    except (urllib.error.URLError,TimeoutError,urllib.error.HTTPError) as exc:
        last_error=exc
        if attempt==2:
            raise RuntimeError(f"kalshi_market_fetch_failed:{last_error}")
        time.sleep(2**attempt)
payload=json.loads(raw)
markets=payload.get("markets")
if not isinstance(markets,list):
    raise RuntimeError("kalshi_response_missing_markets")
excluded=("election","president","senate","congress","governor","politician","game","overtime","tie","winner","score","goal","match","team","champion","quarter","inning","set")
selected=[]
seen_events=set()\nseen_titles=set()
for market in markets:
    title=str(market.get("title") or "")
    if any(word in title.lower() for word in excluded):
        continue
    event=market.get("event_ticker") or market.get("ticker")
    if event in seen_events or title in seen_titles:
        continue
    def price(key, fallback=None):
        value=market.get(key)
        if value in (None,""):
            value=fallback
        try:
            value=float(value)
        except (TypeError,ValueError):
            return None
        return value if 0.0<=value<=1.0 else None
    yes_bid=price("yes_bid_dollars")
    yes_ask=price("yes_ask_dollars", None if market.get("no_bid_dollars") is None else 1.0-float(market["no_bid_dollars"]))
    no_bid=price("no_bid_dollars")
    no_ask=price("no_ask_dollars", None if market.get("yes_bid_dollars") is None else 1.0-float(market["yes_bid_dollars"]))
    if yes_ask is None or no_ask is None:
        continue
    if yes_bid is not None and yes_ask<yes_bid:
        continue
    if no_bid is not None and no_ask<no_bid:
        continue
    yes_win={"in_the_money":True,"gross_payout":1.0,"net_pnl":1.0-yes_ask,"direction":"CALL","settlement":"cash_or_nothing"}
    yes_lose={"in_the_money":False,"gross_payout":0.0,"net_pnl":-yes_ask,"direction":"CALL","settlement":"cash_or_nothing"}
    no_win={"in_the_money":True,"gross_payout":1.0,"net_pnl":1.0-no_ask,"direction":"PUT","settlement":"cash_or_nothing"}
    no_lose={"in_the_money":False,"gross_payout":0.0,"net_pnl":-no_ask,"direction":"PUT","settlement":"cash_or_nothing"}
    selected.append({
      "domain":"binary_options","market_ticker":market.get("ticker"),
      "event_ticker":event,"title":title,"status":market.get("status"),
      "close_time":market.get("close_time"),"expiration_time":market.get("expiration_time"),
      "yes_bid":yes_bid,"yes_ask":yes_ask,"no_bid":no_bid,"no_ask":no_ask,
      "last_price":price("last_price_dollars"),"volume_24h":market.get("volume_24h_fp"),
      "open_interest":market.get("open_interest_fp"),
      "yes_midpoint":None if yes_bid is None else (yes_bid+yes_ask)/2,
      "no_midpoint":None if no_bid is None else (no_bid+no_ask)/2,
      "binary_payoff_scenarios":{
        "yes_position":{"entry_premium":yes_ask,"payout_if_yes":1.0,"payout_if_no":0.0,
                        "if_yes":yes_win,"if_no":yes_lose},
        "no_position":{"entry_premium":no_ask,"payout_if_yes":0.0,"payout_if_no":1.0,
                       "if_yes":no_lose,"if_no":no_win}
      },
      "source":"Kalshi public Trade API v2 market-data endpoint",
      "observed_at_utc":dt.datetime.now(dt.timezone.utc).isoformat(),
      "execution_status":"not_executed","orders_placed":False
    })
    seen_events.add(event)
    seen_titles.add(title)
    if len(selected)>=10:
        break
if len(selected)<10:
    raise RuntimeError(f"insufficient_distinct_markets_with_quotes:{len(selected)}")
timestamp=dt.datetime.now(dt.timezone.utc).isoformat()
raw_path=ROOT/"open_markets_raw.json"
raw_path.write_bytes(raw)
jsonl_path=ROOT/"binary_option_live_markets.jsonl"
jsonl_path.write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in selected))
manifest={
 "schema_version":"1.0","collected_at_utc":timestamp,"collection_mode":"live_http",
 "source":"Kalshi public Trade API v2","endpoint":url,"http_status":status,
 "content_type":content_type,"domain":"binary_options","record_count":len(selected),
 "raw_snapshot":{"file":raw_path.name,"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()},
 "normalized_jsonl":{"file":jsonl_path.name,"bytes":jsonl_path.stat().st_size,
                     "sha256":hashlib.sha256(jsonl_path.read_bytes()).hexdigest()},
 "semantics":"These are real cash-settled yes/no event contracts, a direct binary-outcome data source. They are not conventional exchange-listed call/put options.",
 "payoff_semantics":"Derived deterministic yes/no payoff scenarios use the observed ask as entry premium and $1 settlement value. They are calculated labels, not observed final outcomes.",
 "source_terms":"Kalshi public market data; terms and redistribution rights require review; local research only.",
 "training_readiness":{"records_unreviewed":True,"fine_tuning_allowed":False,
                       "security_labels":"none","reason":"Financial market observations are not vulnerability labels."},
 "markets":[{"ticker":x["market_ticker"],"event_ticker":x["event_ticker"],"title":x["title"]} for x in selected]
}
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n")
print(json.dumps({"manifest":str(ROOT/"manifest.json"),"jsonl":str(jsonl_path),
 "records":len(selected),"raw_sha256":manifest["raw_snapshot"]["sha256"],
 "normalized_sha256":manifest["normalized_jsonl"]["sha256"],
 "titles":[x["title"] for x in selected]},indent=2))
