from reverse_forge.control_flow_recovery import recover_control_flow

def a(name,va,**kw):
    return {"name":name,"va":va,"size":32,"cfg":[],"call_site_analysis":{"sites":[]} ,**kw}

def test_direct_and_validated_indirect_edges():
    caller=a("caller","0x1000",call_site_analysis={"sites":[
      {"va":"0x1005","resolution":"direct_address","target_va":"0x2000"},
      {"va":"0x1010","resolution":"validated_function_entry","target_va":"0x3000"}]})
    r=recover_control_flow([caller,a("direct","0x2000"),a("indirect","0x3000")])
    assert {(e["kind"],e["callee"]) for e in r["edges"]}=={("direct_call","direct"),("validated_indirect_call","indirect")}

def test_unverified_executable_target_is_candidate_not_edge():
    x=a("caller","0x1000",call_site_analysis={"sites":[
      {"va":"0x1005","resolution":"executable_address_not_verified_function_entry","target_va":"0x4000"}]})
    r=recover_control_flow([x]); assert not r["edges"] and r["summary"]["indirect_candidate_count"]==1

def test_cfg_reports_reachability_and_bad_edges():
    x=a("caller","0x1000",cfg=[{"addr":"0x1000","successors":["0x1010","0x9999"]},
      {"addr":"0x1010","successors":[]},{"addr":"0x1020","successors":[]}])
    c=recover_control_flow([x])["cfg_reports"][0]
    assert c["reachable_block_count"]==2 and c["unreachable_blocks"]==["0x1020"] and c["invalid_successor_count"]==1

def test_tail_calls_and_recursive_scc():
    x=a("a","0x1000",instructions=[{"va":"0x1010","mnem":"jmp","branch_target":"0x2000"}])
    y=a("b","0x2000",call_site_analysis={"sites":[{"va":"0x2005","resolution":"direct_address","target_va":"0x1000"}]})
    r=recover_control_flow([x,y])
    assert {e["kind"] for e in r["edges"]}=={"tail_call","direct_call"}
    assert r["recursive_components"]==[["a","b"]]

def test_unresolved_indirect_call_remains_unresolved():
    x=a("caller","0x1000",call_site_analysis={"sites":[{"va":"0x1005","resolution":"unresolved_indirect","operand":"[rax]"}]})
    r=recover_control_flow([x])
    assert r["summary"]["unresolved_call_site_count"]==1 and not r["edges"]
