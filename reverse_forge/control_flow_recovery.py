from collections import defaultdict, deque

def _addr(v):
    if isinstance(v, bool) or v is None: return None
    if isinstance(v, int): return v if v >= 0 else None
    s=str(v).strip().lower()
    try: return int(s,16 if s.startswith("0x") else 10)
    except ValueError: return None

def _scc(nodes, edges):
    g={n:set() for n in nodes}
    for e in edges:
        if e["caller"] in g and e["callee"] in g: g[e["caller"]].add(e["callee"])
    ix,st,on,idx,lo,out=0,[],set(),{}, {},[]
    def visit(v):
        nonlocal ix
        idx[v]=lo[v]=ix; ix+=1; st.append(v); on.add(v)
        for w in sorted(g[v]):
            if w not in idx: visit(w); lo[v]=min(lo[v],lo[w])
            elif w in on: lo[v]=min(lo[v],idx[w])
        if lo[v]==idx[v]:
            c=[]
            while st:
                x=st.pop(); on.remove(x); c.append(x)
                if x==v: break
            if len(c)>1 or v in g[v]: out.append(sorted(c))
    for v in sorted(g):
        if v not in idx: visit(v)
    return sorted(out)

def recover_control_flow(analyses):
    """Recover only direct or independently validated function-entry call edges."""
    valid=[a for a in analyses if isinstance(a,dict) and a.get("status")!="FAILED"]
    by_va,nodes={},[]
    for a in valid:
        name=str(a.get("name") or ""); va=_addr(a.get("va",a.get("addr")))
        if name:
            nodes.append({"name":name,"va":hex(va) if va is not None else None})
            if va is not None: by_va[va]=name
    edges,candidates,unresolved,imports,seen,cfgs=[],[],[],[],set(),[]
    def add(caller,callee,kind,site,evidence):
        key=(caller,callee,kind,str(site))
        if key not in seen:
            seen.add(key); edges.append({"caller":caller,"callee":callee,"kind":kind,
                "call_site_va":site,"confidence":"high","evidence":evidence,"static_only":True})
    for a in valid:
        caller=str(a.get("name") or "")
        if not caller: continue
        start,size=_addr(a.get("va",a.get("addr"))),_addr(a.get("size")) or 0
        blocks=a.get("cfg") if isinstance(a.get("cfg"),list) else []
        addrs={_addr(b.get("addr")) for b in blocks if isinstance(b,dict)}; addrs.discard(None)
        graph,cfg_edges,bad=defaultdict(set),[],[]
        for b in blocks:
            if not isinstance(b,dict): continue
            src=_addr(b.get("addr"))
            if src is None: continue
            for raw in b.get("successors",[]) or []:
                dst=_addr(raw)
                if dst is None or dst not in addrs: bad.append({"from":hex(src),"to":raw})
                else: graph[src].add(dst); cfg_edges.append({"from":hex(src),"to":hex(dst)})
        entry=min(addrs) if addrs else None
        reached,q=set(),deque([entry] if entry is not None else [])
        while q:
            cur=q.popleft()
            if cur in reached: continue
            reached.add(cur); q.extend(sorted(graph.get(cur,set())-reached))
        cfgs.append({"function":caller,"block_count":len(addrs),"edge_count":len(cfg_edges),
            "entry_block":hex(entry) if entry is not None else None,"reachable_block_count":len(reached),
            "unreachable_blocks":[hex(x) for x in sorted(addrs-reached)],
            "invalid_successor_count":len(bad),"invalid_successors":bad[:32],"static_only":True})
        cr=a.get("call_site_analysis") or {}
        for site in cr.get("sites",[]) if isinstance(cr,dict) else []:
            if not isinstance(site,dict): continue
            status=str(site.get("resolution") or "unknown")
            target=_addr(site.get("target_va")); callee=by_va.get(target) if target is not None else None
            siteva=site.get("va")
            if status=="direct_address":
                if callee: add(caller,callee,"direct_call",siteva,"direct target equals recovered function entry")
                else: unresolved.append({"caller":caller,"call_site_va":siteva,"resolution":status,"target_va":site.get("target_va")})
            elif status=="validated_function_entry":
                if callee: add(caller,callee,"validated_indirect_call",siteva,"target validated against executable mapping and recovered function starts")
                else: unresolved.append({"caller":caller,"call_site_va":siteva,"resolution":status,"target_va":site.get("target_va")})
            elif status=="executable_address_not_verified_function_entry":
                candidates.append({"caller":caller,"call_site_va":siteva,"target_va":site.get("target_va"),
                                   "kind":"indirect_target_candidate","confidence":site.get("confidence","medium")})
            elif status=="relocation_resolved_got_symbol" and site.get("symbol"):
                imports.append({"caller":caller,"call_site_va":siteva,"symbol":str(site["symbol"])})
            else: unresolved.append({"caller":caller,"call_site_va":siteva,"resolution":status,"operand":site.get("operand")})
        for ins in a.get("instructions",[]) or []:
            if not isinstance(ins,dict) or str(ins.get("mnem") or "").lower() not in {"jmp","jmpq","b"}: continue
            target=_addr(ins.get("branch_target")); callee=by_va.get(target) if target is not None else None
            if callee and (start is None or not start<=target<start+size):
                add(caller,callee,"tail_call",ins.get("va"),"unconditional branch target equals recovered function entry")
    counts=defaultdict(int)
    for e in edges: counts[e["kind"]]+=1
    components=_scc((n["name"] for n in nodes),edges)
    return {"schema_version":1,"nodes":nodes,"edges":sorted(edges,key=lambda e:(e["caller"],e["callee"],e["kind"],str(e["call_site_va"]))),
        "cfg_reports":sorted(cfgs,key=lambda x:x["function"]),"indirect_target_candidates":candidates,
        "unresolved_call_sites":unresolved,"resolved_import_calls":imports,"recursive_components":components,
        "summary":{"function_count":len(nodes),"call_edge_count":len(edges),"edge_counts_by_kind":dict(sorted(counts.items())),
            "cfg_function_count":len(cfgs),"unresolved_call_site_count":len(unresolved),"indirect_candidate_count":len(candidates),
            "resolved_import_call_count":len(imports),"recursive_component_count":len(components)},
        "limitations":["Only exact direct targets and validated indirect function entries become graph edges.",
            "Executable targets without recovered function boundaries remain candidates.",
            "Tail-call recovery requires an unconditional branch target matching a recovered function start.",
            "CFG reachability is limited to decoded basic blocks supplied by the function analyzer.",
            "Static graph edges do not prove runtime execution, argument flow, or taint propagation."]}
