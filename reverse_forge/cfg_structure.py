"""Bounded CFG dominator, postdominator, natural-loop, and switch-candidate analysis."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


def _address(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    raw = str(value).strip().lower()
    try:
        return int(raw, 16 if raw.startswith("0x") else 10)
    except ValueError:
        return None


def _hex(value: int) -> str:
    return hex(value)


def analyze_cfg_structure(
    cfg_blocks: List[Dict[str, Any]],
    entry: Any = None,
    max_blocks: int = 2000,
    cancel_check: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    """Compute deterministic CFG structure facts without executing the target.

    Dominators and postdominators are exact for the supplied finite CFG. Natural
    loops are identified only from backedges whose destination dominates source.
    Switch results are candidates based on a common postdominator, not source
    language proof.
    """
    if isinstance(max_blocks, bool) or not isinstance(max_blocks, int) or max_blocks < 1:
        raise ValueError("max_blocks must be a positive integer")
    if not isinstance(cfg_blocks, list):
        raise ValueError("cfg_blocks must be a list")
    if len(cfg_blocks) > max_blocks:
        raise ValueError(f"CFG exceeds the {max_blocks}-block limit")

    def checkpoint() -> None:
        if cancel_check is not None:
            cancel_check()

    checkpoint()
    blocks: Dict[int, Dict[str, Any]] = {}
    for block in cfg_blocks:
        checkpoint()
        if not isinstance(block, dict):
            continue
        address = _address(block.get("addr"))
        if address is None:
            continue
        if address in blocks:
            raise ValueError(f"duplicate CFG block address: {_hex(address)}")
        blocks[address] = block

    if not blocks:
        return {
            "schema_version": 1,
            "status": "empty",
            "entry": None,
            "summary": {"block_count": 0, "reachable_blocks": 0, "edge_count": 0,
                        "branch_count": 0, "backedge_count": 0, "natural_loop_count": 0,
                        "switch_candidate_count": 0},
            "dominators": {}, "immediate_dominators": {},
            "postdominators": {}, "immediate_postdominators": {},
            "backedges": [], "natural_loops": [], "switch_candidates": [],
            "invalid_successors": [],
        }

    entry_address = _address(entry)
    if entry_address not in blocks:
        entry_address = min(blocks)

    successors: Dict[int, Set[int]] = {address: set() for address in blocks}
    predecessors: Dict[int, Set[int]] = {address: set() for address in blocks}
    invalid_successors = []
    edge_count = 0
    for address, block in sorted(blocks.items()):
        checkpoint()
        raw_successors = block.get("successors", []) or []
        if not isinstance(raw_successors, list):
            invalid_successors.append({"from": _hex(address), "to": raw_successors})
            continue
        for raw_target in raw_successors:
            target = _address(raw_target.get("addr") if isinstance(raw_target, dict) else raw_target)
            if target not in blocks:
                invalid_successors.append({"from": _hex(address), "to": raw_target})
                continue
            if target not in successors[address]:
                successors[address].add(target)
                predecessors[target].add(address)
                edge_count += 1

    reachable: Set[int] = set()
    queue = deque([entry_address])
    while queue:
        checkpoint()
        current = queue.popleft()
        if current in reachable:
            continue
        reachable.add(current)
        queue.extend(sorted(successors[current] - reachable))

    nodes = sorted(reachable)
    reachable_preds = {node: predecessors[node] & reachable for node in nodes}
    reachable_succs = {node: successors[node] & reachable for node in nodes}

    dominators: Dict[int, Set[int]] = {
        node: ({node} if node == entry_address else set(reachable)) for node in nodes
    }
    changed = True
    while changed:
        checkpoint()
        changed = False
        for node in nodes:
            checkpoint()
            if node == entry_address:
                continue
            preds = sorted(reachable_preds[node])
            common = set.intersection(*(dominators[pred] for pred in preds)) if preds else set()
            updated = {node} | common
            if updated != dominators[node]:
                dominators[node] = updated
                changed = True

    immediate_dominators: Dict[int, Optional[int]] = {entry_address: None}
    for node in nodes:
        checkpoint()
        if node == entry_address:
            continue
        strict = dominators[node] - {node}
        immediate_dominators[node] = (
            max(strict, key=lambda candidate: (len(dominators[candidate]), -candidate))
            if strict else None
        )

    exits = {node for node in nodes if not reachable_succs[node]}
    can_reach_exit = set(exits)
    queue = deque(sorted(exits))
    while queue:
        checkpoint()
        current = queue.popleft()
        for pred in sorted(reachable_preds[current] - can_reach_exit):
            can_reach_exit.add(pred)
            queue.append(pred)

    postdominators: Dict[int, Set[int]] = {}
    for node in nodes:
        if node in exits:
            postdominators[node] = {node}
        elif node in can_reach_exit:
            postdominators[node] = set(can_reach_exit)
        else:
            postdominators[node] = set()
    changed = True
    while changed and can_reach_exit:
        checkpoint()
        changed = False
        for node in sorted(can_reach_exit):
            checkpoint()
            if node in exits:
                continue
            succs = sorted(reachable_succs[node] & can_reach_exit)
            common = set.intersection(*(postdominators[succ] for succ in succs)) if succs else set()
            updated = {node} | common
            if updated != postdominators[node]:
                postdominators[node] = updated
                changed = True

    immediate_postdominators: Dict[int, Optional[int]] = {}
    for node in nodes:
        strict = postdominators[node] - {node}
        immediate_postdominators[node] = (
            max(strict, key=lambda candidate: (len(postdominators[candidate]), -candidate))
            if strict else None
        )

    backedges = []
    loops_by_header: Dict[int, Dict[str, Any]] = {}
    for source in nodes:
        checkpoint()
        for target in sorted(reachable_succs[source]):
            if target not in dominators[source]:
                continue
            backedges.append({"from": _hex(source), "to": _hex(target)})
            loop = loops_by_header.setdefault(target, {"header": target, "latches": set(), "nodes": {target}})
            loop["latches"].add(source)
            loop["nodes"].add(source)
            work = [source]
            while work:
                checkpoint()
                current = work.pop()
                for pred in sorted(reachable_preds[current]):
                    if pred not in loop["nodes"]:
                        loop["nodes"].add(pred)
                        if pred != target:
                            work.append(pred)

    natural_loops = []
    for header, loop in sorted(loops_by_header.items()):
        loop_nodes = loop["nodes"]
        exits_from_loop = sorted(
            (source, target)
            for source in loop_nodes
            for target in reachable_succs[source]
            if target not in loop_nodes
        )
        natural_loops.append({
            "header": _hex(header),
            "latches": [_hex(value) for value in sorted(loop["latches"])],
            "nodes": [_hex(value) for value in sorted(loop_nodes)],
            "exit_edges": [{"from": _hex(source), "to": _hex(target)} for source, target in exits_from_loop],
        })

    switch_candidates = []
    for node in nodes:
        succs = sorted(reachable_succs[node])
        if len(succs) < 3:
            continue
        common = set.intersection(*(postdominators[succ] for succ in succs)) if all(
            postdominators[succ] for succ in succs
        ) else set()
        if common:
            join = max(common, key=lambda candidate: (len(postdominators[candidate]), -candidate))
            switch_candidates.append({
                "dispatch_block": _hex(node),
                "case_edge_count": len(succs),
                "common_postdominator": _hex(join),
                "confidence": "structural_candidate",
                "evidence": "three_or_more_successors_share_a_postdominator",
            })

    def serialize_sets(values: Dict[int, Set[int]]) -> Dict[str, List[str]]:
        return {_hex(node): [_hex(value) for value in sorted(values[node])] for node in nodes}

    return {
        "schema_version": 1,
        "status": "analyzed",
        "entry": _hex(entry_address),
        "summary": {
            "block_count": len(blocks),
            "reachable_blocks": len(reachable),
            "unreachable_blocks": len(blocks) - len(reachable),
            "edge_count": edge_count,
            "branch_count": sum(len(reachable_succs[node]) > 1 for node in nodes),
            "exit_count": len(exits),
            "blocks_reaching_exit": len(can_reach_exit),
            "backedge_count": len(backedges),
            "natural_loop_count": len(natural_loops),
            "switch_candidate_count": len(switch_candidates),
            "invalid_successor_count": len(invalid_successors),
        },
        "dominators": serialize_sets(dominators),
        "immediate_dominators": {
            _hex(node): _hex(parent) if parent is not None else None
            for node, parent in sorted(immediate_dominators.items())
        },
        "postdominators": serialize_sets(postdominators),
        "immediate_postdominators": {
            _hex(node): _hex(parent) if parent is not None else None
            for node, parent in sorted(immediate_postdominators.items())
        },
        "backedges": backedges,
        "natural_loops": natural_loops,
        "switch_candidates": switch_candidates,
        "invalid_successors": invalid_successors[:128],
        "limitations": [
            "Dominators/postdominators describe only the supplied recovered CFG; missing edges or blocks can change the result.",
            "Natural loops require a backedge whose destination dominates its source; irreducible SCCs are not structured as natural loops.",
            "Switch candidates are structural heuristics, not proof of a source-language switch statement.",
            "Postdominators are computed only for blocks that can reach a represented CFG exit.",
        ],
    }
