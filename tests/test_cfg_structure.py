import pytest

from reverse_forge.cfg_structure import analyze_cfg_structure


def test_diamond_computes_immediate_dominator_and_postdominator():
    cfg = [
        {"addr": "0x1", "successors": ["0x2", "0x3"]},
        {"addr": "0x2", "successors": ["0x4"]},
        {"addr": "0x3", "successors": ["0x4"]},
        {"addr": "0x4", "successors": []},
    ]
    result = analyze_cfg_structure(cfg, entry="0x1")
    assert result["immediate_dominators"]["0x4"] == "0x1"
    assert result["immediate_postdominators"]["0x1"] == "0x4"
    assert result["summary"]["branch_count"] == 1
    assert result["summary"]["exit_count"] == 1


def test_loop_backedge_and_natural_loop_are_recovered():
    cfg = [
        {"addr": "0x10", "successors": ["0x20", "0x40"]},
        {"addr": "0x20", "successors": ["0x30"]},
        {"addr": "0x30", "successors": ["0x20", "0x40"]},
        {"addr": "0x40", "successors": []},
    ]
    result = analyze_cfg_structure(cfg, entry="0x10")
    assert result["backedges"] == [{"from": "0x30", "to": "0x20"}]
    assert result["natural_loops"][0]["header"] == "0x20"
    assert set(result["natural_loops"][0]["nodes"]) == {"0x20", "0x30"}
    assert result["natural_loops"][0]["exit_edges"] == [{"from": "0x30", "to": "0x40"}]


def test_switch_candidate_uses_common_postdominator():
    cfg = [
        {"addr": "0x1", "successors": ["0x2", "0x3", "0x4"]},
        {"addr": "0x2", "successors": ["0x5"]},
        {"addr": "0x3", "successors": ["0x5"]},
        {"addr": "0x4", "successors": ["0x5"]},
        {"addr": "0x5", "successors": []},
    ]
    result = analyze_cfg_structure(cfg, entry="0x1")
    assert result["switch_candidates"] == [{
        "dispatch_block": "0x1", "case_edge_count": 3,
        "common_postdominator": "0x5", "confidence": "structural_candidate",
        "evidence": "three_or_more_successors_share_a_postdominator",
    }]


def test_unreachable_and_nonterminating_blocks_are_reported_conservatively():
    cfg = [
        {"addr": "0x1", "successors": ["0x2"]},
        {"addr": "0x2", "successors": ["0x2"]},
        {"addr": "0x3", "successors": []},
    ]
    result = analyze_cfg_structure(cfg, entry="0x1")
    assert result["summary"]["unreachable_blocks"] == 1
    assert result["summary"]["blocks_reaching_exit"] == 0
    assert result["postdominators"]["0x1"] == []


def test_duplicate_blocks_and_oversized_cfg_fail_closed():
    with pytest.raises(ValueError, match="duplicate CFG"):
        analyze_cfg_structure([{"addr": "0x1"}, {"addr": "1"}])
    with pytest.raises(ValueError, match="block limit"):
        analyze_cfg_structure([{"addr": "0x1"}, {"addr": "0x2"}], max_blocks=1)


def test_cfg_structure_honors_cooperative_cancellation():
    class Cancelled(Exception):
        pass
    calls = {"count": 0}
    def cancel_check():
        calls["count"] += 1
        if calls["count"] >= 5:
            raise Cancelled("cfg cancelled")
    cfg = [{"addr": hex(0x1000 + index), "successors": [hex(0x1001 + index)]}
           for index in range(100)]
    with pytest.raises(Cancelled, match="cfg cancelled"):
        analyze_cfg_structure(cfg, cancel_check=cancel_check)
    assert calls["count"] == 5
