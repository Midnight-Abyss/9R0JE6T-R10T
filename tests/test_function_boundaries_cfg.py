"""Function-boundary and CFG regression tests using deterministic byte fixtures."""

from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


BASE = 0x401000


def make_indexer(code: bytes) -> WholeBinaryFunctionIndexer:
    return WholeBinaryFunctionIndexer(
        code,
        {"entry_point": hex(BASE), "architecture": "x86-64"},
    )


def test_raw_call_opcode_inside_mov_immediate_is_not_a_function_candidate():
    # B8 imm32 contains the byte 0xE8, but it is not an instruction boundary.
    # The embedded E8 encodes a plausible rel32 target at the fake prologue,
    # but the decoder must treat it as part of MOVABS's 64-bit immediate.
    code = bytes.fromhex("48 B8 E8 05 00 00 00 00 00 00 C3 90 55 48 89 E5 C3")
    entries = make_indexer(code).discover_all_functions()
    starts = {entry.va for entry in entries if entry.kind != "plt_import"}

    assert starts == {BASE}


def test_direct_call_target_is_discovered_from_decoded_instruction():
    code = bytes.fromhex("E8 06 00 00 00 C3 90 90 90 90 90 55 48 89 E5 C3")
    entries = make_indexer(code).discover_all_functions()
    starts = {entry.va for entry in entries if entry.kind != "plt_import"}

    assert starts == {BASE, BASE + 11}


def test_function_analysis_does_not_follow_direct_calls_into_callee():
    code = bytes.fromhex("E8 06 00 00 00 C3 90 90 90 90 90 55 48 89 E5 C3")
    bundle = make_indexer(code).analyze_function(BASE)

    addresses = {int(line["va"], 16) for line in bundle.disassembly_lines}
    assert addresses == {BASE, BASE + 5}
    assert bundle.boundary_source == "next_function_or_text_end"
    assert bundle.boundary_confidence == "low"
    assert bundle.size == 11


def test_elf_symbol_size_is_reported_as_high_confidence_boundary():
    indexer = make_indexer(bytes.fromhex("90 90 C3 90 90 C3"))
    indexer.symbol_sizes[BASE] = 3

    size, source, confidence = indexer._function_extent(BASE, {BASE, BASE + 3})

    assert size == 3
    assert source == "elf_st_size"
    assert confidence == "high"


def test_disassembler_can_disable_call_traversal():
    code = bytes.fromhex("E8 01 00 00 00 C3 90 C3")
    disassembler = RecursiveDescentDisassembler("x64")

    caller_only = disassembler.disassemble_recursive(code, base_va=BASE, follow_calls=False)
    caller_and_callee = disassembler.disassemble_recursive(code, base_va=BASE, follow_calls=True)

    assert BASE + 6 not in caller_only
    assert BASE + 6 in caller_and_callee


def test_disassembler_honors_hard_function_boundary_stops():
    code = bytes.fromhex("90 90 C3")
    decoded = RecursiveDescentDisassembler("x64").disassemble_recursive(
        code, base_va=BASE, stop_vas={BASE + 1}
    )

    assert set(decoded) == {BASE}


def test_cfg_unconditional_jump_has_no_fallthrough_edge():
    code = bytes.fromhex("EB 02 90 90 C3")
    bundle = make_indexer(code).analyze_function(BASE)

    assert len(bundle.cfg_blocks) == 2
    first = bundle.cfg_blocks[0]
    assert first["successors"] == [hex(BASE + 4)]


def test_function_discovery_reports_bounded_partial_when_scan_budget_is_exhausted(monkeypatch):
    indexer = make_indexer(bytes.fromhex("55 48 89 E5 90 90 90 C3"))
    monkeypatch.setattr(WholeBinaryFunctionIndexer, "MAX_FUNCTION_DISCOVERY_BYTES", 2)
    monkeypatch.setattr(WholeBinaryFunctionIndexer, "MAX_FUNCTION_DISCOVERY_BYTES_PER_FUNCTION", 2)
    entries = indexer.discover_all_functions()
    assert entries
    assert indexer.function_discovery_metadata["status"] == "bounded_partial"
    assert indexer.function_discovery_metadata["bytes_scanned"] == 2
    assert indexer.function_discovery_metadata["max_bytes"] == 2


def test_function_discovery_caps_single_function_materialization(monkeypatch):
    indexer = make_indexer(bytes.fromhex("55 48 89 E5 90 90 90 C3"))
    monkeypatch.setattr(WholeBinaryFunctionIndexer, "MAX_FUNCTION_DISCOVERY_BYTES_PER_FUNCTION", 3)
    indexer.discover_all_functions()
    assert indexer.function_discovery_metadata["status"] == "bounded_partial"
    assert indexer.function_discovery_metadata["bytes_scanned"] == 3
    assert indexer.function_discovery_metadata["max_bytes_per_function"] == 3
