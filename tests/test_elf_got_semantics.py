import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from reverse_forge.analysis_orchestrator import (
    AnalysisCommandRegistry,
    AnalysisState,
)
from reverse_forge.memory_dataflow import analyze_memory_dataflow
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("gcc"),
    reason="requires Linux GCC to compile deterministic ELF GOT/PLT fixtures",
)


def _compile_fixture(tmp_path, binding):
    source = Path(__file__).parent / "fixtures" / "got_slot_semantics.c"
    binary = tmp_path / f"got-{binding}"
    subprocess.run(
        [
            shutil.which("gcc"),
            "-O0",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro",
            f"-Wl,-z,{binding}",
            str(source),
            "-o",
            str(binary),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return binary


def _index(binary):
    return WholeBinaryFunctionIndexer(binary.read_bytes(), {})


def _puts_slot(metadata):
    return next(row for row in metadata["slots"].values() if row["symbol"] == "puts")


@pytest.mark.parametrize(
    ("binding", "expected_relro"),
    [("lazy", False), ("now", True)],
)
def test_got_jump_slot_metadata_distinguishes_relro_binding_modes(
    tmp_path, binding, expected_relro
):
    binary = _compile_fixture(tmp_path, binding)
    indexer = _index(binary)
    metadata = indexer.build_got_slot_metadata()
    puts = _puts_slot(metadata)

    assert metadata["status"] == "parsed"
    assert puts["relocation_name"] == "R_X86_64_JUMP_SLOT"
    assert puts["slot_kind"] == "plt"
    assert puts["slot_section"].startswith(".got")
    assert puts["binding_model"] == "external_dynamic_symbol"
    assert puts["runtime_resolution"] == "loader_dependent"
    assert puts["runtime_value_resolved"] is False
    assert puts["gnu_relro_covered"] is expected_relro


def test_real_plt_stub_memory_read_is_annotated_with_got_symbol_and_relocation(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    indexer = _index(binary)
    metadata = indexer.build_got_slot_metadata()
    plt_va = next(va for va, symbol in indexer.plt_symbols.items() if symbol == "puts")
    bundle = indexer.analyze_function(target_va=plt_va)

    memory = analyze_memory_dataflow({
        "name": bundle.name,
        "arch": bundle.arch,
        "instructions": bundle.disassembly_lines,
        "cfg": bundle.cfg_blocks,
        "got_slot_metadata": metadata,
    })
    access = next(row for row in memory["accesses"] if row.get("memory_object") == "got_slot")

    assert bundle.name == "puts@plt"
    assert access["symbol"] == "puts"
    assert access["got_slot_kind"] == "plt"
    assert access["relocation_name"] == "R_X86_64_JUMP_SLOT"
    assert access["runtime_value_resolved"] is False
    assert access["gnu_relro_covered"] is False
    assert memory["summary"]["got_plt_slot_accesses"] == 1
    assert access["reaching_status"] == "no_reaching_definition"


def test_unified_deep_analysis_passes_got_metadata_into_function_memory_dataflow(tmp_path):
    binary = _compile_fixture(tmp_path, "now")
    indexer = _index(binary)
    plt_va = next(va for va, symbol in indexer.plt_symbols.items() if symbol == "puts")
    state = AnalysisState(
        target_path=str(binary),
        sha256="0" * 64,
        size=binary.stat().st_size,
    )
    state.facts["metadata"] = {}
    state.facts["analysis_targets"] = [{"name": "puts@plt", "va": hex(plt_va)}]

    result = AnalysisCommandRegistry._deep_analyze_functions(state)
    function = result["function_analyses"][0]
    access = next(
        row for row in function["memory_dataflow"]["accesses"]
        if row.get("memory_object") == "got_slot"
    )

    assert function["name"] == "puts@plt"
    assert function["got_slot_metadata_status"] == "parsed"
    assert function["got_slot_count"] >= 1
    assert access["symbol"] == "puts"
    assert access["gnu_relro_covered"] is True


def test_got_metadata_budget_discards_partial_slot_map(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    metadata = _index(binary).build_got_slot_metadata(max_slots=1)
    assert metadata["status"] == "bounded_incomplete"
    assert metadata["slots"] == {}
    assert metadata["reason"] == "got_slot_budget_exhausted_partial_metadata_discarded"


def test_unsupported_relocation_is_not_promoted_to_got_slot(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    indexer = _index(binary)
    puts_va = next(va for va, symbol in indexer.got_symbols.items() if symbol == "puts")
    indexer.relocations[puts_va]["type"] = 999
    metadata = indexer.build_got_slot_metadata()
    assert all(row["symbol"] != "puts" for row in metadata["slots"].values())


def test_got_slot_metadata_requires_real_loadable_segment_mapping(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    indexer = _index(binary)
    indexer.segments = []
    indexer.elf_metadata["load_segment_count"] = 0
    metadata = indexer.build_got_slot_metadata()
    assert metadata["status"] == "unavailable"
    assert metadata["slots"] == {}
    assert metadata["reason"] == "loadable_segments_unavailable"
