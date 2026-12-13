import hashlib
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from reverse_forge.analysis_orchestrator import (
    AnalysisCancelled,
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
    dynamic = metadata["dynamic_linker"]
    assert dynamic["status"] == "parsed"
    assert dynamic["binding_policy"] == ("eager" if expected_relro else "lazy_possible")
    assert dynamic["bind_now"] is expected_relro
    assert puts["binding_policy"] == dynamic["binding_policy"]
    assert puts["lazy_binding_possible"] is (not expected_relro)
    assert puts["runtime_mutability"] == (
        "relocated_then_gnu_relro_covered" if expected_relro else "lazy_binding_possible"
    )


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
    assert access["binding_policy"] == "lazy_possible"
    assert access["lazy_binding_possible"] is True
    assert access["runtime_mutability"] == "lazy_binding_possible"
    assert memory["got_slot_semantics"]["dynamic_linker"]["binding_policy"] == "lazy_possible"
    assert memory["summary"]["got_plt_slot_accesses"] == 1
    assert access["reaching_status"] == "no_reaching_definition"


def test_unified_deep_analysis_passes_got_metadata_into_function_memory_dataflow(tmp_path):
    binary = _compile_fixture(tmp_path, "now")
    indexer = _index(binary)
    plt_va = next(va for va, symbol in indexer.plt_symbols.items() if symbol == "puts")
    state = AnalysisState(
        target_path=str(binary),
        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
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
    assert function["got_binding_policy"] == "eager"
    assert function["got_bind_now"] is True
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



def test_unknown_dynamic_policy_does_not_assume_lazy_or_eager_binding(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    indexer = _index(binary)
    indexer.dynamic_tags = {}
    indexer.dynamic_metadata_status = "unavailable_no_pt_dynamic"
    metadata = indexer.build_got_slot_metadata()
    puts = _puts_slot(metadata)
    assert metadata["dynamic_linker"]["binding_policy"] == "unknown"
    assert puts["binding_policy"] == "unknown"
    assert puts["bind_now"] is None
    assert puts["lazy_binding_possible"] is False
    assert puts["runtime_mutability"] == "runtime_mutability_unknown"


@pytest.mark.parametrize(
    ("tags", "evidence"),
    [
        ({24: [0], 23: [0x2000], 2: [24]}, "DT_BIND_NOW"),
        ({30: [0x8], 23: [0x2000], 2: [24]}, "DT_FLAGS.DF_BIND_NOW"),
        ({0x6FFFFFFB: [0x1], 23: [0x2000], 2: [24]}, "DT_FLAGS_1.DF_1_NOW"),
    ],
)
def test_each_supported_bind_now_flag_is_recognized(tmp_path, tags, evidence):
    indexer = _index(_compile_fixture(tmp_path, "lazy"))
    indexer.dynamic_tags = tags
    indexer.dynamic_metadata_status = "parsed"
    result = indexer.build_dynamic_linker_metadata()
    assert result["binding_policy"] == "eager"
    assert result["bind_now"] is True
    assert evidence in result["bind_now_evidence"]


def test_dynamic_plt_relocation_without_bind_now_is_lazy_possible(tmp_path):
    indexer = _index(_compile_fixture(tmp_path, "lazy"))
    indexer.dynamic_tags = {23: [0x2000], 2: [24], 20: [7]}
    indexer.dynamic_metadata_status = "parsed"
    result = indexer.build_dynamic_linker_metadata()
    assert result["binding_policy"] == "lazy_possible"
    assert result["lazy_binding_possible"] is True
    assert result["plt_relocation_format"] == 7


def test_dynamic_binary_without_plt_relocations_is_not_applicable(tmp_path):
    indexer = _index(_compile_fixture(tmp_path, "lazy"))
    indexer.dynamic_tags = {1: [1], 3: [0x3000]}
    indexer.dynamic_metadata_status = "parsed"
    result = indexer.build_dynamic_linker_metadata()
    assert result["binding_policy"] == "not_applicable"
    assert result["lazy_binding_possible"] is False



def test_gotpcrel_relocation_maps_to_instruction_and_correlates_got_slot_candidate(tmp_path):
    source = tmp_path / "gotpcrel.c"
    binary = tmp_path / "gotpcrel.so"
    source.write_text(
        "extern int external_global;\n"
        "__attribute__((noinline)) int read_external_global(void) { "
        "return external_global; }\n"
    )
    subprocess.run(
        [
            shutil.which("gcc"), "-shared", "-fPIC", "-O1",
            "-Wl,--emit-relocs", "-o", str(binary), str(source),
        ],
        check=True, capture_output=True, text=True,
    )
    indexer = _index(binary)
    target_va = next(
        va for va, name in indexer.symtab_symbols.items()
        if name == "read_external_global"
    )
    bundle = indexer.analyze_function(target_va=target_va)
    instruction = next(
        row for row in bundle.disassembly_lines
        if any(item.get("relocation_name") == "R_X86_64_REX_GOTPCRELX"
               for item in row.get("relocations", []))
    )
    reference = instruction["relocations"][0]
    assert reference["instruction_va"] == instruction["va"]
    assert reference["instruction_size"] == instruction["size"]
    assert reference["relocation_field_width"] == 4
    assert reference["relocation_field_offset"] == 3
    assert reference["relocation_field_validated"] is True
    assert isinstance(reference["relocation_field_displacement"], int)
    assert reference["symbol"] == "external_global"
    assert reference["slot_identity_status"] == "unique_symbol_slot_candidate"
    assert reference["slot_candidates"][0]["relocation_name"] == "R_X86_64_GLOB_DAT"
    assert reference["authoritative_slot_address"] is False

    memory = analyze_memory_dataflow({
        "name": bundle.name,
        "arch": bundle.arch,
        "instructions": bundle.disassembly_lines,
        "cfg": bundle.cfg_blocks,
        "got_slot_metadata": indexer.build_got_slot_metadata(),
    })
    access = next(
        row for row in memory["accesses"]
        if row.get("memory_object") == "got_slot"
        and row.get("symbol") == "external_global"
    )
    assert access["instruction_relocation"]["relocation_name"] == "R_X86_64_REX_GOTPCRELX"
    assert access["instruction_relocation_slot_correlation"] == (
        "effective_address_matches_symbol_slot_candidate"
    )
    assert access["runtime_value_resolved"] is False


def test_gotpcrel_relocation_without_matching_instruction_is_not_invented(tmp_path):
    source = tmp_path / "gotpcrel-no-match.c"
    binary = tmp_path / "gotpcrel-no-match.so"
    source.write_text(
        "extern int external_global;\n"
        "__attribute__((noinline)) int read_external_global(void) { "
        "return external_global; }\n"
    )
    subprocess.run(
        [
            shutil.which("gcc"), "-shared", "-fPIC", "-O1",
            "-Wl,--emit-relocs", "-o", str(binary), str(source),
        ],
        check=True, capture_output=True, text=True,
    )
    indexer = _index(binary)
    relocation_offset = next(
        offset for offset, item in indexer.relocations.items()
        if item.get("type") in {9, 41, 42} and item.get("symbol") == "external_global"
    )
    indexer.relocations[relocation_offset]["type"] = 4
    target_va = next(
        va for va, name in indexer.symtab_symbols.items()
        if name == "read_external_global"
    )
    bundle = indexer.analyze_function(target_va=target_va)
    assert not any(row.get("relocations") for row in bundle.disassembly_lines)


def test_elf_constructor_propagates_cancellation_during_table_parsing(tmp_path):
    binary = _compile_fixture(tmp_path, "lazy")
    calls = 0

    def cancel_during_parse():
        nonlocal calls
        calls += 1
        if calls >= 7:
            raise AnalysisCancelled("test cancellation during ELF parse")

    with pytest.raises(AnalysisCancelled, match="test cancellation"):
        WholeBinaryFunctionIndexer(
            binary.read_bytes(), {}, cancel_check=cancel_during_parse
        )
    assert calls >= 7


def test_normalized_section_mapping_checks_cancellation(tmp_path):
    calls = 0

    def cancel_during_sections():
        nonlocal calls
        calls += 1
        if calls >= 5:
            raise AnalysisCancelled("test cancellation during normalized section parse")

    metadata = {
        "sections": [
            {
                "name": f".text.{index}",
                "raw_offset": 0,
                "virtual_address": 0x401000 + index * 2,
                "raw_size": 2,
                "executable": True,
            }
            for index in range(20)
        ]
    }
    with pytest.raises(AnalysisCancelled, match="normalized section parse"):
        WholeBinaryFunctionIndexer(
            b"\x90\xc3", metadata, cancel_check=cancel_during_sections
        )
    assert calls >= 5


@pytest.mark.parametrize(
    ("budget_name", "budget_value"),
    [
        ("MAX_ELF_PROGRAM_HEADERS", 1),
        ("MAX_ELF_SECTIONS", 1),
        ("MAX_ELF_SYMBOL_ENTRIES", 1),
        ("MAX_ELF_RELOCATION_ENTRIES", 1),
        ("MAX_ELF_SECTION_NAME_TABLE_BYTES", 1),
        ("MAX_ELF_SYMBOL_STRING_TABLE_BYTES", 1),
        ("MAX_ELF_TOTAL_STRING_TABLE_BYTES", 1),
        ("MAX_ELF_SECTION_NAME_BYTES", 1),
        ("MAX_ELF_SYMBOL_NAME_BYTES", 1),
        ("MAX_PLT_SCAN_BYTES", 1),
    ],
)
def test_elf_parser_budget_exhaustion_discards_partial_indexes(
    tmp_path, budget_name, budget_value
):
    binary = _compile_fixture(tmp_path, "lazy")
    with patch.object(WholeBinaryFunctionIndexer, budget_name, budget_value):
        indexer = _index(binary)
    assert indexer.elf_metadata["parse_status"] == "bounded_incomplete"
    assert indexer.elf_metadata["parser_budget"]["status"] == "exhausted"
    assert indexer.segments == []
    assert indexer.executable_ranges == []
    assert indexer.relocations == {}
    assert indexer.got_symbols == {}
    assert indexer.symtab_symbols == {}
    assert indexer.function_symbol_vas == set()


def test_normalized_section_budget_does_not_fall_back_to_unbounded_mapping():
    metadata = {
        "sections": [
            {"name": f".text.{index}", "raw_offset": 0,
             "virtual_address": 0x401000 + index * 2, "raw_size": 2,
             "executable": True}
            for index in range(3)
        ]
    }
    with patch.object(WholeBinaryFunctionIndexer, "MAX_NORMALIZED_SECTIONS", 2):
        indexer = WholeBinaryFunctionIndexer(b"\\x90\\xc3", metadata)
    assert indexer.metadata_parse_status == "bounded_incomplete"
    assert indexer.segments == []
    assert indexer.executable_ranges == []
