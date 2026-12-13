import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


pytestmark = pytest.mark.skipif(
    platform.system() != "Linux" or not shutil.which("gcc"),
    reason="requires Linux GCC to compile deterministic ELF fixtures",
)


def _compile_fixture(tmp_path):
    source = Path(__file__).parent / "fixtures" / "vsa_relocated_jump_table.S"
    binary = tmp_path / "vsa-relocated-jump-table"
    subprocess.run(
        [
            shutil.which("gcc"),
            "-nostdlib",
            "-pie",
            "-Wl,-z,relro",
            "-Wl,-e,_start",
            str(source),
            "-o",
            str(binary),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return binary


def _symbol_map(indexer):
    return {name: va for va, name in indexer.symtab_symbols.items()}


def test_elf_relro_relative_relocations_build_immutable_pointer_table(tmp_path):
    binary = _compile_fixture(tmp_path)
    data = binary.read_bytes()
    indexer = WholeBinaryFunctionIndexer(data, {})
    table, metadata = indexer.build_immutable_memory_table()
    symbols = _symbol_map(indexer)

    assert indexer.elf_metadata["parse_status"] == "supported_elf64_little_x86_64"
    assert metadata["status"] == "parsed"
    assert metadata["resolved_relocation_count"] == 2
    assert metadata["resolved_slot_count"] == 2
    assert metadata["relro_program_header_count"] >= 1
    assert table[symbols["jump_table"]] == symbols["target_a"]
    assert table[symbols["jump_table"] + 8] == symbols["target_b"]
    assert all(
        row["resolution"] == "R_X86_64_RELATIVE_explicit_image_addend"
        for row in metadata["records"]
    )
    assert all(row["section"] == ".data.rel.ro" for row in metadata["records"])


def test_elf_metadata_and_memory_table_use_bounded_snapshot_ranges(tmp_path):
    binary = _compile_fixture(tmp_path)
    data = binary.read_bytes()
    ranges = []

    def read_range(offset, length):
        ranges.append((offset, length))
        return data[offset:offset + length]

    indexer = WholeBinaryFunctionIndexer(data, {}, read_range=read_range)
    table, metadata = indexer.build_immutable_memory_table()

    assert indexer.elf_metadata["parse_status"] == "supported_elf64_little_x86_64"
    assert metadata["status"] == "parsed"
    assert len(table) == 2
    assert ranges
    assert all(offset >= 0 and length > 0 and offset + length <= len(data)
               for offset, length in ranges)
    # The ELF header and table entries are read as small structures, not by
    # slicing the complete image through the callback.
    assert (0, 6) in ranges
    assert any(length == 56 for _, length in ranges)
    assert all(length <= indexer.MAX_PLT_SCAN_BYTES for _, length in ranges)


def test_elf_memory_table_budget_discards_partial_table(tmp_path):
    binary = _compile_fixture(tmp_path)
    indexer = WholeBinaryFunctionIndexer(binary.read_bytes(), {})
    table, metadata = indexer.build_immutable_memory_table(max_bytes=8)

    assert table == {}
    assert metadata["status"] == "bounded_incomplete"
    assert metadata["resolved_slot_count"] == 0
    assert metadata["records"] == []


def test_unsupported_relocation_is_not_interpreted_as_pointer(tmp_path):
    binary = _compile_fixture(tmp_path)
    indexer = WholeBinaryFunctionIndexer(binary.read_bytes(), {})
    jump_table_va = next(va for va, name in indexer.symtab_symbols.items() if name == "jump_table")
    indexer.relocations[jump_table_va] = {
        "offset": jump_table_va,
        "type": 999,
        "symbol": None,
        "symbol_value": None,
        "symbol_defined": False,
        "addend": 0x1001,
    }
    table, metadata = indexer.build_immutable_memory_table()

    assert jump_table_va not in table
    assert metadata["unresolved_relocation_count"] >= 1


def test_relro_named_section_without_gnu_relro_coverage_is_not_immutable(tmp_path):
    binary = _compile_fixture(tmp_path)
    indexer = WholeBinaryFunctionIndexer(binary.read_bytes(), {})
    indexer.relro_ranges = []
    table, metadata = indexer.build_immutable_memory_table()
    jump_table_va = next(
        va for va, name in indexer.symtab_symbols.items() if name == "jump_table"
    )
    assert jump_table_va not in table
    assert metadata["resolved_slot_count"] == 0


def test_immutable_table_requires_real_pt_load_mapping(tmp_path):
    binary = _compile_fixture(tmp_path)
    indexer = WholeBinaryFunctionIndexer(binary.read_bytes(), {})
    indexer.segments = []
    table, metadata = indexer.build_immutable_memory_table()
    assert table == {}
    assert metadata["reason"] == "loadable_executable_segments_unavailable"


def test_immutable_memory_table_checks_cooperative_cancellation(tmp_path):
    binary = _compile_fixture(tmp_path)
    indexer = WholeBinaryFunctionIndexer(binary.read_bytes(), {})
    calls = {"count": 0}

    def cancel():
        calls["count"] += 1
        if calls["count"] >= 1:
            raise RuntimeError("memory_table_cancelled_for_test")

    with pytest.raises(RuntimeError, match="memory_table_cancelled_for_test"):
        indexer.build_immutable_memory_table(cancel_check=cancel)
