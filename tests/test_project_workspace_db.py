"""Regression tests for portable .rfdb project persistence."""

import json

import pytest

from reverse_forge.project_workspace_db import ProjectWorkspaceDB, CURRENT_RFDB_VERSION


def test_rfdb_round_trip_preserves_analyst_state(tmp_path):
    project = ProjectWorkspaceDB("a" * 64, "sample.bin")
    project.rename_symbol(0x401000, "decrypt_packet")
    project.set_comment("0x401000", "Input length is validated here")
    project.add_bookmark("0x401010", "VULN_SINK", "Review unchecked copy")
    project.define_custom_struct("PacketHeader", "typedef struct PacketHeader { int len; } PacketHeader")

    target = tmp_path / "sample.rfdb"
    project.save_project(target)
    restored = ProjectWorkspaceDB.load_project(target)

    assert restored.to_dict() == project.to_dict()
    assert restored.symbol_renames["0x401000"] == "decrypt_packet"
    assert restored.comments["0x401000"] == "Input length is validated here"
    assert restored.bookmarks[0].category == "VULN_SINK"


def test_rfdb_rejects_target_hash_mismatch():
    project = ProjectWorkspaceDB("a" * 64, "sample.bin")
    with pytest.raises(ValueError, match="hash mismatch"):
        project.assert_binary_matches("b" * 64)


def test_rfdb_rejects_malformed_addresses_and_symbol_names():
    project = ProjectWorkspaceDB()
    with pytest.raises(ValueError, match="Invalid address"):
        project.rename_symbol("not-an-address", "good_name")
    with pytest.raises(ValueError, match="valid identifier"):
        project.rename_symbol(0x401000, "not a symbol; import os")


def test_rfdb_rejects_unknown_schema_versions():
    with pytest.raises(ValueError, match="Unsupported .rfdb version"):
        ProjectWorkspaceDB.from_dict({"rfdb_version": "999.0"})


def test_rfdb_rejects_invalid_bookmark_payloads():
    with pytest.raises(ValueError, match="bookmarks"):
        ProjectWorkspaceDB.from_dict({
            "rfdb_version": CURRENT_RFDB_VERSION,
            "bookmarks": "not-a-list",
        })


def test_rfdb_save_is_atomic_and_leaves_valid_json(tmp_path):
    project = ProjectWorkspaceDB("c" * 64, "sample.bin")
    path = tmp_path / "analysis.rfdb"
    project.save_project(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["rfdb_version"] == CURRENT_RFDB_VERSION
    assert data["binary_sha256"] == "c" * 64
    assert list(tmp_path.iterdir()) == [path]


def test_rfdb_rejects_executable_or_preprocessor_struct_content():
    project = ProjectWorkspaceDB("a" * 64, "sample.bin")
    with pytest.raises(ValueError, match="preprocessor directives"):
        project.define_custom_struct("PacketHeader", "#include <stdlib.h>")
    with pytest.raises(ValueError, match="data-only"):
        project.define_custom_struct(
            "PacketHeader",
            "typedef struct PacketHeader { int len; } PacketHeader;\\n"
            "__attribute__((constructor)) static void run(void) {}",
        )


def test_rfdb_binary_name_cannot_break_generated_header_comment():
    project = ProjectWorkspaceDB("a" * 64, "sample */\\n#include <stdlib.h>")
    header = project.export_c_header()
    assert "/* Target: sample * / #include <stdlib.h>" in header
    assert header.count("#include <stdlib.h>") == 0
