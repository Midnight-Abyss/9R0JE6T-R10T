"""Tests for Capstone-backed instruction differential validation."""

import pytest

capstone = pytest.importorskip("capstone")

from reverse_forge.instruction_validation import validate_x86_stream


def test_x64_instruction_boundaries_and_mnemonics_match_capstone():
    code = bytes.fromhex(
        "55 48 89 e5 48 83 ec 20 48 8b 47 18 "
        "c7 45 fc 2a 00 00 00 48 01 d0 c9 c3"
    )
    report = validate_x86_stream(code, base_va=0x401000)

    assert len(report) == 8
    assert [item["local_size"] for item in report] == [1, 3, 4, 4, 7, 3, 1, 1]
    assert all(item["status"] == "match" for item in report)


def test_unsupported_local_decode_is_not_reported_as_match():
    report = validate_x86_stream(bytes.fromhex("0f 0b"), base_va=0x402000)

    assert report
    assert report[0]["status"] == "unsupported"
    assert report[0]["status"] != "match"


def test_invalid_mode_is_rejected():
    with pytest.raises(ValueError):
        validate_x86_stream(b"\x90", mode="arm64")
