import pytest
from reverse_forge.cli import _read_cli_input

def test_cli_input_reader_accepts_complete_file(tmp_path):
    target = tmp_path / "small.bin"
    target.write_bytes(b"sample")
    assert _read_cli_input(str(target), max_bytes=16) == b"sample"

def test_cli_input_reader_rejects_oversized_file(tmp_path):
    target = tmp_path / "large.bin"
    target.write_bytes(b"A" * 17)
    with pytest.raises(SystemExit, match="exceeds CLI materialization limit"):
        _read_cli_input(str(target), max_bytes=16)

def test_cli_input_reader_rejects_negative_budget(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"sample")
    with pytest.raises(ValueError, match="non_negative_integer"):
        _read_cli_input(str(target), max_bytes=-1)

def test_cli_input_reader_rejects_boolean_budget(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"sample")
    with pytest.raises(ValueError, match="non_negative_integer"):
        _read_cli_input(str(target), max_bytes=True)
