import struct

import pytest

from reverse_forge.elf_analyzer import ELFAnalyzer


def _minimal_elf64():
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH", data, 16,
        2, 62, 1, 0x400000, 0, 0, 0, 64, 56, 0, 64, 0, 0,
    )
    return bytes(data)


def test_elf_analyzer_range_reader_matches_bytes_path():
    data = _minimal_elf64()
    requested = []

    def read_range(offset, length):
        requested.append((offset, length))
        return data[offset:offset + length]

    expected = ELFAnalyzer(data).analyze()
    actual = ELFAnalyzer(data, read_range=read_range).analyze()

    assert actual == expected
    assert requested
    assert all(offset >= 0 and length > 0 and offset + length <= len(data)
               for offset, length in requested)
    assert max(length for _, length in requested) <= 64 * 1024


def test_elf_analyzer_rejects_short_range_reads():
    data = _minimal_elf64()

    def short_read(offset, length):
        return data[offset:offset + max(0, length - 1)]

    with pytest.raises(ValueError, match="range_reader_returned_incorrect_length"):
        ELFAnalyzer(data, read_range=short_read).analyze()


def test_elf_analyzer_rejects_invalid_ranges():
    analyzer = ELFAnalyzer(_minimal_elf64())
    with pytest.raises(ValueError, match="elf_range_out_of_bounds"):
        analyzer._read_range(-1, 1)
    with pytest.raises(ValueError, match="elf_range_out_of_bounds"):
        analyzer._read_range(0, True)


def test_elf_analyzer_honors_cancellation_during_range_reads():
    data = _minimal_elf64()
    calls = []

    def cancel_check():
        calls.append(True)
        if len(calls) == 2:
            raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError, match="cancelled"):
        ELFAnalyzer(data, cancel_check=cancel_check).analyze()
    assert len(calls) == 2
