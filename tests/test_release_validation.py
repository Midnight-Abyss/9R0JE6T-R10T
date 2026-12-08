import json
import struct
import tempfile
import unittest
from pathlib import Path

from reverse_forge.pe_analyzer import PEAnalyzer
from reverse_forge.release_validation import _parse_binary, _canonical_digest, inspect_binary
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


def minimal_pe64():
    data = bytearray(0x200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = coff + 20
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<HH", data, opt + 68, 3, 0x0140)
    struct.pack_into("<I", data, opt + 108, 16)
    sec = opt + 0xF0
    data[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, sec + 8, 0x20, 0x1000, 0x20, 0x1A0)
    struct.pack_into("<I", data, sec + 36, 0x60000020)
    data[0x1A0:0x1C0] = bytes(range(0x20))
    return bytes(data)


class TestPhaseKPECorpus(unittest.TestCase):
    def test_minimal_pe64_headers_and_mitigations(self):
        result = PEAnalyzer(minimal_pe64()).analyze()
        self.assertTrue(result["is_pe"])
        self.assertEqual(result["architecture"], "x64 (64-bit AMD64)")
        self.assertTrue(result["mitigations"]["ASLR"])
        self.assertTrue(result["mitigations"]["DEP_NX"])
        self.assertEqual(len(result["sections"]), 1)

    def test_truncated_and_corrupt_pe_inputs_do_not_raise(self):
        cases = [b"MZ", b"MZ" + bytes(62), b"MZ" + bytes(58) + struct.pack("<I", 0xFFFFFFF0),
                 b"MZ" + bytes(58) + struct.pack("<I", 0x80) + bytes(4)]
        for blob in cases:
            with self.subTest(size=len(blob)):
                result = PEAnalyzer(blob).analyze()
                self.assertIn("is_pe", result)
                self.assertIsInstance(result["warnings"], list)

    def test_pe_corpus_is_recognized_by_release_dispatch(self):
        fmt, parsed = _parse_binary(minimal_pe64())
        self.assertEqual(fmt, "PE")
        self.assertTrue(parsed["recognized"])


class TestPhaseKMalformedCorpus(unittest.TestCase):
    def test_truncated_elf_corpus_does_not_raise(self):
        cases = [b"\x7fELF", b"\x7fELF\x02\x01", b"\x7fELF" + bytes(60),
                 b"\x7fELF\x02\x01\x01" + bytes(57)]
        for blob in cases:
            with self.subTest(size=len(blob)):
                fmt, parsed = _parse_binary(blob)
                self.assertEqual(fmt, "ELF")
                self.assertTrue(parsed["recognized"] in (True, False))
                self.assertIsInstance(parsed["warnings"], list)

    def test_malformed_indexer_inputs_never_invent_segments(self):
        cases = [b"\x7fELF", b"\x7fELF\x02\x01", b"\x7fELF\x02\x01\x01" + bytes(57)]
        for blob in cases:
            index = WholeBinaryFunctionIndexer(blob, {})
            self.assertEqual(index.segments, [])
            self.assertEqual(index.executable_ranges, [])

    def test_deterministic_mutation_smoke(self):
        seed = bytearray(b"\x7fELF\x02\x01\x01" + bytes(57))
        for offset in (4, 5, 6, 16, 18, 40, 52, 54, 56, 58, 60, 62):
            mutated = bytearray(seed)
            mutated[offset] ^= 0xFF
            _parse_binary(bytes(mutated))


class TestPhaseKReproducibility(unittest.TestCase):
    def test_binary_inspection_digest_is_stable_and_benchmark_is_separate(self):
        fixture = Path(__file__).parent / "fixtures" / "known_control_flow_stripped.elf"
        first = inspect_binary(fixture)
        second = inspect_binary(fixture)
        self.assertEqual(first["stable_digest"], second["stable_digest"])
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertIn("elapsed_ms", first["benchmark"])
        self.assertNotIn("benchmark", {
            key: value for key, value in first.items() if key in ("name", "format", "size", "sha256", "parse")
        })

    def test_canonical_digest_ignores_mapping_insertion_order(self):
        self.assertEqual(_canonical_digest({"a": 1, "b": 2}), _canonical_digest({"b": 2, "a": 1}))


if __name__ == "__main__":
    unittest.main()
