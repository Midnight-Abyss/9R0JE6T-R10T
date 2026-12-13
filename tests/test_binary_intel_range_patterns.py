import unittest

from reverse_forge.binary_intel_engine import BinaryIntelEngine


class TestRangeBackedPatternSearch(unittest.TestCase):
    CHUNK = 64 * 1024

    def _engine(self, data, reader=None):
        return BinaryIntelEngine(
            data, filepath="range-pattern-fixture.bin",
            extract_strings=False, read_range=reader,
        )

    def test_ascii_and_hex_matches_cross_chunk_boundary(self):
        data = bytearray(b"\x00" * (self.CHUNK + 256))
        offset = self.CHUNK - 3
        data[offset:offset + 8] = b"morrow42"
        data[offset + 32:offset + 36] = bytes.fromhex("48 89 e5 c3")
        raw = bytes(data)
        requests = []

        def reader(start, length):
            requests.append((start, length))
            return raw[start:start + length]

        engine = self._engine(raw, reader)
        ascii_hits = engine.find_patterns("morrow42")
        hex_hits = engine.find_patterns("48 89 e5 c3")
        self.assertEqual([int(hit.file_offset, 16) for hit in ascii_hits], [offset])
        self.assertEqual([int(hit.file_offset, 16) for hit in hex_hits], [offset + 32])
        self.assertTrue(requests)
        self.assertLessEqual(max(length for _, length in requests), self.CHUNK)

    def test_utf16_match_crosses_chunk_boundary(self):
        raw = b"\x00" * (self.CHUNK - 2) + "Abyssal".encode("utf-16le") + b"\x00" * 32
        hits = self._engine(raw).find_patterns("Abyssal")
        self.assertTrue(any(
            hit.match_type == "UTF16LE_STRING"
            and int(hit.file_offset, 16) == self.CHUNK - 2 for hit in hits
        ))

    def test_range_and_bytes_paths_produce_equivalent_hits(self):
        raw = b"prefix\x00MORROW\x00" + "Morrow".encode("utf-16le") + b"\x00tail"
        expected = self._engine(raw).find_patterns("morrow")
        actual = self._engine(raw, lambda off, size: raw[off:off + size]).find_patterns("morrow")
        self.assertEqual(actual, expected)

    def test_short_range_read_fails_closed(self):
        raw = b"\x00" * 128
        engine = self._engine(raw, lambda off, size: raw[off:off + size - 1])
        with self.assertRaisesRegex(ValueError, "range_reader_returned_incorrect_length"):
            engine.find_patterns("needle")

    def test_invalid_query_limit_and_type(self):
        engine = self._engine(b"morrow")
        self.assertEqual(engine.find_patterns("morrow", max_hits=0), [])
        with self.assertRaisesRegex(ValueError, "query_pattern_must_be_string"):
            engine.find_patterns(None)


    def test_orchestrator_smart_query_uses_verified_range_reader(self):
        import os
        import tempfile
        from reverse_forge.analysis_orchestrator import AnalysisOrchestrator

        with tempfile.NamedTemporaryFile(delete=False) as target:
            target.write(b"prefix\\x00Morrow-Offline\\x00suffix")
            target_path = target.name
        try:
            orchestrator = AnalysisOrchestrator(target_path)
            result = orchestrator.smart_query("Morrow-Offline")
            self.assertEqual(result["intent_classified"], "SYMBOL_AND_PATTERN_SEARCH")
            self.assertGreaterEqual(result["total_matches"], 1)
            self.assertTrue(any(
                item.get("match_type") == "ASCII_STRING"
                for item in result["results"]
            ))
        finally:
            os.unlink(target_path)


if __name__ == "__main__":
    unittest.main()
