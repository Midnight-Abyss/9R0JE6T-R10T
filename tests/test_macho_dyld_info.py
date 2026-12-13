import struct
import unittest

from reverse_forge.macho_analyzer import MachOAnalyzer


def _macho_with_dyld_info(rebase_stream=b"", bind_stream=b"", *, weak_bind_stream=b"", rebase_offset=None, bind_offset=None):
    header_size = 32
    segment_offset = header_size
    segment_size = 72
    dyld_offset = segment_offset + segment_size
    dyld_size = 48
    stream_offset = dyld_offset + dyld_size
    if rebase_offset is None:
        rebase_offset = stream_offset
    if bind_offset is None:
        bind_offset = rebase_offset + len(rebase_stream)
    weak_offset = bind_offset + len(bind_stream)
    total_size = max(264, weak_offset + len(weak_bind_stream), rebase_offset + len(rebase_stream))
    data = bytearray(total_size)

    # 64-bit little-endian MH_EXECUTE with one file-backed segment.
    struct.pack_into("<IIIIIIII", data, 0, 0xFEEDFACF, 0x01000007, 3, 2, 2,
                     segment_size + dyld_size, 0x200000, 0)
    struct.pack_into("<II16sQQQQIIII", data, segment_offset,
                     0x19, segment_size, b"__DATA", 0x1000, 0x40, 200, 0x40,
                     7, 3, 0, 0)
    struct.pack_into("<IIIIIIIIIIII", data, dyld_offset,
                     0x80000022, dyld_size,
                     rebase_offset, len(rebase_stream),
                     bind_offset, len(bind_stream),
                     weak_offset if weak_bind_stream else 0, len(weak_bind_stream), 0, 0, 0, 0)
    data[rebase_offset:rebase_offset + len(rebase_stream)] = rebase_stream
    data[bind_offset:bind_offset + len(bind_stream)] = bind_stream
    data[weak_offset:weak_offset + len(weak_bind_stream)] = weak_bind_stream
    return bytes(data)


class MachODyldInfoTests(unittest.TestCase):
    def test_decodes_classic_rebase_and_bind_streams(self):
        # Rebase: segment 0, offset 0, one pointer.
        rebase = bytes([0x20, 0x00, 0x51, 0x00])
        # Bind: dylib ordinal 1, symbol _puts, segment 0 offset 8, bind once.
        bind = bytes([0x11, 0x40]) + b"_puts\x00" + bytes([0x70, 0x08, 0x90, 0x00])
        result = MachOAnalyzer(_macho_with_dyld_info(rebase, bind)).analyze()

        self.assertTrue(result["is_macho"])
        self.assertEqual(result["dyld_fixup_summary"], {
            "rebase_count": 1, "bind_count": 1, "status": "decoded"
        })
        self.assertEqual(result["dyld_rebases"][0]["virtual_address"], "0x1000")
        self.assertEqual(result["dyld_rebases"][0]["file_offset"], "0xc8")
        self.assertEqual(result["dyld_bindings"][0]["symbol"], "_puts")
        self.assertEqual(result["dyld_bindings"][0]["library_ordinal"], 1)
        self.assertEqual(result["dyld_bindings"][0]["virtual_address"], "0x1008")
        self.assertEqual(result["dyld_bindings"][0]["file_offset"], "0xd0")

    def test_decodes_weak_bind_stream_separately(self):
        weak_bind = bytes([0x40]) + b"_weak_symbol\x00" + bytes([0x70, 0x10, 0x90, 0x00])
        result = MachOAnalyzer(_macho_with_dyld_info(weak_bind_stream=weak_bind)).analyze()
        self.assertEqual(result["dyld_fixup_summary"]["bind_count"], 1)
        self.assertEqual(result["dyld_bindings"][0]["symbol"], "_weak_symbol")
        self.assertIn("weak_bind", result["dyld_bindings"][0]["evidence"])

    def test_rejects_out_of_segment_rebase_without_emitting_false_record(self):
        # Set segment offset 0x3c in a 0x40-byte segment, then attempt an 8-byte pointer.
        rebase = bytes([0x20, 0x3c, 0x51, 0x00])
        result = MachOAnalyzer(_macho_with_dyld_info(rebase)).analyze()
        self.assertEqual(result["dyld_rebases"], [])
        self.assertTrue(any("outside_segment_vm_range" in item for item in result["warnings"]))
        self.assertEqual(result["dyld_fixup_summary"]["status"], "partial")

    def test_rejects_truncated_dyld_stream_ranges(self):
        data = bytearray(_macho_with_dyld_info())
        dyld_offset = 32 + 72
        struct.pack_into("<II", data, dyld_offset + 8, len(data) - 1, 16)
        result = MachOAnalyzer(bytes(data)).analyze()
        self.assertEqual(result["dyld_fixup_summary"]["status"], "partial")
        self.assertTrue(any("rebase_range_out_of_bounds" in item for item in result["warnings"]))

    def test_reports_unsupported_threaded_bind_opcode_explicitly(self):
        bind = bytes([0x11, 0x40]) + b"_puts\x00" + bytes([0x70, 0x08, 0xD0])
        result = MachOAnalyzer(_macho_with_dyld_info(bind_stream=bind)).analyze()
        self.assertEqual(result["dyld_bindings"], [])
        self.assertTrue(any("threaded_bind_opcode_not_supported" in item for item in result["warnings"]))
        self.assertEqual(result["dyld_fixup_summary"]["status"], "partial")

    def test_thin_macho_uses_bounded_range_reader(self):
        data = _macho_with_dyld_info(bytes([0x20, 0x00, 0x51, 0x00]))
        reads = []

        def read_range(offset, length):
            reads.append((offset, length))
            return data[offset:offset + length]

        ranged = MachOAnalyzer(data, read_range=read_range).analyze()
        baseline = MachOAnalyzer(data).analyze()
        self.assertEqual(ranged, baseline)
        self.assertTrue(reads)
        self.assertTrue(all(offset >= 0 and length >= 0 and offset + length <= len(data)
                            for offset, length in reads))
        self.assertLessEqual(max(length for _, length in reads), 64 * 1024)

    def test_fat_macho_uses_parent_range_reader_for_slice(self):
        thin = _macho_with_dyld_info()
        fat_offset = 28
        fat = (struct.pack(">II", MachOAnalyzer.FAT_MAGIC, 1)
               + struct.pack(">IIIII", 0x01000007, 3, fat_offset, len(thin), 0)
               + thin)
        reads = []

        def read_range(offset, length):
            reads.append((offset, length))
            return fat[offset:offset + length]

        result = MachOAnalyzer(fat, read_range=read_range).analyze()
        self.assertTrue(result["is_fat"])
        self.assertEqual(len(result["slices"]), 1)
        self.assertTrue(result["slices"][0]["is_macho"])
        self.assertTrue(reads)
        self.assertTrue(all(offset >= 0 and length >= 0 and offset + length <= len(fat)
                            for offset, length in reads))

    def test_macho_parser_rejects_short_range_reader_results(self):
        data = _macho_with_dyld_info()
        with self.assertRaisesRegex(ValueError, "range_reader_returned_incorrect_length"):
            MachOAnalyzer(data, read_range=lambda offset, length: b"").analyze()

    def test_no_dyld_info_is_reported_as_not_present(self):
        result = MachOAnalyzer(bytes(64)).analyze()
        self.assertEqual(result["dyld_fixup_summary"]["status"], "not_present")


if __name__ == "__main__":
    unittest.main()
