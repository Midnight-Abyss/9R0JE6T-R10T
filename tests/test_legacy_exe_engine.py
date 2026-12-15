import struct
import unittest
from reverse_forge.legacy_exe_engine import LegacyExecutableAnalyzer, LegacyExecutableError

class LegacyExecutableAnalyzerTests(unittest.TestCase):
    def test_ne_segment_table_and_mz_locator(self):
        data=bytearray(528); data[:2]=b"MZ"; struct.pack_into("<I",data,0x3C,0x40)
        off=0x40; data[off:off+2]=b"NE"
        struct.pack_into("<H",data,off+28,1); struct.pack_into("<H",data,off+34,64)
        struct.pack_into("<H",data,off+50,9)
        struct.pack_into("<HHHH",data,off+64,1,16,1,16)
        report=LegacyExecutableAnalyzer.analyze(bytes(data))
        self.assertEqual(report["format"],"NE"); self.assertEqual(report["segment_count"],1)
        self.assertEqual(report["segments"][0]["file_offset"],512)
        self.assertTrue(report["segments"][0]["in_file"])
    def test_ne_rejects_segment_extent_outside_file(self):
        data=bytearray(256); data[:2]=b"MZ"; struct.pack_into("<I",data,0x3C,0x40)
        off=0x40; data[off:off+2]=b"NE"
        struct.pack_into("<H",data,off+28,1); struct.pack_into("<H",data,off+34,64)
        struct.pack_into("<H",data,off+50,9); struct.pack_into("<HHHH",data,off+64,2,16,1,16)
        with self.assertRaisesRegex(LegacyExecutableError,"segment_1_extent_out_of_bounds"):
            LegacyExecutableAnalyzer.analyze(bytes(data))
    def test_lx_object_table(self):
        data=bytearray(512); data[:2]=b"MZ"; struct.pack_into("<I",data,0x3C,0x40)
        off=0x40; data[off:off+2]=b"LX"; struct.pack_into("<HH",data,off+2,0,0)
        struct.pack_into("<I",data,off+20,1); struct.pack_into("<I",data,off+40,4096)
        struct.pack_into("<III",data,off+64,196,1,220); struct.pack_into("<I",data,off+128,400)
        struct.pack_into("<IIIIII",data,off+196,4096,0x10000,7,1,1,0)
        report=LegacyExecutableAnalyzer.analyze(bytes(data))
        self.assertEqual(report["format"],"LX"); self.assertEqual(report["object_count"],1)
        self.assertEqual(report["objects"][0]["flags"],7)
        self.assertEqual(report["object_page_map_entry_size"],8)
    def test_rejects_truncated_linear_header(self):
        with self.assertRaisesRegex(LegacyExecutableError,"extended_header_not_found|truncated"):
            LegacyExecutableAnalyzer.analyze(b"MZ"+b"\x00"*70)

if __name__=="__main__": unittest.main()
