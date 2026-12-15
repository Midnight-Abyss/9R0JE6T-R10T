import struct
import unittest
from reverse_forge.aout_engine import AOutFormatError, PDP11AOutAnalyzer

class PDP11AOutAnalyzerTests(unittest.TestCase):
    def test_parses_pdp11_omagic_header_and_segments(self):
        header=struct.pack("<8H",0o407,4,2,8,0,0x100,0,1)
        report=PDP11AOutAnalyzer.analyze(header+b"TEXT"+b"DA")
        self.assertEqual(report["format"],"PDP-11 a.out")
        self.assertEqual(report["magic_name"],"OMAGIC")
        self.assertEqual(report["text"]["file_offset"],16)
        self.assertEqual(report["data"]["file_offset"],20)
        self.assertEqual(report["bss"]["memory_size"],8)
        self.assertTrue(report["relocation_stripped"])
    def test_rejects_unknown_magic(self):
        with self.assertRaisesRegex(AOutFormatError,"unsupported_pdp11_aout_magic"):
            PDP11AOutAnalyzer.analyze(struct.pack("<8H",0x1234,0,0,0,0,0,0,0))
    def test_rejects_segment_extents_outside_file(self):
        header=struct.pack("<8H",0o407,100,2,0,0,0,0,1)
        with self.assertRaisesRegex(AOutFormatError,"segments_exceed_file"):
            PDP11AOutAnalyzer.analyze(header+b"short")
    def test_rejects_odd_segment_sizes(self):
        header=struct.pack("<8H",0o407,3,2,0,0,0,0,1)
        with self.assertRaisesRegex(AOutFormatError,"size_not_even"):
            PDP11AOutAnalyzer.analyze(header+b"abcde")

if __name__=="__main__":
    unittest.main()
