import struct
import unittest
from reverse_forge.elf_analyzer import ELFAnalyzer

class ELFMachineMappingTests(unittest.TestCase):
    def test_big_endian_powerpc64_object(self):
        data=bytearray(64); data[:4]=b"\x7fELF"; data[4]=2; data[5]=2; data[6]=1
        struct.pack_into(">HHIQQQIHHHHHH",data,16,1,0x15,1,0,0,0,0,64,56,0,64,0,0)
        report=ELFAnalyzer(bytes(data)).analyze()
        self.assertTrue(report["is_elf"])
        self.assertEqual(report["architecture"],"PowerPC64")
        self.assertEqual(report["type"],"Relocatable (ET_REL)")

if __name__=="__main__": unittest.main()
