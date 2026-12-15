import struct
import unittest

from reverse_forge.core_dump_engine import CoreDumpAnalyzer, CoreDumpFormatError


def note(owner, kind, desc):
    name=owner.encode()+b"\x00"
    pad=lambda b:b+b"\x00"*((-len(b))%4)
    return struct.pack("<III",len(name),len(desc),kind)+pad(name)+pad(desc)


def build_core(machine=62, malformed=False):
    notes=note("CORE",1,b"registers")+note("CORE",3,b"process-info")+note("GNU",3,b"build-id")
    if malformed:
        notes=struct.pack("<III",5,0x1000,1)+b"CORE\x00\x00\x00\x00"
    note_offset=64+56*2
    load_offset=note_offset+len(notes)
    load_data=b"MEMORY-CONTENT!!"
    ph_note=struct.pack("<IIQQQQQQ",4,0,note_offset,0,0,len(notes),len(notes),4)
    ph_load=struct.pack("<IIQQQQQQ",1,6,load_offset,0x400000,0x400000,len(load_data),32,4096)
    header=b"\x7fELF"+bytes([2,1,1,0,0])+bytes(7)
    header+=struct.pack("<HHIQQQIHHHHHH",4,machine,1,0,64,0,0,64,56,2,64,0,0)
    return header+ph_note+ph_load+notes+load_data


class CoreDumpAnalyzerTests(unittest.TestCase):
    def test_parses_core_notes_and_memory_segments(self):
        report=CoreDumpAnalyzer.analyze(build_core())
        self.assertEqual(report["format"],"ELF core dump")
        self.assertEqual(report["note_count"],3)
        self.assertEqual(report["note_summary"]["CORE:NT_PRSTATUS"],1)
        self.assertEqual(report["note_summary"]["GNU:NT_GNU_BUILD_ID"],1)
        self.assertEqual(report["memory_segment_count"],1)
        self.assertEqual(report["file_backed_memory_bytes"],16)
        self.assertFalse(report["execution_performed"])

    def test_supports_aarch64_core_headers(self):
        report=CoreDumpAnalyzer.analyze(build_core(machine=183))
        self.assertEqual(report["architecture"],"AArch64 (ARM 64-bit)")

    def test_rejects_non_core_elf(self):
        data=bytearray(build_core())
        struct.pack_into("<H",data,16,1)
        with self.assertRaisesRegex(CoreDumpFormatError,"not_core_dump"):
            CoreDumpAnalyzer.analyze(bytes(data))

    def test_rejects_truncated_note_description(self):
        with self.assertRaisesRegex(CoreDumpFormatError,"description_out_of_bounds"):
            CoreDumpAnalyzer.analyze(build_core(malformed=True))

if __name__=="__main__": unittest.main()
