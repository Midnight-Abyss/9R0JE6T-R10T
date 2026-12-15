import struct
import unittest

from reverse_forge.kernel_module_engine import KernelModuleAnalyzer, KernelModuleFormatError


def build_module(*, name="morrow_fixture", machine=62, extra_btf=False):
    names=["", ".text", ".modinfo", ".shstrtab", ".strtab", ".symtab",
           ".rela.text", ".gnu.linkonce.this_module", "__versions"]
    if extra_btf:
        names.extend([".BTF", ".BTF.ext"])
    shstr=bytearray(b"\x00")
    name_offsets={}
    for n in names[1:]:
        name_offsets[n]=len(shstr)
        shstr.extend(n.encode()+b"\x00")
    blobs={
        ".text":b"\x90\x90\xc3",
        ".modinfo":(f"name={name}\x00license=GPL\x00description=fixture module\x00"
                    "vermagic=7.0.0-1021-aws SMP mod_unload modversions\x00"
                    "depends=\x00intree=Y\x00retpoline=Y\x00").encode(),
        ".shstrtab":bytes(shstr),
        ".strtab":b"\x00init_module\x00cleanup_module\x00",
        ".symtab":bytes(48),
        ".rela.text":bytes(24),
        ".gnu.linkonce.this_module":bytes(64),
        "__versions":bytes(64),
    }
    if extra_btf:
        blobs[".BTF"]=b"BTF\x00"+bytes(12)
        blobs[".BTF.ext"]=b"BTFE"+bytes(12)
    order=names
    data=bytearray(64)
    section_meta=[(0,0,0,0,0,0,0,0,0,0)]
    offsets={}
    for n in order[1:]:
        while len(data)%8:
            data.append(0)
        offsets[n]=len(data)
        payload=blobs[n]
        data.extend(payload)
    while len(data)%8:
        data.append(0)
    shoff=len(data)
    for n in order[1:]:
        typ=2 if n==".symtab" else (4 if n==".rela.text" else (3 if n in {".shstrtab",".strtab"} else 1))
        flags=6 if n==".text" else (3 if n==".gnu.linkonce.this_module" else 0)
        link=4 if n==".symtab" else (5 if n==".rela.text" else 0)
        info=1 if n==".symtab" else (1 if n==".rela.text" else 0)
        entsize=24 if n in {".symtab",".rela.text"} else 0
        align=8 if n not in {".modinfo",".shstrtab",".strtab"} else 1
        section_meta.append((name_offsets[n],typ,flags,0,offsets[n],len(blobs[n]),link,info,align,entsize))
    for meta in section_meta:
        data.extend(struct.pack("<IIQQQQIIQQ",*meta))
    ident=b"\x7fELF"+bytes([2,1,1,0,0])+bytes(7)
    header=ident+struct.pack("<HHIQQQIHHHHHH",1,machine,1,0,0,shoff,0,64,56,0,64,len(section_meta),3)
    data[:64]=header
    return bytes(data)


class KernelModuleAnalyzerTests(unittest.TestCase):
    def test_parses_module_metadata_and_optional_btf(self):
        report=KernelModuleAnalyzer.analyze(build_module(extra_btf=True))
        self.assertTrue(report["is_kernel_module_candidate"])
        self.assertEqual(report["module_name"],"morrow_fixture")
        self.assertEqual(report["license"],"GPL")
        self.assertIn(".rela.text",report["relocation_sections"])
        self.assertTrue(report["has_btf"])
        self.assertTrue(report["has_btf_ext"])
        self.assertTrue(report["has_symbol_versions"])
        self.assertFalse(report["module_loaded"])
        self.assertFalse(report["execution_performed"])

    def test_supports_other_elf_machine_ids(self):
        report=KernelModuleAnalyzer.analyze(build_module(machine=183))
        self.assertEqual(report["architecture"],"AArch64 (ARM 64-bit)")

    def test_rejects_non_elf_and_non_relocatable(self):
        with self.assertRaisesRegex(KernelModuleFormatError,"requires_elf"):
            KernelModuleAnalyzer.analyze(b"not an ELF")
        data=bytearray(build_module())
        struct.pack_into("<H",data,16,2)
        with self.assertRaisesRegex(KernelModuleFormatError,"must_be_elf_relocatable"):
            KernelModuleAnalyzer.analyze(bytes(data))

    def test_rejects_missing_modinfo(self):
        data=bytearray(build_module())
        with self.assertRaisesRegex(KernelModuleFormatError,"modinfo_missing"):
            KernelModuleAnalyzer.analyze(bytes(data[:64])+b"\x00"*64)

if __name__=="__main__":
    unittest.main()
