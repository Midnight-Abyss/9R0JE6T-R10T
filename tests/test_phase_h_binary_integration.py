import os
import shutil
import subprocess
import struct
import tempfile
import unittest

from reverse_forge.analysis_orchestrator import AnalysisOrchestrator, AnalysisCommandRegistry
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


class TestPhaseHElfRelocationHardening(unittest.TestCase):
    @staticmethod
    def _minimal_rel_elf():
        shstr = bytes((0,)) + b".dynstr\x00.dynsym\x00.rel.dyn\x00.shstrtab\x00"
        name_offsets = {name: shstr.index(name.encode()) for name in (".dynstr", ".dynsym", ".rel.dyn", ".shstrtab")}
        dynstr = bytes((0,)) + b"puts\x00"
        dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x10, 0, 0, 0, 0)
        rel = struct.pack("<QQ", 0x400100, (1 << 32) | 6)
        blob = bytearray(64)
        def append_aligned(data, alignment):
            while len(blob) % alignment:
                blob.append(0)
            offset = len(blob)
            blob.extend(data)
            return offset
        dynstr_off = append_aligned(dynstr, 1)
        dynsym_off = append_aligned(dynsym, 8)
        rel_off = append_aligned(rel, 8)
        shstr_off = append_aligned(shstr, 1)
        while len(blob) % 8:
            blob.append(0)
        shoff = len(blob)
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (name_offsets[".dynstr"], 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),
            (name_offsets[".dynsym"], 11, 0, 0, dynsym_off, len(dynsym), 1, 1, 8, 24),
            (name_offsets[".rel.dyn"], 9, 0, 0, rel_off, len(rel), 2, 0, 8, 16),
            (name_offsets[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
        ]
        for section in sections:
            blob.extend(struct.pack("<IIQQQQIIQQ", *section))
        ident = bytes((127, 69, 76, 70, 2, 1, 1)) + bytes(9)
        blob[:64] = struct.pack(
            "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0, 0, shoff, 0,
            64, 56, 0, 64, len(sections), 4,
        )
        return bytes(blob)

    def test_rel_relocation_is_parsed_without_fabricated_addend(self):
        indexer = WholeBinaryFunctionIndexer(self._minimal_rel_elf(), {})
        self.assertEqual(indexer.elf_metadata["parse_status"], "supported_elf64_little_x86_64")
        self.assertEqual(indexer.elf_metadata["relocation_formats"], ["REL"])
        relocation = indexer.relocations[0x400100]
        self.assertEqual(relocation["symbol"], "puts")
        self.assertEqual(relocation["type"], 6)
        self.assertIsNone(relocation["addend"])
        self.assertEqual(relocation["addend_kind"], "implicit_in_place")

    def test_malformed_section_table_is_reported_without_fake_segment(self):
        blob = bytearray(self._minimal_rel_elf())
        struct.pack_into("<Q", blob, 40, len(blob) - 8)
        indexer = WholeBinaryFunctionIndexer(bytes(blob), {})
        self.assertEqual(indexer.elf_metadata["parse_status"], "malformed")
        self.assertIn("section-header table", indexer.elf_metadata["parse_error"])
        self.assertEqual(indexer.segments, [])

    def test_sectionless_elf_retains_loadable_segments(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc is required for sectionless ELF integration")
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-sectionless-") as temp:
            c_path = os.path.join(temp, "a.c")
            elf_path = os.path.join(temp, "a")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write("int main(void) { return 0; }")
            subprocess.run([gcc, "-fPIE", "-pie", c_path, "-o", elf_path],
                           check=True, capture_output=True, text=True)
            with open(elf_path, "rb") as handle:
                blob = bytearray(handle.read())
            struct.pack_into("<Q", blob, 40, 0)
            struct.pack_into("<HHH", blob, 58, 0, 0, 0)
            indexer = WholeBinaryFunctionIndexer(bytes(blob), {})
            self.assertEqual(indexer.elf_metadata["parse_status"],
                             "supported_elf64_little_x86_64_no_sections")
            self.assertTrue(indexer.segments)
            self.assertTrue(indexer.executable_ranges)


class TestPhaseHElfRelocationHardening(unittest.TestCase):
    @staticmethod
    def _minimal_rel_elf():
        z = bytes((0,))
        shstr = z + b".dynstr" + z + b".dynsym" + z + b".rel.dyn" + z + b".shstrtab" + z
        name_offsets = {name: shstr.index(name.encode()) for name in (".dynstr", ".dynsym", ".rel.dyn", ".shstrtab")}
        dynstr = z + b"puts" + z
        dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x10, 0, 0, 0, 0)
        rel = struct.pack("<QQ", 0x400100, (1 << 32) | 6)
        blob = bytearray(64)
        def append_aligned(data, alignment):
            while len(blob) % alignment:
                blob.append(0)
            offset = len(blob)
            blob.extend(data)
            return offset
        dynstr_off = append_aligned(dynstr, 1)
        dynsym_off = append_aligned(dynsym, 8)
        rel_off = append_aligned(rel, 8)
        shstr_off = append_aligned(shstr, 1)
        while len(blob) % 8:
            blob.append(0)
        shoff = len(blob)
        sections = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (name_offsets[".dynstr"], 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),
            (name_offsets[".dynsym"], 11, 0, 0, dynsym_off, len(dynsym), 1, 1, 8, 24),
            (name_offsets[".rel.dyn"], 9, 0, 0, rel_off, len(rel), 2, 0, 8, 16),
            (name_offsets[".shstrtab"], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
        ]
        for section in sections:
            blob.extend(struct.pack("<IIQQQQIIQQ", *section))
        ident = bytes((127, 69, 76, 70, 2, 1, 1)) + bytes(9)
        blob[:64] = struct.pack(
            "<16sHHIQQQIHHHHHH", ident, 3, 62, 1, 0, 0, shoff, 0,
            64, 56, 0, 64, len(sections), 4,
        )
        return bytes(blob)

    def test_rel_relocation_is_parsed_without_fabricated_addend(self):
        indexer = WholeBinaryFunctionIndexer(self._minimal_rel_elf(), {})
        self.assertEqual(indexer.elf_metadata["parse_status"], "supported_elf64_little_x86_64")
        self.assertEqual(indexer.elf_metadata["relocation_formats"], ["REL"])
        relocation = indexer.relocations[0x400100]
        self.assertEqual(relocation["symbol"], "puts")
        self.assertEqual(relocation["type"], 6)
        self.assertIsNone(relocation["addend"])
        self.assertEqual(relocation["addend_kind"], "implicit_in_place")

    def test_malformed_section_table_is_reported_without_fake_segment(self):
        blob = bytearray(self._minimal_rel_elf())
        struct.pack_into("<Q", blob, 40, len(blob) - 8)
        indexer = WholeBinaryFunctionIndexer(bytes(blob), {})
        self.assertEqual(indexer.elf_metadata["parse_status"], "malformed")
        self.assertIn("section-header table", indexer.elf_metadata["parse_error"])
        self.assertEqual(indexer.segments, [])

    def test_sectionless_elf_retains_loadable_segments(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc is required for sectionless ELF integration")
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-sectionless-") as temp:
            c_path = os.path.join(temp, "a.c")
            elf_path = os.path.join(temp, "a")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write("int main(void) { return 0; }")
            subprocess.run([gcc, "-fPIE", "-pie", c_path, "-o", elf_path],
                           check=True, capture_output=True, text=True)
            with open(elf_path, "rb") as handle:
                blob = bytearray(handle.read())
            struct.pack_into("<Q", blob, 40, 0)
            struct.pack_into("<HHH", blob, 58, 0, 0, 0)
            indexer = WholeBinaryFunctionIndexer(bytes(blob), {})
            self.assertEqual(indexer.elf_metadata["parse_status"],
                             "supported_elf64_little_x86_64_no_sections")
            self.assertTrue(indexer.segments)
            self.assertTrue(indexer.executable_ranges)


class TestPhaseHElfFormatGuards(unittest.TestCase):
    def _header(self, elf_class, data_encoding, machine, elf_type=2):
        blob = bytearray(64)
        blob[:4] = b"ELF"
        blob[4] = elf_class
        blob[5] = data_encoding
        blob[6] = 1
        endian = "<" if data_encoding == 1 else ">"
        struct.pack_into(endian + "H", blob, 16, elf_type)
        struct.pack_into(endian + "H", blob, 18, machine)
        return bytes(blob)

    def test_truncated_elf_identification_is_malformed_not_generic_binary(self):
        indexer = WholeBinaryFunctionIndexer(bytes((127, 69, 76, 70, 2, 1)), {})
        self.assertTrue(indexer.elf_metadata["is_elf"])
        self.assertEqual(indexer.elf_metadata["parse_status"], "malformed")
        self.assertEqual(indexer.elf_metadata["parse_error"],
                         "ELF identification header is truncated")
        self.assertEqual(indexer.segments, [])

    def test_elf32_is_explicitly_rejected_without_fallback_mapping(self):
        indexer = WholeBinaryFunctionIndexer(self._header(1, 1, 3), {})
        self.assertEqual(indexer.elf_metadata["parse_status"], "unsupported")
        self.assertEqual(indexer.elf_metadata["elf_class"], 32)
        self.assertEqual(indexer.elf_metadata["machine_name"], "x86")
        self.assertEqual(indexer.segments, [])

    def test_big_endian_elf64_is_explicitly_rejected(self):
        indexer = WholeBinaryFunctionIndexer(self._header(2, 2, 62), {})
        self.assertEqual(indexer.elf_metadata["endianness"], "big")
        self.assertEqual(indexer.elf_metadata["parse_status"], "unsupported")
        self.assertEqual(indexer.segments, [])

    def test_non_x86_64_elf64_is_explicitly_rejected(self):
        indexer = WholeBinaryFunctionIndexer(self._header(2, 1, 183), {})
        self.assertEqual(indexer.elf_metadata["machine_name"], "aarch64")
        self.assertEqual(indexer.elf_metadata["parse_status"], "unsupported")
        self.assertEqual(indexer.segments, [])


class TestPhaseHRealBinaryIntegration(unittest.TestCase):
    def test_compiled_noplt_elf_resolves_rip_relative_got_import(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc is required for the real-ELF GOT integration test")
        source = [
            "#include <stdio.h>",
            "__attribute__((noinline)) int invoke_import(void) {",
            '    return puts("got-backed import") < 0;',
            "}",
            "int main(void) { return invoke_import(); }",
        ]
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-got-") as temp:
            c_path = os.path.join(temp, "got_fixture.c")
            elf_path = os.path.join(temp, "got_fixture")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write(chr(10).join(source))
            subprocess.run(
                [gcc, "-O0", "-g", "-fno-inline", "-fno-pie", "-no-pie",
                 "-fno-plt", c_path, "-o", elf_path],
                check=True, capture_output=True, text=True,
            )
            with open(elf_path, "rb") as handle:
                data = handle.read()
            indexer = WholeBinaryFunctionIndexer(data, {})
            self.assertIn("puts", indexer.got_symbols.values(),
                          "ELF relocation parser did not index puts GOT relocation")
            self.assertTrue(any(
                item.get("symbol") == "puts" and item.get("type") in {6, 7}
                for item in indexer.relocations.values()
            ), "ELF relocation parser did not preserve the relocation type")
            target_va = next(
                (va for va, name in indexer.symtab_symbols.items()
                 if name == "invoke_import"),
                None,
            )
            self.assertIsNotNone(target_va)
            bundle = indexer.analyze_function(target_va=target_va)
            result = AnalysisCommandRegistry._classify_call_sites(
                bundle.disassembly_lines, bundle.cfg_blocks,
                executable_ranges=indexer.executable_ranges,
                function_starts=(set(indexer.function_symbol_vas)
                                 | set(indexer.discovered_function_starts)),
                got_symbols=indexer.got_symbols,
                binary_data=indexer.data,
                load_segments=indexer.segments,
                relocation_info=indexer.relocations,
            )
            self.assertTrue(any(
                site.get("resolution") == "relocation_resolved_got_symbol"
                and site.get("symbol") == "puts"
                and site.get("relocation_kind") in {"R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT"}
                and site.get("relocation_format") in {"REL", "RELA"}
                for site in result["sites"]
            ), result)

    def test_compiled_pie_elf_resolves_relocation_backed_import(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc is required for PIE relocation integration")
        source = [
            "#include <stdio.h>",
            "__attribute__((noinline)) int invoke_import(void) {",
            '    return puts("PIE relocation fixture") < 0;',
            "}",
            "int main(void) { return invoke_import(); }",
        ]
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-pie-") as temp:
            c_path = os.path.join(temp, "pie.c")
            elf_path = os.path.join(temp, "pie")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write(chr(10).join(source))
            subprocess.run(
                [gcc, "-O2", "-fPIE", "-pie", "-fno-plt", c_path, "-o", elf_path],
                check=True, capture_output=True, text=True,
            )
            with open(elf_path, "rb") as handle:
                indexer = WholeBinaryFunctionIndexer(handle.read(), {})
            self.assertTrue(indexer.elf_metadata["is_pie"])
            self.assertEqual(indexer.elf_metadata["elf_type"], 3)
            self.assertIn("RELA", indexer.elf_metadata["relocation_formats"])
            self.assertIn("puts", indexer.got_symbols.values())
            puts_relocation = next(
                item for item in indexer.relocations.values()
                if item.get("symbol") == "puts"
            )
            self.assertEqual(puts_relocation["relocation_format"], "RELA")
            self.assertEqual(puts_relocation["addend_kind"], "explicit")
            self.assertIn(puts_relocation["type"], {6, 7})

    def test_optimized_stripped_pie_keeps_load_mapping_and_entrypoint(self):
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc is required for optimized stripped PIE integration")
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-stripped-") as temp:
            c_path = os.path.join(temp, "stripped.c")
            elf_path = os.path.join(temp, "stripped")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write("static __attribute__((noinline)) int f(int x) { return x * 7; } int main(void) { return f(6) == 42 ? 0 : 1; }")
            subprocess.run(
                [gcc, "-O2", "-fPIE", "-pie", "-s", c_path, "-o", elf_path],
                check=True, capture_output=True, text=True,
            )
            with open(elf_path, "rb") as handle:
                indexer = WholeBinaryFunctionIndexer(handle.read(), {})
            self.assertEqual(indexer.elf_metadata["parse_status"],
                             "supported_elf64_little_x86_64")
            self.assertTrue(indexer.elf_metadata["is_pie"])
            self.assertTrue(indexer.segments)
            self.assertTrue(indexer.executable_ranges)
            self.assertTrue(any(
                lo <= indexer.entry_va < hi for lo, hi, _ in indexer.segments
            ))
            self.assertIsNotNone(indexer.va_to_file_offset(indexer.entry_va))

    def test_compiled_elf_runs_through_reverse_forge_pipeline(self):
        gcc = shutil.which("gcc")
        objdump = shutil.which("objdump")
        if not gcc or not objdump:
            self.skipTest("gcc and objdump are required for the real-ELF integration test")
        source = "\n".join([
            "#include <stdint.h>",
            "volatile int source_value = 17;",
            "__attribute__((noinline)) int read_source(void) { return source_value; }",
            "__attribute__((noinline)) int transform_value(int value) { volatile int local = value + 3; return local; }",
            "__attribute__((noinline)) void consume_value(int value) { volatile int observed = value; (void)observed; }",
            "__attribute__((noinline)) int invoke_callback(int (*fn)(int), int value) { return fn(value); }",
            "__attribute__((noinline)) int pipeline_target(void) { int value = read_source(); int transformed = invoke_callback(transform_value, value); consume_value(transformed); return transformed; }",
            "int main(void) { return pipeline_target() == 20 ? 0 : 1; }",
        ])
        with tempfile.TemporaryDirectory(prefix="rf-phase-h-") as temp:
            c_path = os.path.join(temp, "phase_h_fixture.c")
            elf_path = os.path.join(temp, "phase_h_fixture")
            with open(c_path, "w", encoding="utf-8") as handle:
                handle.write(source)
            subprocess.run(
                [gcc, "-O0", "-g", "-fno-inline", "-fno-pie", "-no-pie", c_path, "-o", elf_path],
                check=True, capture_output=True, text=True,
            )
            with open(elf_path, "rb") as handle:
                self.assertEqual(handle.read(4), b"\x7fELF")
            state = AnalysisOrchestrator(elf_path).run()
            self.assertFalse(state.failed_commands, state.failed_commands)
            self.assertIn("deep_analyze_functions", state.completed_commands)
            analyses = state.facts.get("function_analyses", [])
            self.assertTrue(analyses, "No function analyses returned for compiled ELF")
            analyzed = [item for item in analyses if item.get("instruction_count", 0) > 0 and item.get("cfg_blocks", 0) > 0]
            self.assertTrue(analyzed, "No actual CFG/instruction bundle analyzed")
            self.assertTrue(all("cfg_register_dataflow" in item for item in analyzed))
            self.assertTrue(all("cfg_stack_dataflow" in item for item in analyzed))
            self.assertTrue(all(item.get("binary_format", {}).get("parse_status") ==
                                "supported_elf64_little_x86_64" for item in analyzed))
            self.assertTrue(all("relocation_count" in item for item in analyzed))
            self.assertTrue(all(item["cfg_register_dataflow"].get("converged", False) for item in analyzed))
            call_sites = [
                site
                for item in analyzed
                for site in item.get("call_site_analysis", {}).get("sites", [])
            ]
            self.assertTrue(any(site.get("resolution") == "direct_address" for site in call_sites))
            self.assertTrue(any(site.get("resolution") == "unresolved_indirect" for site in call_sites),
                            "Compiled function-pointer call was not identified as indirect")
            target = next(item for item in analyzed if item.get("name") == "pipeline_target")
            register_flow = target["cfg_register_dataflow"]
            stack_flow = target["cfg_stack_dataflow"]
            self.assertGreater(register_flow.get("chain_count", 0), 0)
            self.assertGreater(stack_flow.get("chain_count", 0), 0)
            self.assertTrue(any(
                chain.get("definition_mnemonic") == "call_return"
                for chain in register_flow.get("chains", [])
            ), "Compiled ELF did not expose a call-return def-use chain")
            self.assertTrue(any(
                chain.get("use_mnemonic") in {"call", "callq"}
                and chain.get("register") == "rdi"
                for chain in register_flow.get("chains", [])
            ), "Compiled ELF did not expose SysV first-argument register consumption")


if __name__ == "__main__":
    unittest.main()
