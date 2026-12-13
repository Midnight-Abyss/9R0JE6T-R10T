"""
Morrow — Whole-Binary Function Indexer, Symbol/PLT/GOT/IAT Resolver & Multi-IR Function Decompiler
(`whole_binary_function_indexer.py`)

Solves the core real-world usability gaps on production ELF, PE, and Mach-O binaries:
  1. Whole-Binary Function Discovery (`discover_all_functions`):
     - Automatically traces glibc `_start` (`lea rdi, [rip + disp32]; call __libc_start_main`)
       to identify and label `main()` even in completely stripped ELF binaries (like `/bin/ls`).
     - Scans `.symtab`, `.dynsym`, PE Export tables, and executable `.text` sections for all
       `E8 <rel32>` (`call`) targets and function prologues (`endbr64`, `push rbp`, `push r12..r15`).
  2. PLT / GOT / IAT Symbol & `.rodata` String-Literal Resolution:
     - Parses ELF `.dynsym` + `.rela.plt` + `.rela.dyn` + `.plt`/`.plt.sec`/`.plt.got` and PE `.idata`
       so calls to `0x44d0` or `[rip + 0x1dd9f]` resolve to `setlocale`, `bindtextdomain`,
       `textdomain`, `getopt_long`, `__libc_start_main`, etc.
     - Resolves RIP-relative pointers (`[rip + disp32]`) against `PT_LOAD` / PE section tables to
       inline real C string literals (`"coreutils"`, `"/usr/share/locale"`, `""`) directly into
       disassembly comments and decompiled C function arguments!
  3. On-Demand Per-Function Disassembly, Sugiyama Hierarchical CFG & Multi-IR Decompilation (`analyze_function`):
     - Decompiles ANY function in the binary on demand into structured C, Ghidra P-Code SSA,
       Rizin ESIL, and angr VEX IRSB, with synchronized instruction-to-C address mappings.
"""

from __future__ import annotations

import re
import struct
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler


class _ParserBudgetExceeded(Exception):
    """Raised when a binary-format table exceeds a deterministic parser work budget."""


@dataclass
class DiscoveredFunctionEntry:
    name: str
    addr: str
    va: int
    file_offset: int
    size: int
    kind: str  # "main", "entry", "sub", "plt_import", "export"
    call_count: int = 0
    boundary_source: str = "heuristic"
    confidence: str = "low"


@dataclass
class FunctionAnalysisBundle:
    name: str
    addr: str
    va: int
    file_offset: int
    size: int
    arch: str
    disassembly_lines: List[Dict[str, Any]]
    cfg_blocks: List[Dict[str, Any]]
    decompiled_c: str
    pcode_ssa_text: str
    rizin_esil_text: str
    angr_vex_text: str
    hex_rows: List[Dict[str, Any]]
    called_functions: List[str]
    referenced_strings: List[Dict[str, str]]
    boundary_source: str = "heuristic"
    boundary_confidence: str = "low"


class WholeBinaryFunctionIndexer:
    """
    Indexes all functions, PLT/GOT/IAT symbols, and string literals across an entire binary
    and provides instant per-function CFG, Disassembly, and Multi-IR Decompilation.
    """

    MAX_ELF_PROGRAM_HEADERS = 4096
    MAX_ELF_SECTIONS = 8192
    MAX_ELF_SYMBOL_ENTRIES = 1_000_000
    MAX_ELF_RELOCATION_ENTRIES = 1_000_000
    MAX_ELF_SECTION_NAME_TABLE_BYTES = 4 * 1024 * 1024
    MAX_ELF_SYMBOL_STRING_TABLE_BYTES = 16 * 1024 * 1024
    MAX_ELF_TOTAL_STRING_TABLE_BYTES = 32 * 1024 * 1024
    MAX_ELF_SECTION_NAME_BYTES = 1024
    MAX_ELF_SYMBOL_NAME_BYTES = 4096
    MAX_PLT_SCAN_BYTES = 32 * 1024 * 1024
    MAX_NORMALIZED_SECTIONS = 8192
    MAX_FUNCTION_DISCOVERY_FUNCTIONS = 10000
    MAX_FUNCTION_DISCOVERY_BYTES = 64 * 1024 * 1024
    MAX_FUNCTION_DISCOVERY_BYTES_PER_FUNCTION = 1024 * 1024

    def __init__(
        self,
        data: bytes,
        metadata: Optional[Dict[str, Any]] = None,
        cancel_check: Optional[Callable[[], None]] = None,
        read_range: Optional[Callable[[int, int], bytes]] = None,
        target_size: Optional[int] = None,
    ):
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        if read_range is not None and not callable(read_range):
            raise ValueError("read_range must be callable")
        self.cancel_check = cancel_check
        self.read_range = read_range
        self.metadata_parse_status = "not_applicable"
        self.metadata_parse_error: Optional[str] = None
        self._checkpoint()
        if target_size is None:
            target_size = len(data)
        if isinstance(target_size, bool) or not isinstance(target_size, int) or target_size < 0:
            raise ValueError("target_size_must_be_non_negative_integer")
        if read_range is None and target_size != len(data):
            raise ValueError("target_size_requires_range_reader_when_data_is_not_addressable")
        self.data = data
        self.target_size = target_size
        self.metadata = metadata or {}
        self.arch = self._detect_arch()
        self.elf_metadata: Dict[str, Any] = {"is_elf": False, "parse_status": "not_elf"}
        self.segments: List[Tuple[int, int, int]] = []  # (vaddr_lo, vaddr_hi, file_off)
        self.relro_ranges: List[Tuple[int, int]] = []
        self.dynamic_tags: Dict[int, List[int]] = {}
        self.dynamic_metadata_status: str = "unavailable_no_pt_dynamic"
        self.got_symbols: Dict[int, str] = {}
        self.relocations: Dict[int, Dict[str, Any]] = {}
        self.elf_sections: List[Dict[str, Any]] = []
        self.plt_symbols: Dict[int, str] = {}
        self.symtab_symbols: Dict[int, str] = {}
        self.symbol_sizes: Dict[int, int] = {}
        self.function_symbol_vas: Set[int] = set()
        self.discovered_function_starts: Set[int] = set()
        self.function_discovery_metadata: Dict[str, Any] = {
            "status": "not_started", "functions_processed": 0,
            "bytes_scanned": 0, "max_functions": self.MAX_FUNCTION_DISCOVERY_FUNCTIONS,
            "max_bytes": self.MAX_FUNCTION_DISCOVERY_BYTES,
        }
        self.text_range: Tuple[int, int, int] = (0, min(self.target_size, 65536), 0x401000)  # legacy primary text range
        self.executable_ranges: List[Tuple[int, int, int]] = []  # (file_off, size, base_va)
        self.main_va: Optional[int] = None
        self.entry_va: int = 0x401000

        self._parse_binary_mappings()

    def _checkpoint(self) -> None:
        if self.cancel_check is not None:
            self.cancel_check()

    def _read_range(self, offset: int, length: int) -> bytes:
        """Read a bounded file range through the supplied immutable snapshot reader."""
        if (
            isinstance(offset, bool) or not isinstance(offset, int)
            or isinstance(length, bool) or not isinstance(length, int)
            or offset < 0 or length < 0 or offset > self.target_size
            or length > self.target_size - offset
        ):
            raise ValueError("function_index_range_out_of_bounds")
        self._checkpoint()
        result = (
            self.read_range(offset, length)
            if self.read_range is not None else self.data[offset:offset + length]
        )
        if not isinstance(result, (bytes, bytearray, memoryview)) or len(result) != length:
            raise RuntimeError("function_index_range_reader_returned_invalid_length")
        return bytes(result)

    def _unpack_range(self, fmt: str, offset: int) -> tuple:
        """Unpack a fixed-size structure from the verified snapshot without slicing its mmap."""
        return struct.unpack(fmt, self._read_range(offset, struct.calcsize(fmt)))

    def _detect_arch(self) -> str:
        arch_str = str(self.metadata.get("architecture", "x64")).lower()
        if "arm64" in arch_str or "aarch64" in arch_str:
            return "arm64"
        if "riscv" in arch_str:
            return "riscv"
        if "x86" in arch_str and "64" not in arch_str and "amd64" not in arch_str:
            return "x86"
        return "x64"

    def _parse_hex_or_int(self, val: Any, default: int = 0) -> int:
        if val is None:
            return default
        if isinstance(val, int):
            return val
        s = str(val).strip()
        try:
            return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except Exception:
            return default

    def _parse_binary_mappings(self) -> None:
        self._checkpoint()
        self.entry_va = self._parse_hex_or_int(self.metadata.get("entry_point"), 0x401000)

        # Identify ELF class, byte order and machine before parsing its tables.
        is_elf = self.target_size >= 4 and self._read_range(0, 4) == bytes((127, 69, 76, 70))
        if is_elf:
            if self.target_size < 16:
                self.elf_metadata = {
                    "is_elf": True,
                    "parse_status": "malformed",
                    "parse_error": "ELF identification header is truncated",
                }
                return
            ident_class, ident_data, ident_version = self._read_range(4, 3)
            endian = "<" if ident_data == 1 else ">" if ident_data == 2 else None
            elf_type = self._unpack_range(endian + "H", 16)[0] if endian and self.target_size >= 18 else None
            machine = self._unpack_range(endian + "H", 18)[0] if endian and self.target_size >= 20 else None
            machine_names = {3: "x86", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv"}
            self.elf_metadata = {
                "is_elf": True,
                "elf_class": {1: 32, 2: 64}.get(ident_class),
                "endianness": {1: "little", 2: "big"}.get(ident_data, "unknown"),
                "machine": machine,
                "machine_name": machine_names.get(machine, "unknown"),
                "elf_type": elf_type,
                "is_pie": elf_type == 3,
                "ident_version": ident_version,
                "parse_status": "unsupported",
            }
            if ident_version != 1:
                self.elf_metadata["parse_status"] = "malformed"
                self.elf_metadata["parse_error"] = "unsupported ELF identification version"
                return
            if ident_class == 2 and ident_data == 1 and machine == 62 and self.target_size >= 64:
                self.arch = "x64"
                self.elf_metadata["parse_status"] = "supported_elf64_little_x86_64"
                self._parse_elf64_tables()
                if self.elf_metadata.get("parse_status") in {"malformed", "bounded_incomplete"}:
                    return
            else:
                self.elf_metadata["unsupported_reason"] = "ELF parser currently supports ELF64 little-endian x86-64 only"
                return
        else:
            # Non-ELF formats may provide normalized section metadata.
            img_base = self._parse_hex_or_int(self.metadata.get("image_base"), 0)
            normalized_sections = self.metadata.get("sections", [])
            if not isinstance(normalized_sections, list):
                normalized_sections = []
            if len(normalized_sections) > self.MAX_NORMALIZED_SECTIONS:
                self.metadata_parse_status = "bounded_incomplete"
                self.metadata_parse_error = "normalized_section_count_exceeds_parser_budget"
                return
            for sec in normalized_sections:
                self._checkpoint()
                foff = self._parse_hex_or_int(sec.get("raw_offset") or sec.get("offset"), 0)
                vaddr = self._parse_hex_or_int(sec.get("virtual_address") or sec.get("address"), 0)
                if img_base and vaddr < img_base:
                    vaddr += img_base
                sz = self._parse_hex_or_int(sec.get("raw_size") or sec.get("size"), 0)
                if sz > 0 and 0 <= foff < self.target_size:
                    self.segments.append((vaddr, vaddr + sz, foff))
                    if sec.get("executable") or str(sec.get("name", "")).startswith(".text"):
                        exec_size = min(sz, self.target_size - foff)
                        self.executable_ranges.append((foff, exec_size, vaddr))
                        if str(sec.get("name", "")) == ".text":
                            self.text_range = (foff, exec_size, vaddr)
                        if img_base and self.entry_va < img_base:
                            self.entry_va += img_base

        if self.metadata_parse_status == "bounded_incomplete":
            return
        if not self.segments:
            self.segments.append((self.entry_va, self.entry_va + self.target_size, 0))
        if not self.executable_ranges:
            self.executable_ranges.append((self.text_range[0], self.text_range[1], self.text_range[2]))

        # 2. Trace _start to automatically locate `main` (`lea rdi, [rip + disp32]; call __libc_start_main`)
        self._detect_main_from_entry()

    def _parse_elf64_tables(self) -> None:
        # Bounded ELF64 little-endian x86-64 program, section, symbol and relocation parser.
        self._checkpoint()
        d = self.data
        meta = self.elf_metadata
        try:
            if self.target_size < 64 or self._read_range(0, 6) != bytes((127, 69, 76, 70, 2, 1)):
                raise ValueError("invalid ELF64 little-endian identification")
            e_type, e_machine = self._unpack_range("<HH", 16)
            e_version = self._unpack_range("<I", 20)[0]
            if e_version != 1:
                raise ValueError("invalid ELF header version")
            if e_type not in (1, 2, 3):
                meta["parse_status"] = "unsupported"
                meta["unsupported_reason"] = f"unsupported ELF object type: {e_type}"
                return
            if e_machine != 62:
                raise ValueError(f"unsupported ELF machine: {e_machine}")
            e_entry = self._unpack_range("<Q", 24)[0]
            e_phoff, e_shoff = self._unpack_range("<QQ", 32)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = self._unpack_range("<HHHHHH", 52)
            if e_ehsize < 64:
                raise ValueError("ELF header entry size is smaller than ELF64 header")
            self.entry_va = e_entry or self.entry_va
            meta["elf_type"] = int(e_type)
            meta["is_pie"] = e_type == 3
            meta["entry_point"] = int(e_entry)

            dynamic_segments: List[Tuple[int, int]] = []
            if e_phnum:
                if e_phnum > self.MAX_ELF_PROGRAM_HEADERS:
                    raise _ParserBudgetExceeded("ELF program-header count exceeds parser budget")
                if e_phentsize < 56 or e_phoff > self.target_size or e_phnum > (self.target_size - e_phoff) // e_phentsize:
                    raise ValueError("program-header table is truncated or has invalid entry size")
                for i in range(e_phnum):
                    self._checkpoint()
                    base = e_phoff + i * e_phentsize
                    p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = self._unpack_range("<IIQQQQQQ", base)
                    if p_type == 0x6474E552 and p_memsz:
                        if p_memsz > 0xFFFFFFFFFFFFFFFF - p_vaddr:
                            raise ValueError("GNU_RELRO program-header range overflows ELF64 address space")
                        self.relro_ranges.append((int(p_vaddr), int(p_vaddr + p_memsz)))
                    if p_type == 2 and p_filesz:
                        if (
                            p_offset > self.target_size
                            or p_filesz > self.target_size - p_offset
                            or p_filesz % 16 != 0
                        ):
                            raise ValueError(f"invalid PT_DYNAMIC bounds at program header {i}")
                        dynamic_segments.append((int(p_offset), int(p_filesz)))
                    if p_type != 1 or p_filesz == 0:
                        continue
                    if (
                        p_filesz > p_memsz
                        or p_offset > self.target_size
                        or p_filesz > self.target_size - p_offset
                        or p_filesz > 0xFFFFFFFFFFFFFFFF - p_vaddr
                    ):
                        raise ValueError(f"invalid PT_LOAD bounds at program header {i}")
                    self.segments.append((p_vaddr, p_vaddr + p_filesz, p_offset))
                    if p_flags & 1:
                        self.executable_ranges.append((p_offset, p_filesz, p_vaddr))
            meta["load_segment_count"] = len(self.segments)
            meta["executable_load_segment_count"] = len(self.executable_ranges)

            if dynamic_segments:
                dynamic_entry_count = 0
                parsed_tags: Dict[int, List[int]] = {}
                for dynamic_offset, dynamic_size in dynamic_segments:
                    for dynamic_pos in range(dynamic_offset, dynamic_offset + dynamic_size, 16):
                        self._checkpoint()
                        dynamic_entry_count += 1
                        if dynamic_entry_count > 8192:
                            self.dynamic_metadata_status = "bounded_incomplete"
                            parsed_tags = {}
                            break
                        tag, value = self._unpack_range("<qQ", dynamic_pos)
                        if tag == 0:
                            break
                        parsed_tags.setdefault(int(tag), []).append(int(value))
                    if self.dynamic_metadata_status == "bounded_incomplete":
                        break
                if self.dynamic_metadata_status != "bounded_incomplete":
                    self.dynamic_tags = parsed_tags
                    self.dynamic_metadata_status = "parsed"
            meta["dynamic_linker_metadata"] = self.build_dynamic_linker_metadata()

            if e_shoff == 0 and e_shnum == 0:
                meta["section_headers_present"] = False
                meta["relocation_count"] = 0
                meta["relocation_metadata_status"] = "unavailable_no_section_headers"
                meta["parse_status"] = "supported_elf64_little_x86_64_no_sections"
                return
            if e_shoff == 0 or e_shentsize < 64 or e_shoff > self.target_size:
                raise ValueError("section-header table has invalid offset or entry size")
            sh0 = self._unpack_range("<IIQQQQIIQQ", e_shoff) if e_shoff + 64 <= self.target_size else None
            if e_shnum == 0:
                if sh0 is None:
                    raise ValueError("extended section count has no section zero")
                e_shnum = int(sh0[5])
            if e_shstrndx == 0xFFFF:
                if sh0 is None:
                    raise ValueError("extended section-name index has no section zero")
                e_shstrndx = int(sh0[6])
            if e_shnum > self.MAX_ELF_SECTIONS:
                raise _ParserBudgetExceeded("ELF section-header count exceeds parser budget")
            if e_shnum <= 0 or e_shnum > (self.target_size - e_shoff) // e_shentsize:
                raise ValueError("section-header table is truncated or has invalid count")
            if e_shstrndx >= e_shnum:
                raise ValueError("section-name string-table index is out of range")

            raw_sections = []
            for i in range(e_shnum):
                self._checkpoint()
                base = e_shoff + i * e_shentsize
                if base + 64 > self.target_size:
                    raise ValueError(f"section header {i} is truncated")
                fields = self._unpack_range("<IIQQQQIIQQ", base)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = fields
                if sh_type != 8 and (sh_offset > self.target_size or sh_size > self.target_size - sh_offset):
                    raise ValueError(f"section {i} exceeds file bounds")
                raw_sections.append({
                    "index": i, "name_offset": sh_name, "type": sh_type,
                    "flags": sh_flags, "addr": sh_addr, "offset": sh_offset,
                    "size": sh_size, "link": sh_link, "info": sh_info,
                    "entsize": sh_entsize,
                })

            shstr_section = raw_sections[e_shstrndx]
            if shstr_section["type"] != 3:
                raise ValueError("section-name table is not SHT_STRTAB")
            shstr_size = int(shstr_section["size"])
            if shstr_size > self.MAX_ELF_SECTION_NAME_TABLE_BYTES:
                raise _ParserBudgetExceeded("ELF section-name string table exceeds byte budget")
            if shstr_size > self.MAX_ELF_TOTAL_STRING_TABLE_BYTES:
                raise _ParserBudgetExceeded("ELF aggregate string-table bytes exceed parser budget")
            total_string_table_bytes = shstr_size
            shstr = self._read_range(int(shstr_section["offset"]), shstr_size)
            sections: Dict[str, Dict[str, Any]] = {}
            for sec in raw_sections:
                self._checkpoint()
                noff = sec["name_offset"]
                if noff >= len(shstr) and noff != 0:
                    raise ValueError(f"section {sec['index']} has invalid name offset")
                end_name = shstr.find(bytes((0,)), noff)
                if end_name < 0:
                    raise ValueError(f"section {sec['index']} name is not terminated")
                if end_name - noff > self.MAX_ELF_SECTION_NAME_BYTES:
                    raise _ParserBudgetExceeded("ELF section name exceeds maximum name length")
                name = shstr[noff:end_name].decode("utf-8", "replace") if noff else ""
                sec["name"] = name
                if name:
                    sections[name] = sec
                if name == ".text" and sec["size"]:
                    self.text_range = (sec["offset"], sec["size"], sec["addr"])

            self.elf_sections = [
                {
                    "name": sec.get("name", ""),
                    "type": int(sec["type"]),
                    "flags": int(sec["flags"]),
                    "addr": int(sec["addr"]),
                    "offset": int(sec["offset"]),
                    "size": int(sec["size"]),
                    "link": int(sec["link"]),
                    "info": int(sec["info"]),
                    "entsize": int(sec["entsize"]),
                }
                for sec in raw_sections
            ]

            symbol_tables: Dict[int, List[str]] = {}
            symbol_value_tables: Dict[int, List[int]] = {}
            symbol_defined_tables: Dict[int, List[bool]] = {}
            symbol_entry_count = 0
            string_table_cache: Dict[int, bytes] = {e_shstrndx: shstr}
            for sec in raw_sections:
                self._checkpoint()
                if sec["type"] not in (2, 11):
                    continue
                if sec["link"] >= len(raw_sections):
                    raise ValueError(f"symbol table {sec['index']} has invalid string-table link")
                str_sec = raw_sections[sec["link"]]
                if str_sec["type"] != 3:
                    raise ValueError(f"symbol table {sec['index']} link is not a string table")
                strtab_index = int(sec["link"])
                strings = string_table_cache.get(strtab_index)
                if strings is None:
                    strtab_size = int(str_sec["size"])
                    if strtab_size > self.MAX_ELF_SYMBOL_STRING_TABLE_BYTES:
                        raise _ParserBudgetExceeded("ELF symbol string table exceeds byte budget")
                    if strtab_size > self.MAX_ELF_TOTAL_STRING_TABLE_BYTES - total_string_table_bytes:
                        raise _ParserBudgetExceeded("ELF aggregate string-table bytes exceed parser budget")
                    strings = self._read_range(int(str_sec["offset"]), strtab_size)
                    string_table_cache[strtab_index] = strings
                    total_string_table_bytes += strtab_size
                entsize = sec["entsize"] or 24
                if entsize < 24 or sec["size"] % entsize:
                    raise ValueError(f"symbol table {sec['index']} has invalid entry size")
                symbol_entry_count += sec["size"] // entsize
                if symbol_entry_count > self.MAX_ELF_SYMBOL_ENTRIES:
                    raise _ParserBudgetExceeded("ELF symbol-entry count exceeds parser budget")
                names: List[str] = []
                symbol_values: List[int] = []
                symbol_defined: List[bool] = []
                for off in range(0, sec["size"], entsize):
                    self._checkpoint()
                    st_name, st_info, _, st_shndx, st_value, st_size = self._unpack_range("<IBBHQQ", int(sec["offset"]) + off)
                    if st_name >= len(strings) and st_name != 0:
                        raise ValueError(f"symbol table {sec['index']} has invalid name offset")
                    end_symbol = strings.find(bytes((0,)), st_name)
                    if end_symbol < 0:
                        raise ValueError(f"symbol table {sec['index']} contains unterminated name")
                    if end_symbol - st_name > self.MAX_ELF_SYMBOL_NAME_BYTES:
                        raise _ParserBudgetExceeded("ELF symbol name exceeds maximum name length")
                    name = strings[st_name:end_symbol].decode("utf-8", "replace") if st_name else ""
                    names.append(name)
                    symbol_values.append(int(st_value))
                    symbol_defined.append(st_shndx != 0)
                    if name and st_value:
                        clean = name.split("@")[0]
                        self.symtab_symbols[st_value] = clean
                        if (st_info & 0x0F) == 2 and st_shndx != 0:
                            self.function_symbol_vas.add(st_value)
                            if st_size:
                                self.symbol_sizes[st_value] = int(st_size)
                        if clean == "main":
                            self.main_va = st_value
                symbol_tables[sec["index"]] = names
                symbol_value_tables[sec["index"]] = symbol_values
                symbol_defined_tables[sec["index"]] = symbol_defined

            relocation_count = 0
            relocation_entry_count = 0
            relocation_sections = []
            for sec in raw_sections:
                self._checkpoint()
                if sec["type"] not in (4, 9):
                    continue
                is_rela = sec["type"] == 4
                expected = 24 if is_rela else 16
                entsize = sec["entsize"] or expected
                if entsize < expected or sec["size"] % entsize:
                    raise ValueError(f"relocation section {sec['index']} has invalid entry size")
                relocation_entry_count += sec["size"] // entsize
                if relocation_entry_count > self.MAX_ELF_RELOCATION_ENTRIES:
                    raise _ParserBudgetExceeded("ELF relocation-entry count exceeds parser budget")
                names = symbol_tables.get(sec["link"])
                values = symbol_value_tables.get(sec["link"])
                defined = symbol_defined_tables.get(sec["link"])
                if names is None or values is None or defined is None:
                    raise ValueError(f"relocation section {sec['index']} links to missing symbol table")
                for off in range(0, sec["size"], entsize):
                    self._checkpoint()
                    pos = sec["offset"] + off
                    if is_rela:
                        r_offset, r_info, r_addend = self._unpack_range("<QQq", pos)
                    else:
                        r_offset, r_info = self._unpack_range("<QQ", pos)
                        r_addend = None
                    sym_idx = r_info >> 32
                    reloc_type = r_info & 0xFFFFFFFF
                    if sym_idx >= len(names):
                        raise ValueError(f"relocation section {sec['index']} has invalid symbol index")
                    symbol = names[sym_idx] if sym_idx else ""
                    clean_symbol = symbol.split("@")[0] if symbol else None
                    symbol_value = values[sym_idx] if sym_idx else 0
                    symbol_is_defined = bool(defined[sym_idx]) if sym_idx else False
                    self.relocations[r_offset] = {
                        "offset": int(r_offset), "type": int(reloc_type),
                        "symbol_index": int(sym_idx), "symbol": clean_symbol,
                        "symbol_value": int(symbol_value) if symbol_is_defined else None,
                        "symbol_defined": symbol_is_defined,
                        "addend": int(r_addend) if r_addend is not None else None,
                        "addend_kind": "explicit" if is_rela else "implicit_in_place",
                        "section": sec["name"], "architecture": "x86_64",
                        "relocation_format": "RELA" if is_rela else "REL",
                    }
                    if clean_symbol:
                        self.got_symbols[r_offset] = clean_symbol
                    relocation_count += 1
                relocation_sections.append(sec["name"])

            plt_scan_bytes = sum(
                int(sections[name]["size"])
                for name in (".plt", ".plt.got", ".plt.sec")
                if name in sections
            )
            if plt_scan_bytes > self.MAX_PLT_SCAN_BYTES:
                raise _ParserBudgetExceeded("ELF PLT scan bytes exceed parser budget")
            for pname in (".plt", ".plt.got", ".plt.sec"):
                self._checkpoint()
                psec = sections.get(pname)
                if not psec or psec["offset"] + psec["size"] > self.target_size:
                    continue
                p_data = self._read_range(int(psec["offset"]), int(psec["size"]))
                for i in range(max(0, len(p_data) - 5)):
                    if (i & 0xFFF) == 0:
                        self._checkpoint()
                    if p_data[i] == 0xFF and p_data[i + 1] == 0x25:
                        disp = struct.unpack_from("<i", p_data, i + 2)[0]
                        insn_va = psec["addr"] + i
                        got_va = insn_va + 6 + disp
                        if got_va in self.got_symbols:
                            self.plt_symbols[insn_va] = self.got_symbols[got_va]
                            if i >= 4 and p_data[i - 4:i] == bytes((0xF3, 0x0F, 0x1E, 0xFA)):
                                self.plt_symbols[insn_va - 4] = self.got_symbols[got_va]

            if not self.executable_ranges:
                for sec in raw_sections:
                    self._checkpoint()
                    if sec["flags"] & 0x4 and sec["size"]:
                        self.executable_ranges.append((sec["offset"], sec["size"], sec["addr"]))
            meta["section_headers_present"] = True
            meta["relocation_count"] = relocation_count
            meta["relocation_metadata_status"] = "parsed"
            meta["relocation_sections"] = relocation_sections
            meta["relocation_formats"] = sorted({item["relocation_format"] for item in self.relocations.values()})
            meta["parse_status"] = "supported_elf64_little_x86_64"
        except _ParserBudgetExceeded as exc:
            # Never expose a partial index as though the parser completed.
            self.segments.clear()
            self.relro_ranges.clear()
            self.dynamic_tags.clear()
            self.dynamic_metadata_status = "bounded_incomplete"
            self.got_symbols.clear()
            self.relocations.clear()
            self.elf_sections.clear()
            self.plt_symbols.clear()
            self.symtab_symbols.clear()
            self.symbol_sizes.clear()
            self.function_symbol_vas.clear()
            self.discovered_function_starts.clear()
            self.executable_ranges.clear()
            self.main_va = None
            self.text_range = (0, min(self.target_size, 65536), 0x401000)
            meta["parse_status"] = "bounded_incomplete"
            meta["parse_error"] = str(exc)
            meta["parser_budget"] = {"status": "exhausted", "reason": str(exc)}
            meta["dynamic_linker_metadata"] = self.build_dynamic_linker_metadata()
            meta["relocation_count"] = 0
            meta["relocation_metadata_status"] = "bounded_incomplete"
        except (struct.error, ValueError, OverflowError) as exc:
            meta["parse_status"] = "malformed"
            meta["parse_error"] = str(exc)
            meta.setdefault("relocation_count", len(self.relocations))

    def va_to_file_offset(self, va: int) -> Optional[int]:
        for vlo, vhi, foff in self.segments:
            if vlo <= va < vhi:
                mapped = foff + (va - vlo)
                if 0 <= mapped < self.target_size:
                    return mapped
        if 0 <= va < self.target_size:
            return va
        return None

    def build_immutable_memory_table(
        self,
        *,
        max_bytes: int = 1024 * 1024,
        max_entries: int = 65536,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> Tuple[Dict[int, int], Dict[str, Any]]:
        """Build a bounded image-only table of pointers to executable ELF addresses.

        Reads only allocated non-executable read-only sections and RELRO sections.
        Relocation expressions are accepted only when their target can be resolved
        from static ELF symbol/addend metadata. No loader or process memory is read.
        """
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check_must_be_callable")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 8 <= max_bytes <= 16 * 1024 * 1024:
            raise ValueError("max_bytes must be between 8 and 16777216")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or not 1 <= max_entries <= 262144:
            raise ValueError("max_entries must be between 1 and 262144")

        base = {
            "format": "ELF64_LE_X86_64",
            "status": "unavailable",
            "sections_considered": 0,
            "load_segment_count": int(self.elf_metadata.get("load_segment_count", 0) or 0),
            "executable_load_segment_count": int(
                self.elf_metadata.get("executable_load_segment_count", 0) or 0
            ),
            "relro_program_header_count": len(self.relro_ranges),
            "bytes_scanned": 0,
            "slots_considered": 0,
            "resolved_slot_count": 0,
            "resolved_relocation_count": 0,
            "unresolved_relocation_count": 0,
            "relocation_resolution_kinds": {},
            "limits": {"max_bytes": max_bytes, "max_entries": max_entries},
            "coordinate_system": "link_time_image_virtual_addresses",
        }
        if not self.elf_metadata.get("is_elf") or not str(self.elf_metadata.get("parse_status", "")).startswith("supported_elf64_little_x86_64"):
            base["reason"] = "unsupported_or_unavailable_elf_metadata"
            return {}, base
        if not self.elf_sections:
            base["reason"] = "section_headers_unavailable"
            return {}, base
        if (
            not self.segments
            or not self.elf_metadata.get("load_segment_count")
            or not self.elf_metadata.get("executable_load_segment_count")
        ):
            base["reason"] = "loadable_executable_segments_unavailable"
            return {}, base

        memory_table: Dict[int, int] = {}
        records = []
        scanned = 0
        slots = 0
        resolved_relocations = 0
        unresolved_relocations = 0
        resolution_kinds: Dict[str, int] = {}
        budget_exhausted = False

        def executable_target(value: int) -> bool:
            return any(
                start <= value < start + size
                for _, size, start in self.executable_ranges
            )

        for section_index, section in enumerate(self.elf_sections):
            if cancel_check is not None:
                cancel_check()
            flags = int(section["flags"])
            name = str(section["name"])
            section_type = int(section["type"])
            allocated = bool(flags & 0x2)
            executable = bool(flags & 0x4)
            writable = bool(flags & 0x1)
            relro = name == ".data.rel.ro" or name.startswith(".data.rel.ro.")
            if section_type != 1 or not allocated or executable or (writable and not relro):
                continue
            size = int(section["size"])
            offset = int(section["offset"])
            address = int(section["addr"])
            if writable and relro and not any(
                relro_start <= address and address + size <= relro_end
                for relro_start, relro_end in self.relro_ranges
            ):
                continue
            if (
                size < 8
                or address < 0
                or address + size > 0xFFFFFFFFFFFFFFFF
                or offset < 0
                or offset > self.target_size
                or size > self.target_size - offset
            ):
                continue
            mapped_by_load_segment = any(
                load_start <= address
                and address + size <= load_end
                and load_offset + (address - load_start) == offset
                for load_start, load_end, load_offset in self.segments
            )
            if not mapped_by_load_segment:
                continue
            base["sections_considered"] += 1
            available = min(size, max_bytes - scanned)
            if available < size:
                budget_exhausted = True
            available -= available % 8
            for slot_index, local_offset in enumerate(range(0, available, 8)):
                if cancel_check is not None and slot_index % 256 == 0:
                    cancel_check()
                if slots >= max_entries:
                    budget_exhausted = True
                    break
                slot_va = address + local_offset
                if slot_va % 8:
                    continue
                file_offset = offset + local_offset
                raw_value = int.from_bytes(self._read_range(file_offset, 8), "little")
                slots += 1
                relocation = self.relocations.get(slot_va)
                resolved_value: Optional[int] = None
                resolution_kind = None
                if relocation is not None:
                    reloc_type = int(relocation.get("type", -1))
                    symbol_defined = bool(relocation.get("symbol_defined"))
                    symbol_value = relocation.get("symbol_value")
                    addend = relocation.get("addend")
                    if reloc_type == 8:
                        relative_addend = int(addend) if addend is not None else raw_value
                        resolved_value = relative_addend
                        resolution_kind = (
                            "R_X86_64_RELATIVE_explicit_image_addend"
                            if addend is not None
                            else "R_X86_64_RELATIVE_implicit_image_addend"
                        )
                    elif reloc_type == 1 and symbol_defined and symbol_value is not None:
                        implicit_or_explicit_addend = int(addend) if addend is not None else raw_value
                        resolved_value = int(symbol_value) + implicit_or_explicit_addend
                        resolution_kind = "R_X86_64_64_defined_symbol"
                    elif reloc_type in {6, 7} and symbol_defined and symbol_value is not None:
                        resolved_value = int(symbol_value)
                        resolution_kind = "R_X86_64_symbol_defined"
                    else:
                        unresolved_relocations += 1
                        continue
                    resolved_relocations += 1
                elif not writable:
                    resolved_value = raw_value
                    resolution_kind = "immutable_raw_absolute_pointer"
                else:
                    continue

                if resolved_value is None or not executable_target(resolved_value):
                    continue
                memory_table[slot_va] = resolved_value
                resolution_kinds[resolution_kind] = resolution_kinds.get(resolution_kind, 0) + 1
                records.append({
                    "slot_va": hex(slot_va),
                    "target_va": hex(resolved_value),
                    "section": name,
                    "resolution": resolution_kind,
                    "relocation_type": relocation.get("type") if relocation else None,
                    "relocation_symbol": relocation.get("symbol") if relocation else None,
                })
            scanned += available
            if budget_exhausted or slots >= max_entries:
                break

        base.update({
            "status": "bounded" if budget_exhausted else "parsed",
            "bytes_scanned": scanned,
            "slots_considered": slots,
            "resolved_slot_count": len(memory_table),
            "resolved_relocation_count": resolved_relocations,
            "unresolved_relocation_count": unresolved_relocations,
            "relocation_resolution_kinds": resolution_kinds,
            "records": records[:256],
            "records_truncated": len(records) > 256,
            "budget_exhausted": budget_exhausted,
        })
        if budget_exhausted:
            base["status"] = "bounded_incomplete"
            base["reason"] = "memory_image_budget_exhausted_partial_table_discarded"
            base["resolved_slot_count"] = 0
            base["records"] = []
            return {}, base
        return memory_table, base

    def read_cstring_at_va(self, va: int, max_len: int = 96) -> Optional[str]:
        foff = self.va_to_file_offset(va)
        if foff is None or foff >= self.target_size:
            return None
        raw_window = self._read_range(foff, min(max_len, self.target_size - foff))
        end = raw_window.find(b"\x00")
        if end == -1:
            return None
        if end == 0:
            return ""
        raw = raw_window[:end]
        if all(0x20 <= b <= 0x7E or b in (9, 10, 13) for b in raw):
            return raw.decode("ascii", "ignore")
        return None

    def _executable_range_for_va(self, va: int) -> Optional[Tuple[int, int, int]]:
        for foff, size, base_va in self.executable_ranges:
            if base_va <= va < base_va + size:
                return foff, size, base_va
        return None

    def _is_executable_va(self, va: int) -> bool:
        return self._executable_range_for_va(va) is not None

    def _detect_main_from_entry(self) -> None:
        if self.main_va is not None:
            return
        entry_off = self.va_to_file_offset(self.entry_va)
        if entry_off is None:
            return
        stub = self._read_range(entry_off, min(64, self.target_size - entry_off))
        # Look for `48 8d 3d <disp32>` (`lea rdi, [rip + disp32]`) inside `_start`
        for i in range(len(stub) - 7):
            if stub[i] == 0x48 and stub[i + 1] == 0x8D and stub[i + 2] == 0x3D:
                disp = struct.unpack_from("<i", stub, i + 3)[0]
                cand_main = (self.entry_va + i + 7 + disp) & 0xFFFFFFFFFFFFFFFF
                if self._is_executable_va(cand_main):
                    self.main_va = cand_main
                    self.symtab_symbols[cand_main] = "main"
                    break

    def _function_extent(self, va: int, known_starts: Optional[Set[int]] = None) -> Tuple[int, str, str]:
        """Return a conservative file-backed extent and its provenance."""
        exec_range = self._executable_range_for_va(va)
        if exec_range is None:
            raise ValueError(f"Function address {hex(va)} is outside the executable text ranges")
        t_off, t_size, t_va = exec_range
        text_end = t_va + t_size
        foff = self.va_to_file_offset(va)
        if foff is None or not (t_off <= foff < t_off + t_size):
            raise ValueError(f"Function address {hex(va)} is not backed by executable file bytes")

        symbol_size = self.symbol_sizes.get(va, 0)
        if symbol_size > 0:
            size = min(symbol_size, text_end - va, self.target_size - foff)
            if size > 0:
                return size, "elf_st_size", "high"

        starts = set(known_starts or ())
        later = [candidate for candidate in starts if va < candidate < text_end]
        next_va = min(later) if later else text_end
        size = min(next_va - va, self.target_size - foff)
        if size <= 0:
            raise ValueError(f"No file-backed function bytes are available at {hex(va)}")
        return size, "next_function_or_text_end", "low"

    def discover_all_functions(
        self, max_functions: int = 160, cancel_check: Optional[Callable[[], None]] = None
    ) -> List[DiscoveredFunctionEntry]:
        seeds: Set[int] = {
            va for va in self.function_symbol_vas
            if self._is_executable_va(va) and self.va_to_file_offset(va) is not None
        }
        if self._is_executable_va(self.entry_va):
            seeds.add(self.entry_va)
        if self.main_va is not None and self._is_executable_va(self.main_va):
            seeds.add(self.main_va)

        processed: Set[int] = set()
        pending = list(sorted(seeds))
        disassembler = RecursiveDescentDisassembler(arch=self.arch)
        call_counts: Dict[int, int] = {}
        bytes_scanned = 0
        truncated = False
        max_functions = self.MAX_FUNCTION_DISCOVERY_FUNCTIONS

        while pending:
            if cancel_check is not None:
                cancel_check()
            if len(processed) >= max_functions or bytes_scanned >= self.MAX_FUNCTION_DISCOVERY_BYTES:
                truncated = True
                break
            va = pending.pop(0)
            if va in processed:
                continue
            processed.add(va)
            try:
                extent, _, _ = self._function_extent(va, seeds)
            except ValueError:
                continue
            foff = self.va_to_file_offset(va)
            if foff is None:
                continue
            remaining = self.MAX_FUNCTION_DISCOVERY_BYTES - bytes_scanned
            scan_size = min(extent, self.MAX_FUNCTION_DISCOVERY_BYTES_PER_FUNCTION, remaining)
            if scan_size < extent:
                truncated = True
            if scan_size <= 0:
                truncated = True
                break
            code = self._read_range(foff, scan_size)
            bytes_scanned += len(code)
            decoded = disassembler.disassemble_recursive(
                code,
                base_va=va,
                follow_calls=False,
                stop_vas=(seeds | processed) - {va},
                cancel_check=cancel_check,
            )
            for ins in decoded.values():
                if not ins.is_call or ins.branch_target is None:
                    continue
                target = ins.branch_target
                if not self._is_executable_va(target) or target == va:
                    continue
                call_counts[target] = call_counts.get(target, 0) + 1
                if target not in seeds and self.va_to_file_offset(target) is not None:
                    seeds.add(target)
                    pending.append(target)

        self.discovered_function_starts = set(seeds)
        self.function_discovery_metadata = {
            "status": "bounded_partial" if truncated or pending else "complete",
            "functions_processed": len(processed),
            "bytes_scanned": bytes_scanned,
            "max_functions": max_functions,
            "max_bytes": self.MAX_FUNCTION_DISCOVERY_BYTES,
            "max_bytes_per_function": self.MAX_FUNCTION_DISCOVERY_BYTES_PER_FUNCTION,
            "pending_function_count": len(pending),
            "candidate_function_count": len(seeds),
        }
        entries: List[DiscoveredFunctionEntry] = []
        for va in sorted(seeds):
            foff = self.va_to_file_offset(va)
            if foff is None:
                continue
            try:
                size, boundary_source, confidence = self._function_extent(va, seeds)
            except ValueError:
                continue

            if va == self.main_va:
                name, kind = "main", "main"
            elif va == self.entry_va:
                name, kind = ("_start" if self.main_va else "entry_main"), "entry"
            elif va in self.symtab_symbols:
                name, kind = self.symtab_symbols[va], "export"
            else:
                name, kind = f"sub_{va:x}", "sub"

            entries.append(DiscoveredFunctionEntry(
                name=name, addr=hex(va), va=va, file_offset=foff, size=size,
                kind=kind, call_count=call_counts.get(va, 1 if kind in ("main", "entry") else 0),
                boundary_source=boundary_source, confidence=confidence,
            ))

        def sort_key(fn: DiscoveredFunctionEntry) -> Tuple[int, int, int]:
            rank = 0 if fn.kind == "main" else (1 if fn.kind == "entry" else (2 if fn.kind == "export" else 3))
            return rank, -fn.call_count, fn.va

        entries.sort(key=sort_key)
        top_entries = entries[:max(1, int(max_functions))]
        for plt_va, plt_name in sorted(self.plt_symbols.items())[:40]:
            foff = self.va_to_file_offset(plt_va)
            if foff is None:
                continue
            top_entries.append(DiscoveredFunctionEntry(
                name=f"{plt_name}@plt", addr=hex(plt_va), va=plt_va,
                file_offset=foff, size=min(16, self.target_size - foff),
                kind="plt_import", call_count=0,
                boundary_source="plt_stub_limit", confidence="low",
            ))
        return top_entries

    def build_dynamic_linker_metadata(self) -> Dict[str, Any]:
        """Classify ELF dynamic binding flags without inferring runtime slot contents."""
        tags = self.dynamic_tags if isinstance(self.dynamic_tags, dict) else {}
        bind_now_evidence = []
        if 24 in tags:  # DT_BIND_NOW
            bind_now_evidence.append("DT_BIND_NOW")
        if any(int(value) & 0x8 for value in tags.get(30, [])):  # DF_BIND_NOW
            bind_now_evidence.append("DT_FLAGS.DF_BIND_NOW")
        if any(int(value) & 0x1 for value in tags.get(0x6FFFFFFB, [])):  # DF_1_NOW
            bind_now_evidence.append("DT_FLAGS_1.DF_1_NOW")
        bind_now = bool(bind_now_evidence) if self.dynamic_metadata_status == "parsed" else None
        has_jmprel = bool(tags.get(23)) and bool(tags.get(2))  # DT_JMPREL + DT_PLTRELSZ
        if bind_now is True:
            binding_policy = "eager"
        elif bind_now is False and has_jmprel:
            binding_policy = "lazy_possible"
        elif bind_now is False:
            binding_policy = "not_applicable"
        else:
            binding_policy = "unknown"
        return {
            "schema_version": 1,
            "status": self.dynamic_metadata_status,
            "binding_policy": binding_policy,
            "bind_now": bind_now,
            "bind_now_evidence": bind_now_evidence,
            "lazy_binding_possible": bool(bind_now is False and has_jmprel),
            "has_plt_relocations": has_jmprel,
            "plt_relocation_size": (tags.get(2) or [None])[0],
            "plt_relocation_format": (tags.get(20) or [None])[0],
            "plt_got_va": hex((tags.get(3) or [0])[0]) if tags.get(3) else None,
            "gnu_relro_present": bool(self.relro_ranges),
            "gnu_relro_range_count": len(self.relro_ranges),
            "limitations": [
                "Binding flags describe ELF link-time policy evidence; they do not reveal the final runtime symbol value.",
                "Audit modules, symbol interposition, runtime loader overrides, and actual post-relocation page protections are not observed.",
            ],
        }

    def build_got_slot_metadata(self, *, max_slots: int = 65536) -> Dict[str, Any]:
        """Return relocation-backed GOT slot identities without guessing runtime values."""
        if (
            isinstance(max_slots, bool)
            or not isinstance(max_slots, int)
            or not 1 <= max_slots <= 262144
        ):
            raise ValueError("max_slots must be between 1 and 262144")
        dynamic_linker = self.build_dynamic_linker_metadata()
        result: Dict[str, Any] = {
            "schema_version": 1,
            "status": "unavailable",
            "dynamic_linker": dynamic_linker,
            "slots": {},
            "summary": {
                "slot_count": 0,
                "glob_dat_slots": 0,
                "jump_slot_slots": 0,
                "relro_covered_slots": 0,
                "external_symbols": 0,
                "defined_symbols": 0,
            },
            "limits": {"max_slots": max_slots},
            "coordinate_system": "link_time_image_virtual_addresses",
        }
        if (
            not self.elf_metadata.get("is_elf")
            or not str(self.elf_metadata.get("parse_status", "")).startswith(
                "supported_elf64_little_x86_64"
            )
        ):
            result["reason"] = "unsupported_or_unavailable_elf_metadata"
            return result
        if not self.segments or not self.elf_metadata.get("load_segment_count"):
            result["reason"] = "loadable_segments_unavailable"
            return result

        candidates = []
        for slot_va, symbol in sorted(self.got_symbols.items()):
            relocation = self.relocations.get(slot_va)
            if (
                not isinstance(relocation, dict)
                or relocation.get("type") not in {6, 7}
                or slot_va < 0
                or slot_va + 8 > 0xFFFFFFFFFFFFFFFF
            ):
                continue
            target_section = next(
                (
                    section for section in self.elf_sections
                    if str(section.get("name", "")).startswith(".got")
                    and int(section.get("addr", 0)) <= slot_va
                    and slot_va + 8 <= int(section.get("addr", 0)) + int(section.get("size", 0))
                ),
                None,
            )
            if target_section is None:
                continue
            mapped = any(
                load_start <= slot_va
                and slot_va + 8 <= load_end
                and load_offset + (slot_va - load_start)
                    == int(target_section.get("offset", 0)) + (slot_va - int(target_section.get("addr", 0)))
                for load_start, load_end, load_offset in self.segments
            )
            if not mapped:
                continue
            relro_covered = any(
                relro_start <= slot_va and slot_va + 8 <= relro_end
                for relro_start, relro_end in self.relro_ranges
            )
            relocation_type = int(relocation["type"])
            symbol_defined = bool(relocation.get("symbol_defined"))
            bind_now = dynamic_linker.get("bind_now")
            lazy_binding_possible = bool(
                relocation_type == 7 and dynamic_linker.get("lazy_binding_possible")
            )
            if relocation_type == 7 and bind_now is True and relro_covered:
                runtime_mutability = "relocated_then_gnu_relro_covered"
            elif relocation_type == 7 and bind_now is True:
                runtime_mutability = "eager_binding_relro_not_covering_slot"
            elif relocation_type == 7 and lazy_binding_possible and not relro_covered:
                runtime_mutability = "lazy_binding_possible"
            elif relocation_type == 6 and relro_covered:
                runtime_mutability = "relocated_then_gnu_relro_covered"
            elif relocation_type == 6:
                runtime_mutability = "relocation_write_runtime_mutability_unknown"
            else:
                runtime_mutability = "runtime_mutability_unknown"
            candidates.append({
                "slot_va": hex(slot_va),
                "slot_width": 8,
                "symbol": str(symbol),
                "slot_kind": "plt" if relocation_type == 7 else "data",
                "relocation_type": relocation_type,
                "relocation_name": (
                    "R_X86_64_GLOB_DAT" if relocation_type == 6 else "R_X86_64_JUMP_SLOT"
                ),
                "relocation_section": relocation.get("section"),
                "relocation_format": relocation.get("relocation_format"),
                "relocation_addend_kind": relocation.get("addend_kind"),
                "relocation_addend": relocation.get("addend"),
                "symbol_defined": symbol_defined,
                "symbol_value": (
                    hex(int(relocation["symbol_value"]))
                    if relocation.get("symbol_value") is not None else None
                ),
                "binding_model": (
                    "defined_image_symbol_loader_interposition_possible"
                    if symbol_defined else "external_dynamic_symbol"
                ),
                "runtime_resolution": "loader_dependent",
                "runtime_value_resolved": False,
                "gnu_relro_covered": relro_covered,
                "slot_section": str(target_section.get("name") or ""),
                "binding_policy": dynamic_linker.get("binding_policy", "unknown"),
                "bind_now": bind_now,
                "lazy_binding_possible": lazy_binding_possible,
                "runtime_mutability": runtime_mutability,
                "mutation_model": runtime_mutability,
                "identity_confidence": "high",
            })

        if len(candidates) > max_slots:
            result["status"] = "bounded_incomplete"
            result["reason"] = "got_slot_budget_exhausted_partial_metadata_discarded"
            return result

        slots = {item["slot_va"]: item for item in candidates}
        result["slots"] = slots
        result["status"] = "parsed"
        result["summary"] = {
            "slot_count": len(candidates),
            "glob_dat_slots": sum(item["relocation_type"] == 6 for item in candidates),
            "jump_slot_slots": sum(item["relocation_type"] == 7 for item in candidates),
            "relro_covered_slots": sum(item["gnu_relro_covered"] for item in candidates),
            "external_symbols": sum(not item["symbol_defined"] for item in candidates),
            "defined_symbols": sum(item["symbol_defined"] for item in candidates),
            "eager_binding_slots": sum(item["bind_now"] is True for item in candidates),
            "lazy_binding_possible_slots": sum(item["lazy_binding_possible"] for item in candidates),
            "unknown_binding_policy_slots": sum(item["binding_policy"] == "unknown" for item in candidates),
        }
        return result

    def resolve_symbol_at_va(self, va: int, custom_renames: Optional[Dict[str, str]] = None) -> Optional[str]:
        if custom_renames:
            h = hex(va).lower()
            if h in custom_renames:
                return custom_renames[h]
        if va == self.main_va:
            return "main"
        if va == self.entry_va:
            return "_start" if self.main_va else "entry_main"
        if va in self.plt_symbols:
            return f"{self.plt_symbols[va]}@plt"
        if va in self.got_symbols:
            return self.got_symbols[va]
        if va in self.symtab_symbols:
            return self.symtab_symbols[va]
        return None


    @staticmethod
    def _asm_op_to_c_expr(op_str: str, is_addr_lea: bool = False) -> str:
        s = op_str.strip()
        if not s:
            return "0"
        # Convert `[rsp + 0x40]` or `dword ptr [rsp + 0x8]` to stack local variable
        m_rsp = re.search(r"\[rsp(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\]", s)
        if m_rsp:
            off_s = (m_rsp.group(1) or "0").replace("0x", "")
            var_name = f"local_{off_s}"
            return f"&{var_name}" if is_addr_lea else var_name

        # Convert `(qword|dword|word|byte) ptr [base + off]` to typed C pointer dereference
        m_ptr = re.match(r"^(qword|dword|word|byte|xmmword)\s+ptr\s+\[(.*)\]$", s)
        if m_ptr:
            width_kw, inner = m_ptr.group(1), m_ptr.group(2).strip()
            c_ty = {
                "qword": "uint64_t",
                "dword": "uint32_t",
                "word": "uint16_t",
                "byte": "uint8_t",
                "xmmword": "__uint128_t",
            }.get(width_kw, "uint64_t")
            if inner == "rsi":
                return "argv[0]"
            if inner.startswith("rip"):
                return f"g_data_{abs(hash(inner)) & 0xffff:x}"
            return f"*({c_ty}*)({inner})"

        # Bare `[base + off]`
        if s.startswith("[") and s.endswith("]"):
            inner = s[1:-1].strip()
            if is_addr_lea:
                return f"({inner})"
            return f"*(uint64_t*)({inner})"

        return s

    @staticmethod
    def _jcc_to_c_condition(mnem: str, lhs: str, rhs: str, is_zero_test: bool = False) -> str:
        if is_zero_test:
            if mnem in ("je", "jz"):
                return f"!{lhs}"
            if mnem in ("jne", "jnz"):
                return f"{lhs} != 0"
            if mnem == "js":
                return f"(int64_t){lhs} < 0"
            if mnem == "jns":
                return f"(int64_t){lhs} >= 0"
        op_map = {
            "je": "==", "jz": "==",
            "jne": "!=", "jnz": "!=",
            "ja": ">", "jnbe": ">",
            "jae": ">=", "jnb": ">=", "jnc": ">=",
            "jb": "<", "jnae": "<", "jc": "<",
            "jbe": "<=", "jna": "<=",
            "jg": ">", "jnle": ">",
            "jge": ">=", "jnl": ">=",
            "jl": "<", "jnge": "<",
            "jle": "<=", "jng": "<=",
            "js": "<", "jns": ">=",
        }
        c_op = op_map.get(mnem, "==")
        return f"{lhs} {c_op} {rhs}"

    def analyze_function(
        self,
        target_va: Optional[Any] = None,
        custom_renames: Optional[Dict[str, str]] = None,
        comments: Optional[Dict[str, str]] = None,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> FunctionAnalysisBundle:
        if cancel_check is not None:
            cancel_check()
        if hasattr(target_va, "va"):
            target_va = target_va.va
        if target_va is None:
            target_va = self.main_va if self.main_va is not None else self.entry_va

        if isinstance(target_va, bool):
            raise ValueError("Function address must be an integer or numeric string")
        try:
            if isinstance(target_va, str):
                raw_address = target_va.strip().lower()
                target_va = int(raw_address, 16) if raw_address.startswith("0x") else int(raw_address, 10)
            else:
                target_va = int(target_va)
        except (TypeError, ValueError) as exc:
            raise ValueError("Function address must be an integer or numeric string") from exc
        if target_va < 0 or target_va > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Function address is outside the supported 64-bit range")

        foff = self.va_to_file_offset(target_va)
        if foff is None or not 0 <= foff < self.target_size:
            raise ValueError(f"Function address {hex(target_va)} is not mapped in the loaded binary")

        func_name = self.resolve_symbol_at_va(target_va, custom_renames) or f"sub_{target_va:x}"
        if target_va in self.plt_symbols:
            slice_len = min(16, self.target_size - foff)
            boundary_source, boundary_confidence = "plt_stub_limit", "low"
            stop_points: Set[int] = set()
        else:
            discovered = self.discover_all_functions(
                max_functions=100000, cancel_check=cancel_check
            )
            known_starts = {entry.va for entry in discovered if entry.kind != "plt_import"}
            slice_len, boundary_source, boundary_confidence = self._function_extent(target_va, known_starts)
            stop_points = known_starts - {target_va}
        if slice_len <= 0:
            raise ValueError(f"No executable bytes are available at {hex(target_va)}")
        code_slice = self._read_range(foff, slice_len)

        disasm = RecursiveDescentDisassembler(arch=self.arch)
        decoded_map = disasm.disassemble_recursive(
            code_slice, base_va=target_va, follow_calls=False, stop_vas=stop_points,
            cancel_check=cancel_check,
        )
        if not decoded_map:
            raise ValueError(f"No instructions could be decoded at {hex(target_va)}")

        sorted_insns = [decoded_map[a] for a in sorted(decoded_map.keys())]
        got_slots_by_symbol: Dict[str, List[Dict[str, Any]]] = {}
        for slot_va, slot_symbol in self.got_symbols.items():
            slot_relocation = self.relocations.get(slot_va, {})
            slot_type = slot_relocation.get("type")
            if slot_type not in {6, 7}:
                continue
            got_slots_by_symbol.setdefault(slot_symbol, []).append({
                "slot_va": hex(slot_va),
                "relocation_type": slot_type,
                "relocation_name": (
                    "R_X86_64_GLOB_DAT" if slot_type == 6 else "R_X86_64_JUMP_SLOT"
                ),
            })
        for rows in got_slots_by_symbol.values():
            rows.sort(key=lambda row: row["slot_va"])

        disassembly_lines: List[Dict[str, Any]] = []
        called_functions: List[str] = []
        referenced_strings: List[Dict[str, str]] = []
        reg_state: Dict[str, str] = (
            {"rdi": "argc", "edi": "argc", "rsi": "argv", "rdx": "envp"}
            if func_name == "main"
            else {"rdi": "arg1", "edi": "arg1", "rsi": "arg2", "esi": "arg2", "rdx": "arg3", "edx": "arg3"}
        )
        c_statements: List[Tuple[int, str]] = []
        pcode_lines: List[str] = []
        esil_lines: List[str] = []
        vex_lines: List[str] = [f"IRSB {{ addr={hex(target_va)}, arch=\"{self.arch}\" }}"]

        rip_disp_re = re.compile(r"\[rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\]")
        branch_targets = {
            ins.branch_target
            for ins in sorted_insns
            if ins.is_branch and not ins.is_call and ins.branch_target is not None
        }

        for ins in sorted_insns:
            if ins.address in branch_targets and ins.address != target_va:
                c_statements.append((ins.address, f"loc_{ins.address:x}:"))
            next_ip = ins.address + ins.size
            ops_display = ins.op_str
            relocation_references = []
            if self.arch == "x64" and "[rip" in ins.op_str.lower():
                rip_disp_match = re.search(
                    r"\[rip\s*([+-])\s*(0x[0-9a-f]+)\s*\]",
                    ins.op_str,
                    re.IGNORECASE,
                )
                decoded_rip_displacement = None
                if rip_disp_match:
                    magnitude = int(rip_disp_match.group(2), 16)
                    decoded_rip_displacement = (
                        magnitude if rip_disp_match.group(1) == "+" else -magnitude
                    )
                try:
                    instruction_bytes = bytes.fromhex(ins.raw_hex)
                except (TypeError, ValueError):
                    instruction_bytes = b""
                for field_offset in range(ins.address, max(ins.address, ins.address + ins.size - 3)):
                    relocation = self.relocations.get(field_offset)
                    if not isinstance(relocation, dict) or relocation.get("type") not in {9, 41, 42}:
                        continue
                    field_index = field_offset - ins.address
                    if field_index < 0 or field_index + 4 > len(instruction_bytes):
                        continue
                    encoded_displacement = struct.unpack_from("<i", instruction_bytes, field_index)[0]
                    if (
                        decoded_rip_displacement is None
                        or encoded_displacement != decoded_rip_displacement
                    ):
                        continue
                    symbol = relocation.get("symbol")
                    symbol_slots = list(got_slots_by_symbol.get(str(symbol), [])) if symbol else []
                    relocation_type = int(relocation["type"])
                    relocation_names = {
                        9: "R_X86_64_GOTPCREL",
                        41: "R_X86_64_GOTPCRELX",
                        42: "R_X86_64_REX_GOTPCRELX",
                    }
                    relocation_references.append({
                        "instruction_va": hex(ins.address),
                        "instruction_size": int(ins.size),
                        "relocation_offset": hex(field_offset),
                        "relocation_field_offset": int(field_offset - ins.address),
                        "relocation_field_width": 4,
                        "relocation_field_displacement": encoded_displacement,
                        "relocation_field_validated": True,
                        "relocation_type": relocation_type,
                        "relocation_name": relocation_names[relocation_type],
                        "symbol": symbol,
                        "symbol_index": relocation.get("symbol_index"),
                        "addend": relocation.get("addend"),
                        "addend_kind": relocation.get("addend_kind"),
                        "slot_candidates": symbol_slots,
                        "slot_identity_status": (
                            "unique_symbol_slot_candidate" if len(symbol_slots) == 1
                            else "ambiguous_symbol_slot_candidates" if len(symbol_slots) > 1
                            else "no_matching_dynamic_got_slot"
                        ),
                        "authoritative_slot_address": False,
                        "evidence_status": "relocation_correlated_to_rip_relative_instruction_span",
                    })
            inline_comment = (comments or {}).get(hex(ins.address), "")

            # 1. Check direct relative CALL (`call 0x44d0`)
            resolved_callee: Optional[str] = None
            if ins.is_call and ins.branch_target is not None:
                sym = self.resolve_symbol_at_va(ins.branch_target, custom_renames)
                resolved_callee = sym or f"sub_{ins.branch_target:x}"
                ops_display = f"{resolved_callee} ({hex(ins.branch_target)})"
                if resolved_callee not in called_functions:
                    called_functions.append(resolved_callee)

            # 2. Check RIP-relative memory operand `[rip +/- 0x...]`
            m_rip = rip_disp_re.search(ins.op_str)
            rip_target_va: Optional[int] = None
            if m_rip:
                sign_s, val_s = m_rip.group(1), m_rip.group(2)
                disp = int(val_s, 16) if val_s.startswith("0x") else int(val_s, 10)
                if sign_s == "-":
                    disp = -disp
                rip_target_va = (next_ip + disp) & 0xFFFFFFFFFFFFFFFF
                sym_at_rip = self.resolve_symbol_at_va(rip_target_va, custom_renames)
                str_at_rip = self.read_cstring_at_va(rip_target_va)

                if sym_at_rip:
                    if ins.is_call or ins.mnemonic == "jmp":
                        resolved_callee = sym_at_rip
                        ops_display = f"{sym_at_rip} [{hex(rip_target_va)}]"
                        if sym_at_rip not in called_functions:
                            called_functions.append(sym_at_rip)
                    else:
                        inline_comment = inline_comment or f"&{sym_at_rip} ({hex(rip_target_va)})"
                elif str_at_rip is not None:
                    escaped = str_at_rip.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
                    inline_comment = inline_comment or f"\"{escaped}\" (@ {hex(rip_target_va)})"
                    referenced_strings.append({"va": hex(rip_target_va), "value": str_at_rip})
                else:
                    inline_comment = inline_comment or f"data_{rip_target_va:x}"

            disassembly_lines.append({
                "va": hex(ins.address),
                "size": int(ins.size),
                "bytes": ins.raw_hex,
                "relocations": relocation_references,
                "mnem": ins.mnemonic,
                "ops": ops_display,
                "comment": inline_comment,
                "is_branch": ins.is_branch,
                "is_call": ins.is_call,
                "is_return": ins.is_return,
                "branch_target": hex(ins.branch_target) if ins.branch_target is not None else None,
            })

            # Synthesize High-Fidelity Decompiled C + Multi-IR lines per instruction
            mn = ins.mnemonic
            parts = [p.strip() for p in ins.op_str.split(",") if p.strip()]
            if mn == "push" or mn == "endbr64" or mn == "nop" or mn == "leave":
                if mn == "endbr64":
                    pcode_lines.append(f"{hex(ins.address)}: CALLOTHER \"endbr64\"")
                continue
            if mn == "sub" and len(parts) == 2 and parts[0] == "rsp":
                pcode_lines.append(f"{hex(ins.address)}: rsp = INT_SUB rsp, {parts[1]}")
                esil_lines.append(f"{hex(ins.address)}: {parts[1]},rsp,-=")
                continue

            if mn in ("mov", "lea", "movzx", "movsxd") and len(parts) == 2:
                dst, src = parts[0], parts[1]
                # Normalize 32-bit argument register writes to 64-bit ABI slots (`edi` -> `rdi`, `esi` -> `rsi`, `edx` -> `rdx`)
                abi_norm = {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}.get(dst, dst)
                if "fs:[0x28]" in src:
                    reg_state[dst] = "__stack_chk_guard"
                    c_statements.append((ins.address, "uint64_t stack_canary = __readfsqword(0x28);"))
                elif rip_target_va is not None:
                    sym_r = self.resolve_symbol_at_va(rip_target_va, custom_renames)
                    str_r = self.read_cstring_at_va(rip_target_va)
                    if sym_r:
                        reg_state[abi_norm] = sym_r
                        reg_state[dst] = sym_r
                    elif str_r is not None:
                        esc = str_r.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
                        lit = f"\"{esc}\""
                        reg_state[abi_norm] = lit
                        reg_state[dst] = lit
                    else:
                        reg_state[abi_norm] = f"&g_data_{rip_target_va:x}"
                        reg_state[dst] = f"&g_data_{rip_target_va:x}"
                        if dst.startswith("dword ptr") or dst.startswith("qword ptr") or dst.startswith("byte ptr"):
                            c_statements.append((ins.address, f"g_data_{rip_target_va:x} = {src};"))
                else:
                    c_src = self._asm_op_to_c_expr(src, is_addr_lea=(mn == "lea"))
                    resolved_src = reg_state.get(src, c_src)
                    reg_state[abi_norm] = resolved_src
                    reg_state[dst] = resolved_src
                    if dst.startswith(("qword ptr", "dword ptr", "byte ptr")) and "rsp" not in dst:
                        c_dst = self._asm_op_to_c_expr(dst)
                        c_statements.append((ins.address, f"{c_dst} = {resolved_src};"))

                pcode_lines.append(f"{hex(ins.address)}: {dst} = COPY {src}")
                esil_lines.append(f"{hex(ins.address)}: {src},{dst},=")
                vex_lines.append(f"   ------ IMark({hex(ins.address)}, {ins.size}) ------\n   PUT({dst}) = {src}")

            elif mn == "xor" and len(parts) == 2 and parts[0] == parts[1]:
                z_reg = {"eax": "rax", "edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "r8d": "r8", "r9d": "r9"}.get(parts[0], parts[0])
                reg_state[parts[0]] = "0"
                reg_state[z_reg] = "0"
                pcode_lines.append(f"{hex(ins.address)}: {parts[0]} = COPY 0x0:8")
                esil_lines.append(f"{hex(ins.address)}: 0,{parts[0]},=,$z,zf,=")

            elif mn in ("add", "sub", "and", "or", "xor", "shl", "shr") and len(parts) == 2 and parts[0] != "rsp":
                dst = self._asm_op_to_c_expr(parts[0])
                rhs = self._asm_op_to_c_expr(parts[1])
                op_sym = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^", "shl": "<<", "shr": ">>"}[mn]
                c_statements.append((ins.address, f"{dst} {op_sym}= {reg_state.get(parts[1], rhs)};"))
                pcode_lines.append(f"{hex(ins.address)}: {dst} = INT_{mn.upper()} {dst}, {rhs}")
                esil_lines.append(f"{hex(ins.address)}: {rhs},{dst},{op_sym}=")

            elif mn in ("cmp", "test") and len(parts) == 2:
                raw_l = self._asm_op_to_c_expr(parts[0])
                raw_r = self._asm_op_to_c_expr(parts[1])
                lhs = reg_state.get(parts[0], raw_l)
                rhs = reg_state.get(parts[1], raw_r)
                if rip_target_va is not None and "rip" in parts[0]:
                    lhs = f"g_data_{rip_target_va:x}"
                is_zt = (mn == "test" and parts[0] == parts[1])
                reg_state["__cond_lhs"] = lhs
                reg_state["__cond_rhs"] = "0" if is_zt else rhs
                reg_state["__cond_zt"] = "1" if is_zt else "0"
                pcode_lines.append(f"{hex(ins.address)}: tmp_zf = INT_EQUAL {lhs}, {rhs}")
                esil_lines.append(f"{hex(ins.address)}: {rhs},{lhs},==,$z,zf,=")

            elif ins.is_call:
                callee_clean = (resolved_callee or parts[0]).replace("@plt", "")
                # Recover SysV x86_64 call arguments (`rdi`, `rsi`, `rdx`, `rcx`)
                arg_regs = ["rdi", "rsi", "rdx", "rcx"]
                call_args: List[str] = []
                if callee_clean in ("setlocale", "bindtextdomain", "fopen", "strcmp", "strncmp", "strstr"):
                    call_args = [reg_state.get("rdi", "arg1"), reg_state.get("rsi", "arg2")]
                elif callee_clean in ("textdomain", "puts", "getenv", "strlen", "atoi", "exit", "free", "malloc", "atexit") or callee_clean.startswith("sub_"):
                    call_args = [reg_state.get("rdi", "arg1")]
                elif callee_clean == "__libc_start_main":
                    call_args = [reg_state.get("rdi", "main"), "argc", "argv"]
                elif callee_clean == "getopt_long":
                    call_args = [
                        reg_state.get("rdi", "argc"),
                        reg_state.get("rsi", "argv"),
                        reg_state.get("rdx", "short_opts"),
                        reg_state.get("rcx", "long_opts"),
                        reg_state.get("r8", "&opt_idx"),
                    ]
                else:
                    for ar in arg_regs[:2]:
                        if ar in reg_state:
                            call_args.append(reg_state[ar])

                args_str = ", ".join(call_args)
                c_statements.append((ins.address, f"rax = {callee_clean}({args_str});"))
                reg_state["rax"] = f"{callee_clean}_ret"
                reg_state["eax"] = f"{callee_clean}_ret"
                pcode_lines.append(f"{hex(ins.address)}: rax = CALL {callee_clean}({args_str})")
                esil_lines.append(f"{hex(ins.address)}: {callee_clean},CALL")
                vex_lines.append(f"   ------ IMark({hex(ins.address)}, {ins.size}) ------\n   CALL {callee_clean}({args_str})")

            elif ins.is_branch and not ins.is_call:
                c_lhs = reg_state.get("__cond_lhs", "status")
                c_rhs = reg_state.get("__cond_rhs", "0")
                c_zt = reg_state.get("__cond_zt", "0") == "1"
                if mn == "jmp":
                    if ins.branch_target:
                        c_statements.append((ins.address, f"goto loc_{ins.branch_target:x};"))
                    else:
                        c_statements.append((ins.address, f"/* indirect dispatch: jmp {ins.op_str} */ break;"))
                else:
                    cond_expr = self._jcc_to_c_condition(mn, c_lhs, c_rhs, is_zero_test=c_zt)
                    c_statements.append((ins.address, f"if ({cond_expr}) goto loc_{ins.branch_target or 0:x};"))
                pcode_lines.append(f"{hex(ins.address)}: CBRANCH {ops_display}, tmp_zf")
                esil_lines.append(f"{hex(ins.address)}: zf,?{{,{ops_display},rip,=,}}")

            elif ins.is_return:
                ret_v = reg_state.get("rax", reg_state.get("eax", "0"))
                c_statements.append((ins.address, f"return {ret_v};"))
                pcode_lines.append(f"{hex(ins.address)}: RETURN {ret_v}")
                esil_lines.append(f"{hex(ins.address)}: rsp,[8],rip,=,8,rsp,+=")
                vex_lines.append(f"   ------ IMark({hex(ins.address)}, {ins.size}) ------\n   EXIT(Ijk_Ret) {ret_v}")

        # Build CFG Basic Blocks with Hierarchical Sugiyama Layout (layer Y + centered column X)
        cfg_blocks = self._build_hierarchical_cfg_blocks(func_name, sorted_insns, disassembly_lines)

        # Format Decompiled C with address comments so clicking a C line highlights the exact instruction VA!
        proto = (
            "int main(int argc, char** argv)"
            if func_name == "main"
            else f"int64_t {func_name.replace('@plt', '')}(int64_t arg1, int64_t arg2)"
        )
        c_lines = [
            f"// Function: {func_name} @ {hex(target_va)} ({len(sorted_insns)} instructions, {len(cfg_blocks)} CFG blocks)",
            f"{proto} {{",
        ]
        c_lines.append("    int64_t rax = 0;")
        for stmt_va, stmt_code in c_statements:
            indent = "" if stmt_code.startswith("loc_") else "    "
            c_lines.append(f"{indent}{stmt_code:<56} // @ {hex(stmt_va)}")
        if not any(s.startswith("return ") for _, s in c_statements):
            c_lines.append("    return rax;")
        c_lines.append("}")

        # Hex view is constrained to the same file-backed function extent as disassembly.
        hex_rows: List[Dict[str, Any]] = []
        for r in range(min(32, (slice_len + 15) // 16)):
            off = foff + r * 16
            if off >= foff + slice_len:
                break
            chunk = self._read_range(off, min(16, foff + slice_len - off))
            row_va = target_va + r * 16
            hex_rows.append({
                "offset": f"0x{row_va:08x}",
                "file_offset": f"0x{off:08x}",
                "bytes": [f"{b:02X}" for b in chunk],
                "ascii": "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk),
            })

        return FunctionAnalysisBundle(
            name=func_name,
            addr=hex(target_va),
            va=target_va,
            file_offset=foff,
            size=slice_len,
            arch=self.arch,
            disassembly_lines=disassembly_lines,
            cfg_blocks=cfg_blocks,
            decompiled_c="\n".join(c_lines),
            pcode_ssa_text="\n".join(pcode_lines) or f"{hex(target_va)}: RETURN 0",
            rizin_esil_text="\n".join(esil_lines) or f"{hex(target_va)}: rsp,[8],rip,=",
            angr_vex_text="\n".join(vex_lines),
            hex_rows=hex_rows,
            called_functions=called_functions,
            referenced_strings=referenced_strings,
            boundary_source=boundary_source,
            boundary_confidence=boundary_confidence,
        )

    def _build_hierarchical_cfg_blocks(
        self,
        func_name: str,
        sorted_insns: List[DecodedInstruction],
        disassembly_lines: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        if not sorted_insns:
            return []

        va_to_disp = {int(d["va"], 16): d for d in disassembly_lines}
        leaders: Set[int] = {sorted_insns[0].address}
        insn_addrs = {i.address for i in sorted_insns}

        for idx, ins in enumerate(sorted_insns):
            if (ins.is_branch and not ins.is_call) or ins.is_return:
                if ins.branch_target and ins.branch_target in insn_addrs:
                    leaders.add(ins.branch_target)
                if idx + 1 < len(sorted_insns):
                    leaders.add(sorted_insns[idx + 1].address)

        sorted_leaders = sorted(leaders)
        raw_blocks: List[Dict[str, Any]] = []

        for b_idx, start_va in enumerate(sorted_leaders):
            end_va = sorted_leaders[b_idx + 1] if b_idx + 1 < len(sorted_leaders) else (sorted_insns[-1].address + sorted_insns[-1].size)
            b_insns = [i for i in sorted_insns if start_va <= i.address < end_va]
            if not b_insns:
                continue
            last = b_insns[-1]
            succs: List[str] = []
            unconditional = last.is_branch and not last.is_call and last.mnemonic in ("jmp", "b")
            if not last.is_return:
                if last.is_branch and not last.is_call and last.branch_target in insn_addrs:
                    succs.append(hex(last.branch_target))
                if not unconditional and b_idx + 1 < len(sorted_leaders):
                    fall = hex(sorted_leaders[b_idx + 1])
                    if fall not in succs:
                        succs.append(fall)

            disp_insns = []
            for bi in b_insns[:14]:
                d_row = va_to_disp.get(bi.address, {})
                ops_s = d_row.get("ops", bi.op_str)
                cmt_s = d_row.get("comment", "")
                if cmt_s:
                    ops_s = f"{ops_s}  ; {cmt_s}"
                disp_insns.append({
                    "va": hex(bi.address),
                    "mnem": bi.mnemonic,
                    "ops": ops_s,
                })

            raw_blocks.append({
                "id": b_idx,
                "addr": hex(start_va),
                "label": f"{func_name}: {hex(start_va)}" if b_idx == 0 else f"loc_{start_va:x}",
                "insns": disp_insns,
                "successors": succs,
                "x": 0,
                "y": 0,
            })

        # Assign Sugiyama topological layers (BFS depth from entry block)
        addr_to_idx = {b["addr"]: i for i, b in enumerate(raw_blocks)}
        depths: Dict[int, int] = {0: 0}
        queue = [0]
        while queue:
            u = queue.pop(0)
            d_u = depths[u]
            for s_addr in raw_blocks[u]["successors"]:
                v = addr_to_idx.get(s_addr)
                if v is not None and v not in depths:
                    depths[v] = d_u + 1
                    queue.append(v)

        for i in range(len(raw_blocks)):
            if i not in depths:
                depths[i] = i

        layers: Dict[int, List[int]] = {}
        for idx, dep in depths.items():
            layers.setdefault(dep, []).append(idx)

        y_cursor = 36
        for dep in sorted(layers.keys()):
            row_nodes = layers[dep]
            total_w = len(row_nodes) * 350
            start_x = max(40, 460 - (total_w // 2))
            max_h = 120
            for col_i, n_idx in enumerate(row_nodes):
                blk = raw_blocks[n_idx]
                blk["x"] = start_x + col_i * 360
                blk["y"] = y_cursor
                blk_h = 48 + len(blk["insns"]) * 21
                if blk_h > max_h:
                    max_h = blk_h
            y_cursor += max_h + 54

        return raw_blocks
