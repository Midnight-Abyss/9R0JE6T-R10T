"""
R3V3R53//F0RG3 — Whole-Binary Function Indexer, Symbol/PLT/GOT/IAT Resolver & Multi-IR Function Decompiler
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
from typing import Any, Dict, List, Optional, Set, Tuple

from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler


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

    def __init__(self, data: bytes, metadata: Optional[Dict[str, Any]] = None):
        self.data = data
        self.metadata = metadata or {}
        self.arch = self._detect_arch()
        self.elf_metadata: Dict[str, Any] = {"is_elf": False, "parse_status": "not_elf"}
        self.segments: List[Tuple[int, int, int]] = []  # (vaddr_lo, vaddr_hi, file_off)
        self.got_symbols: Dict[int, str] = {}
        self.relocations: Dict[int, Dict[str, Any]] = {}
        self.plt_symbols: Dict[int, str] = {}
        self.symtab_symbols: Dict[int, str] = {}
        self.symbol_sizes: Dict[int, int] = {}
        self.function_symbol_vas: Set[int] = set()
        self.discovered_function_starts: Set[int] = set()
        self.text_range: Tuple[int, int, int] = (0, min(len(data), 65536), 0x401000)  # legacy primary text range
        self.executable_ranges: List[Tuple[int, int, int]] = []  # (file_off, size, base_va)
        self.main_va: Optional[int] = None
        self.entry_va: int = 0x401000

        self._parse_binary_mappings()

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
        self.entry_va = self._parse_hex_or_int(self.metadata.get("entry_point"), 0x401000)

        # Identify ELF class, byte order and machine before parsing its tables.
        is_elf = len(self.data) >= 4 and self.data[:4] == bytes((127, 69, 76, 70))
        if is_elf:
            if len(self.data) < 16:
                self.elf_metadata = {
                    "is_elf": True,
                    "parse_status": "malformed",
                    "parse_error": "ELF identification header is truncated",
                }
                return
            ident_class, ident_data = self.data[4], self.data[5]
            ident_version = self.data[6]
            endian = "<" if ident_data == 1 else ">" if ident_data == 2 else None
            elf_type = struct.unpack_from(endian + "H", self.data, 16)[0] if endian and len(self.data) >= 18 else None
            machine = struct.unpack_from(endian + "H", self.data, 18)[0] if endian and len(self.data) >= 20 else None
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
            if ident_class == 2 and ident_data == 1 and machine == 62 and len(self.data) >= 64:
                self.arch = "x64"
                self.elf_metadata["parse_status"] = "supported_elf64_little_x86_64"
                self._parse_elf64_tables()
                if self.elf_metadata.get("parse_status") == "malformed":
                    return
            else:
                self.elf_metadata["unsupported_reason"] = "ELF parser currently supports ELF64 little-endian x86-64 only"
                return
        else:
            # Non-ELF formats may provide normalized section metadata.
            img_base = self._parse_hex_or_int(self.metadata.get("image_base"), 0)
            for sec in self.metadata.get("sections", []):
                foff = self._parse_hex_or_int(sec.get("raw_offset") or sec.get("offset"), 0)
                vaddr = self._parse_hex_or_int(sec.get("virtual_address") or sec.get("address"), 0)
                if img_base and vaddr < img_base:
                    vaddr += img_base
                sz = self._parse_hex_or_int(sec.get("raw_size") or sec.get("size"), 0)
                if sz > 0 and 0 <= foff < len(self.data):
                    self.segments.append((vaddr, vaddr + sz, foff))
                    if sec.get("executable") or str(sec.get("name", "")).startswith(".text"):
                        exec_size = min(sz, len(self.data) - foff)
                        self.executable_ranges.append((foff, exec_size, vaddr))
                        if str(sec.get("name", "")) == ".text":
                            self.text_range = (foff, exec_size, vaddr)
                        if img_base and self.entry_va < img_base:
                            self.entry_va += img_base

        if not self.segments:
            self.segments.append((self.entry_va, self.entry_va + len(self.data), 0))
        if not self.executable_ranges:
            self.executable_ranges.append((self.text_range[0], self.text_range[1], self.text_range[2]))

        # 2. Trace _start to automatically locate `main` (`lea rdi, [rip + disp32]; call __libc_start_main`)
        self._detect_main_from_entry()

    def _parse_elf64_tables(self) -> None:
        # Bounded ELF64 little-endian x86-64 program, section, symbol and relocation parser.
        d = self.data
        meta = self.elf_metadata
        try:
            if len(d) < 64 or d[:4] != bytes((127, 69, 76, 70)) or d[4:6] != bytes((2, 1)):
                raise ValueError("invalid ELF64 little-endian identification")
            e_type, e_machine = struct.unpack_from("<HH", d, 16)
            e_version = struct.unpack_from("<I", d, 20)[0]
            if e_version != 1:
                raise ValueError("invalid ELF header version")
            if e_type not in (1, 2, 3):
                meta["parse_status"] = "unsupported"
                meta["unsupported_reason"] = f"unsupported ELF object type: {e_type}"
                return
            if e_machine != 62:
                raise ValueError(f"unsupported ELF machine: {e_machine}")
            e_entry = struct.unpack_from("<Q", d, 24)[0]
            e_phoff, e_shoff = struct.unpack_from("<QQ", d, 32)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHHH", d, 52)
            if e_ehsize < 64:
                raise ValueError("ELF header entry size is smaller than ELF64 header")
            self.entry_va = e_entry or self.entry_va
            meta["elf_type"] = int(e_type)
            meta["is_pie"] = e_type == 3
            meta["entry_point"] = int(e_entry)

            if e_phnum:
                if e_phentsize < 56 or e_phoff > len(d) or e_phnum > (len(d) - e_phoff) // e_phentsize:
                    raise ValueError("program-header table is truncated or has invalid entry size")
                for i in range(e_phnum):
                    base = e_phoff + i * e_phentsize
                    p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", d, base)
                    if p_type != 1 or p_filesz == 0:
                        continue
                    if p_filesz > p_memsz or p_offset > len(d) or p_filesz > len(d) - p_offset:
                        raise ValueError(f"invalid PT_LOAD bounds at program header {i}")
                    self.segments.append((p_vaddr, p_vaddr + p_filesz, p_offset))
                    if p_flags & 1:
                        self.executable_ranges.append((p_offset, p_filesz, p_vaddr))

            if e_shoff == 0 and e_shnum == 0:
                meta["section_headers_present"] = False
                meta["relocation_count"] = 0
                meta["relocation_metadata_status"] = "unavailable_no_section_headers"
                meta["parse_status"] = "supported_elf64_little_x86_64_no_sections"
                return
            if e_shoff == 0 or e_shentsize < 64 or e_shoff > len(d):
                raise ValueError("section-header table has invalid offset or entry size")
            sh0 = struct.unpack_from("<IIQQQQIIQQ", d, e_shoff) if e_shoff + 64 <= len(d) else None
            if e_shnum == 0:
                if sh0 is None:
                    raise ValueError("extended section count has no section zero")
                e_shnum = int(sh0[5])
            if e_shstrndx == 0xFFFF:
                if sh0 is None:
                    raise ValueError("extended section-name index has no section zero")
                e_shstrndx = int(sh0[6])
            if e_shnum <= 0 or e_shnum > (len(d) - e_shoff) // e_shentsize:
                raise ValueError("section-header table is truncated or has invalid count")
            if e_shstrndx >= e_shnum:
                raise ValueError("section-name string-table index is out of range")

            raw_sections = []
            for i in range(e_shnum):
                base = e_shoff + i * e_shentsize
                if base + 64 > len(d):
                    raise ValueError(f"section header {i} is truncated")
                fields = struct.unpack_from("<IIQQQQIIQQ", d, base)
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = fields
                if sh_type != 8 and (sh_offset > len(d) or sh_size > len(d) - sh_offset):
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
            shstr = d[shstr_section["offset"]:shstr_section["offset"] + shstr_section["size"]]
            sections: Dict[str, Dict[str, Any]] = {}
            for sec in raw_sections:
                noff = sec["name_offset"]
                if noff >= len(shstr) and noff != 0:
                    raise ValueError(f"section {sec['index']} has invalid name offset")
                end_name = shstr.find(bytes((0,)), noff)
                if end_name < 0:
                    raise ValueError(f"section {sec['index']} name is not terminated")
                name = shstr[noff:end_name].decode("utf-8", "replace") if noff else ""
                sec["name"] = name
                if name:
                    sections[name] = sec
                if name == ".text" and sec["size"]:
                    self.text_range = (sec["offset"], sec["size"], sec["addr"])

            symbol_tables: Dict[int, List[str]] = {}
            for sec in raw_sections:
                if sec["type"] not in (2, 11):
                    continue
                if sec["link"] >= len(raw_sections):
                    raise ValueError(f"symbol table {sec['index']} has invalid string-table link")
                str_sec = raw_sections[sec["link"]]
                if str_sec["type"] != 3:
                    raise ValueError(f"symbol table {sec['index']} link is not a string table")
                strings = d[str_sec["offset"]:str_sec["offset"] + str_sec["size"]]
                entsize = sec["entsize"] or 24
                if entsize < 24 or sec["size"] % entsize:
                    raise ValueError(f"symbol table {sec['index']} has invalid entry size")
                names: List[str] = []
                for off in range(0, sec["size"], entsize):
                    st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", d, sec["offset"] + off)
                    if st_name >= len(strings) and st_name != 0:
                        raise ValueError(f"symbol table {sec['index']} has invalid name offset")
                    end_symbol = strings.find(bytes((0,)), st_name)
                    if end_symbol < 0:
                        raise ValueError(f"symbol table {sec['index']} contains unterminated name")
                    name = strings[st_name:end_symbol].decode("utf-8", "replace") if st_name else ""
                    names.append(name)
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

            relocation_count = 0
            relocation_sections = []
            for sec in raw_sections:
                if sec["type"] not in (4, 9):
                    continue
                is_rela = sec["type"] == 4
                expected = 24 if is_rela else 16
                entsize = sec["entsize"] or expected
                if entsize < expected or sec["size"] % entsize:
                    raise ValueError(f"relocation section {sec['index']} has invalid entry size")
                names = symbol_tables.get(sec["link"])
                if names is None:
                    raise ValueError(f"relocation section {sec['index']} links to missing symbol table")
                for off in range(0, sec["size"], entsize):
                    pos = sec["offset"] + off
             