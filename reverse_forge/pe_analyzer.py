import math
import struct
from typing import Callable, Dict, Any, List, Optional, Tuple


class PEAnalyzer:
    """
    Pure-Python PE32 / PE32+ header, section, Data Directory, Import/Export table,
    TLS Callback, and DllCharacteristics mitigation analyzer (zero external dependencies).
    """

    MAX_BASE_RELOCATION_BYTES = 64 * 1024 * 1024
    MAX_BASE_RELOCATION_BLOCKS = 65536
    MAX_BASE_RELOCATION_ENTRIES = 1_000_000

    DATA_DIRECTORY_NAMES = [
        "EXPORT",
        "IMPORT",
        "RESOURCE",
        "EXCEPTION",
        "SECURITY",
        "BASERELOC",
        "DEBUG",
        "ARCHITECTURE",
        "GLOBALPTR",
        "TLS",
        "LOAD_CONFIG",
        "BOUND_IMPORT",
        "IAT",
        "DELAY_IMPORT",
        "COM_DESCRIPTOR",
        "RESERVED",
    ]

    def __init__(self, data: bytes, cancel_check: Optional[Callable[[], None]] = None, read_range: Optional[Callable[[int, int], bytes]] = None, file_size: Optional[int] = None):
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        self.data = data
        if file_size is not None and (isinstance(file_size, bool) or not isinstance(file_size, int) or file_size < len(data)):
            raise ValueError("file_size_must_be_integer_at_least_prefix_length")
        self.length = len(data) if file_size is None else file_size
        if read_range is not None and not callable(read_range):
            raise ValueError("read_range must be callable")
        self.cancel_check = cancel_check
        self.read_range = read_range

    def _checkpoint(self) -> None:
        if self.cancel_check is not None:
            self.cancel_check()

    def _read_range(self, offset: int, length: int) -> bytes:
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise TypeError("range_offset_must_be_integer")
        if not isinstance(length, int) or isinstance(length, bool):
            raise TypeError("range_length_must_be_integer")
        if offset < 0 or length < 0 or offset > self.length or length > self.length - offset:
            raise ValueError("range_out_of_bounds")
        self._checkpoint()
        if self.read_range is None:
            return bytes(self.data[offset:offset + length])
        raw = self.read_range(offset, length)
        if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != length:
            raise ValueError("range_reader_returned_incorrect_length")
        return bytes(raw)

    def _unpack_from(self, fmt: str, buffer: Any, offset: int = 0):
        if buffer is self.data:
            return struct.unpack(fmt, self._read_range(offset, struct.calcsize(fmt)))
        return struct.unpack_from(fmt, buffer, offset)

    def _calculate_entropy_range(self, offset: int, length: int) -> float:
        if length <= 0:
            return 0.0
        sample_length = min(length, 16 * 1024 * 1024)
        counts = [0] * 256
        chunk_size = 64 * 1024
        for relative in range(0, sample_length, chunk_size):
            self._checkpoint()
            chunk = self._read_range(offset + relative, min(chunk_size, sample_length - relative))
            for value in chunk:
                counts[value] += 1
        entropy = 0.0
        for count in counts:
            if count:
                probability = count / sample_length
                entropy -= probability * math.log2(probability)
        return round(entropy, 4)

    @staticmethod
    def rva_to_offset(
        rva: int,
        sections: List[Dict[str, Any]],
        file_len: int,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> Optional[int]:
        """Translate a Relative Virtual Address (RVA) to a physical file offset using section headers."""
        if rva <= 0:
            return None
        for sec in sections:
            if cancel_check is not None:
                cancel_check()
            try:
                vaddr = int(str(sec.get("virtual_address", "0")), 16)
                vsize = int(sec.get("virtual_size", 0))
                raw_size = int(sec.get("raw_size", 0))
                raw_off = int(str(sec.get("raw_offset", "0")), 16)
                span = max(vsize, raw_size)
                if vaddr <= rva < vaddr + span:
                    off = raw_off + (rva - vaddr)
                    if 0 <= off < file_len:
                        return off
            except Exception:
                continue
        if 0 <= rva < file_len:
            return rva
        return None

    def _read_cstring(self, offset: Optional[int], max_len: int = 128) -> str:
        if offset is None or offset < 0 or offset >= self.length:
            return ""
        raw = self._read_range(offset, min(max_len, self.length - offset))
        end = raw.find(b"\x00")
        if end != -1:
            raw = raw[:end]
        try:
            text = raw.decode("ascii")
            return text if all(0x20 <= ord(c) <= 0x7E for c in text) else ""
        except Exception:
            return ""

    def _parse_imports(
        self,
        import_rva: int,
        import_size: int,
        sections: List[Dict[str, Any]],
        is_pe64: bool,
    ) -> Tuple[List[str], List[str]]:
        """Parse IMAGE_IMPORT_DESCRIPTOR entries and Hint/Name thunks in pure Python."""
        dlls: List[str] = []
        symbols: List[str] = []
        imp_off = self.rva_to_offset(import_rva, sections, self.length, self.cancel_check)
        if imp_off is None or import_rva == 0 or import_size < 20:
            return dlls, symbols

        max_descriptors = min(64, import_size // 20 + 1)
        for i in range(max_descriptors):
            self._checkpoint()
            desc_off = imp_off + (i * 20)
            if desc_off + 20 > self.length:
                break
            orig_first_thunk, _, _, name_rva, first_thunk = self._unpack_from("<IIIII", self.data, desc_off)
            if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
                break

            dll_name = self._read_cstring(self.rva_to_offset(name_rva, sections, self.length, self.cancel_check))
            if dll_name and dll_name not in dlls:
                dlls.append(dll_name)

            thunk_rva = orig_first_thunk if orig_first_thunk != 0 else first_thunk
            thunk_off = self.rva_to_offset(thunk_rva, sections, self.length, self.cancel_check)
            if thunk_off is None:
                continue

            ptr_size = 8 if is_pe64 else 4
            ordinal_flag = (1 << 63) if is_pe64 else (1 << 31)
            for t_idx in range(256):
                self._checkpoint()
                cur_thunk = thunk_off + (t_idx * ptr_size)
                if cur_thunk + ptr_size > self.length:
                    break
                val = self._unpack_from("<Q" if is_pe64 else "<I", self.data, cur_thunk)[0]
                if val == 0:
                    break
                if val & ordinal_flag:
                    ord_num = val & 0xFFFF
                    sym = f"{dll_name or 'ord'}!Ordinal_{ord_num}"
                    if sym not in symbols:
                        symbols.append(sym)
                else:
                    hint_name_off = self.rva_to_offset(val & 0x7FFFFFFF, sections, self.length, self.cancel_check)
                    if hint_name_off is not None and hint_name_off + 2 < self.length:
                        fn_name = self._read_cstring(hint_name_off + 2)
                        if fn_name and fn_name not in symbols:
                            symbols.append(fn_name)

        return dlls, symbols

    def _parse_exports(self, export_rva: int, export_size: int, sections: List[Dict[str, Any]]) -> List[str]:
        """Parse IMAGE_EXPORT_DIRECTORY exported function names in pure Python."""
        exports: List[str] = []
        exp_off = self.rva_to_offset(export_rva, sections, self.length, self.cancel_check)
        if exp_off is None or export_rva == 0 or export_size < 40 or exp_off + 40 > self.length:
            return exports

        _, _, _, _, _, _, num_funcs, num_names, funcs_rva, names_rva, _ = self._unpack_from(
            "<IIHHIIIIIII", self.data, exp_off
        )
        names_off = self.rva_to_offset(names_rva, sections, self.length, self.cancel_check)
        if names_off is None or num_names == 0:
            return exports

        for i in range(min(num_names, 512)):
            self._checkpoint()
            ptr_off = names_off + (i * 4)
            if ptr_off + 4 > self.length:
                break
            fn_name_rva = self._unpack_from("<I", self.data, ptr_off)[0]
            fn_name = self._read_cstring(self.rva_to_offset(fn_name_rva, sections, self.length, self.cancel_check))
            if fn_name:
                exports.append(fn_name)
        return exports

    def _parse_tls_callbacks(
        self,
        tls_rva: int,
        tls_size: int,
        image_base: int,
        sections: List[Dict[str, Any]],
        is_pe64: bool,
    ) -> List[str]:
        """Extract PE TLS Callback Virtual Addresses (pre-entry execution vectors)."""
        callbacks: List[str] = []
        tls_off = self.rva_to_offset(tls_rva, sections, self.length, self.cancel_check)
        if tls_off is None or tls_rva == 0:
            return callbacks

        if is_pe64 and tls_off + 40 <= self.length:
            cb_array_va = self._unpack_from("<Q", self.data, tls_off + 24)[0]
            ptr_sz = 8
        elif not is_pe64 and tls_off + 24 <= self.length:
            cb_array_va = self._unpack_from("<I", self.data, tls_off + 12)[0]
            ptr_sz = 4
        else:
            return callbacks

        if cb_array_va <= image_base:
            return callbacks
        cb_rva = cb_array_va - image_base
        cb_off = self.rva_to_offset(cb_rva, sections, self.length, self.cancel_check)
        if cb_off is None:
            return callbacks

        for i in range(16):
            self._checkpoint()
            p = cb_off + (i * ptr_sz)
            if p + ptr_sz > self.length:
                break
            fn_va = self._unpack_from("<Q" if is_pe64 else "<I", self.data, p)[0]
            if fn_va == 0:
                break
            callbacks.append(hex(fn_va))
        return callbacks

    def _parse_base_relocations(
        self,
        relocation_rva: int,
        relocation_size: int,
        image_base: int,
        sections: List[Dict[str, Any]],
        machine: int,
    ) -> Dict[str, Any]:
        """Parse bounded IMAGE_BASE_RELOCATION blocks without applying relocations."""
        result: Dict[str, Any] = {
            "status": "not_present",
            "entries": [],
            "summary": {
                "block_count": 0, "entry_count": 0, "absolute_padding_count": 0,
                "type_counts": {}, "mapped_target_count": 0, "unmapped_target_count": 0,
            },
            "limitations": [
                "Relocation records describe loader fixup sites; no relocation is applied and no runtime address is inferred.",
                "Unsupported relocation types retain their type and target RVA without semantic decoding.",
            ],
        }
        if relocation_rva <= 0 or relocation_size <= 0:
            return result
        if relocation_size > self.MAX_BASE_RELOCATION_BYTES:
            result["status"] = "bounded_incomplete"
            result["reason"] = "base_relocation_directory_exceeds_byte_budget"
            return result
        start = self.rva_to_offset(relocation_rva, sections, self.length, self.cancel_check)
        if start is None or start + relocation_size > self.length:
            result["status"] = "malformed"
            result["reason"] = "base_relocation_directory_not_file_backed"
            return result

        type_names = {0: "ABSOLUTE"}
        widths: Dict[int, int] = {}
        x86_machines = {0x014C, 0x8664}
        arm_machines = {0x01C0, 0x01C4}
        mips_machines = {0x0166, 0x0266, 0x0366}
        if machine in x86_machines:
            type_names.update({
                1: "HIGH", 2: "LOW", 3: "HIGHLOW",
                4: "HIGHADJ", 10: "DIR64",
            })
            widths.update({1: 2, 2: 2, 3: 4, 4: 2, 10: 8})
        elif machine in arm_machines:
            type_names.update({
                3: "HIGHLOW", 5: "ARM_MOV32",
                7: "THUMB_MOV32", 10: "DIR64",
            })
            widths.update({3: 4, 5: 8, 7: 8, 10: 8})
        elif machine in mips_machines:
            type_names.update({3: "HIGHLOW", 5: "MIPS_JMPADDR", 10: "DIR64"})
            widths.update({3: 4, 5: 4, 10: 8})
        elif machine == 0xAA64:
            type_names.update({
                3: "ARM64_BRANCH26", 4: "ARM64_PAGEBASE_REL21",
                5: "ARM64_REL21", 6: "ARM64_PAGEOFFSET_12A",
                7: "ARM64_PAGEOFFSET_12L", 10: "DIR64",
            })
            widths.update({3: 4, 4: 4, 5: 4, 6: 4, 7: 4, 10: 8})
        cursor = start
        end = start + relocation_size
        entries: List[Dict[str, Any]] = []
        type_counts: Dict[str, int] = {}
        block_count = 0
        absolute_count = 0
        raw_entry_count = 0
        mapped_count = 0
        unmapped_count = 0

        while cursor < end:
            self._checkpoint()
            if end - cursor < 8:
                result["status"] = "malformed"
                result["reason"] = "truncated_base_relocation_block_header"
                return result
            if block_count >= self.MAX_BASE_RELOCATION_BLOCKS:
                result["status"] = "bounded_incomplete"
                result["reason"] = "base_relocation_block_count_exceeds_budget"
                return result
            page_rva, block_size = self._unpack_from("<II", self.data, cursor)
            if page_rva & 0xFFF:
                result["status"] = "malformed"
                result["reason"] = "base_relocation_page_rva_is_not_page_aligned"
                return result
            if block_size < 8 or block_size % 2 or block_size > end - cursor:
                result["status"] = "malformed"
                result["reason"] = "invalid_base_relocation_block_size"
                return result
            block_count += 1
            entry_words = (block_size - 8) // 2
            position = cursor + 8
            word_index = 0
            while word_index < entry_words:
                self._checkpoint()
                raw_entry_count += 1
                if raw_entry_count > self.MAX_BASE_RELOCATION_ENTRIES:
                    result["status"] = "bounded_incomplete"
                    result["reason"] = "base_relocation_entry_count_exceeds_budget"
                    return result
                encoded = self._unpack_from("<H", self.data, position + word_index * 2)[0]
                relocation_type = encoded >> 12
                page_offset = encoded & 0x0FFF
                if relocation_type == 0:
                    absolute_count += 1
                    word_index += 1
                    continue
                name = type_names.get(relocation_type, f"UNKNOWN_{relocation_type}")
                type_counts[name] = type_counts.get(name, 0) + 1
                target_rva = page_rva + page_offset
                if target_rva > 0xFFFFFFFF or image_base > 0xFFFFFFFFFFFFFFFF - target_rva:
                    result["status"] = "malformed"
                    result["reason"] = "base_relocation_target_address_overflows"
                    return result
                width = widths.get(relocation_type)
                file_offset = None
                original_value = None
                if width is not None:
                    for section in sections:
                        self._checkpoint()
                        try:
                            section_va = int(str(section.get("virtual_address", "0")), 16)
                            virtual_size = int(section.get("virtual_size", 0))
                            raw_size = int(section.get("raw_size", 0))
                            raw_offset = int(str(section.get("raw_offset", "0")), 16)
                        except (TypeError, ValueError):
                            continue
                        span = max(virtual_size, raw_size)
                        if section_va <= target_rva < section_va + span:
                            delta = target_rva - section_va
                            candidate = raw_offset + delta
                            if delta + width <= raw_size and candidate + width <= self.length:
                                file_offset = candidate
                            break
                    if file_offset is not None and (
                        (relocation_type == 3 and machine in x86_machines)
                        or relocation_type == 10
                    ):
                        fmt = "<I" if relocation_type == 3 else "<Q"
                        original_value = hex(self._unpack_from(fmt, self.data, file_offset)[0])
                highadj_addend = None
                word_index += 1
                if relocation_type == 4 and machine in x86_machines:
                    if word_index >= entry_words:
                        result["status"] = "malformed"
                        result["reason"] = "highadj_relocation_missing_adjustment_word"
                        return result
                    highadj_addend = self._unpack_from(
                        "<h", self.data, position + word_index * 2
                    )[0]
                    word_index += 1
                if file_offset is None:
                    unmapped_count += 1
                else:
                    mapped_count += 1
                entries.append({
                    "type": relocation_type,
                    "type_name": name,
                    "target_rva": hex(target_rva),
                    "preferred_base_target_va": hex(image_base + target_rva),
                    "width_bytes": width,
                    "file_offset": hex(file_offset) if file_offset is not None else None,
                    "original_value": original_value,
                    "highadj_addend": highadj_addend,
                    "target_file_backed": file_offset is not None,
                })
            cursor += block_size

        result["status"] = "parsed"
        result["entries"] = entries
        result["summary"] = {
            "block_count": block_count,
            "entry_count": len(entries),
            "absolute_padding_count": absolute_count,
            "type_counts": dict(sorted(type_counts.items())),
            "mapped_target_count": mapped_count,
            "unmapped_target_count": unmapped_count,
        }
        return result

    def analyze(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "is_pe": False,
            "architecture": "Unknown",
            "sections": [],
            "characteristics": [],
            "dll_characteristics": [],
            "mitigations": {},
            "data_directories": {},
            "base_relocations": {"status": "not_present", "entries": [], "summary": {}},
            "imported_dlls": [],
            "imported_symbols": [],
            "exported_symbols": [],
            "tls_callbacks": [],
            "has_authenticode_signature": False,
            "subsystem": "Unknown",
            "entry_point": 0,
            "entry_file_offset": None,
            "image_base": 0,
            "entropy": self._calculate_entropy_range(0, self.length),
            "warnings": [],
        }

        if self.length < 64 or self._read_range(0, 2) != b"MZ":
            result["warnings"].append("Missing MZ magic signature")
            return result

        e_lfanew = self._unpack_from("<I", self.data, 0x3C)[0]
        if e_lfanew + 4 > self.length:
            result["warnings"].append("Invalid PE header pointer (e_lfanew exceeds file size)")
            return result

        if self._read_range(e_lfanew, 4) != b"PE\x00\x00":
            result["warnings"].append("Missing PE\\0\\0 signature")
            return result

        result["is_pe"] = True
        coff_offset = e_lfanew + 4
        if coff_offset + 20 > self.length:
            result["warnings"].append("Truncated COFF header")
            return result

        machine, num_sections, timedate, symtab, num_syms, opt_hdr_size, characteristics = self._unpack_from(
            "<HHIIIHH", self.data, coff_offset
        )
        result["machine"] = machine
        result["base_relocations"] = {
            "status": "stripped" if characteristics & 0x0001 else "not_present",
            "entries": [], "summary": {},
        }

        arch_map = {
            0x014C: "x86 (32-bit)",
            0x8664: "x64 (64-bit AMD64)",
            0x01C0: "ARM",
            0xAA64: "ARM64",
        }
        result["architecture"] = arch_map.get(machine, f"Unknown (0x{machine:04X})")
        result["timestamp"] = timedate

        char_flags = [
            (0x0002, "EXECUTABLE_IMAGE"),
            (0x0020, "LARGE_ADDRESS_AWARE"),
            (0x0100, "32BIT_MACHINE"),
            (0x1000, "SYSTEM"),
            (0x2000, "DLL"),
        ]
        result["characteristics"] = [name for bit, name in char_flags if characteristics & bit]

        entry_rva = 0
        image_base = 0
        is_pe64 = False
        dll_chars = 0
        dd_offset = 0
        num_rva_and_sizes = 0

        opt_offset = coff_offset + 20
        if opt_hdr_size >= 2 and opt_offset + opt_hdr_size <= self.length:
            magic = self._unpack_from("<H", self.data, opt_offset)[0]
            subsystem = 0
            if magic == 0x10B and opt_hdr_size >= 28 and opt_offset + 28 <= self.length:
                is_pe64 = False
                entry_rva = self._unpack_from("<I", self.data, opt_offset + 16)[0]
                image_base = self._unpack_from("<I", self.data, opt_offset + 28)[0]
                if opt_hdr_size >= 72 and opt_offset + 72 <= self.length:
                    subsystem, dll_chars = self._unpack_from("<HH", self.data, opt_offset + 68)
                if opt_hdr_size >= 96 and opt_offset + 96 <= self.length:
                    num_rva_and_sizes = self._unpack_from("<I", self.data, opt_offset + 92)[0]
                    dd_offset = opt_offset + 96
                result["entry_point"] = hex(entry_rva)
                result["image_base"] = hex(image_base)
            elif magic == 0x20B and opt_hdr_size >= 32 and opt_offset + 32 <= self.length:
                is_pe64 = True
                entry_rva = self._unpack_from("<I", self.data, opt_offset + 16)[0]
                image_base = self._unpack_from("<Q", self.data, opt_offset + 24)[0]
                if opt_hdr_size >= 72 and opt_offset + 72 <= self.length:
                    subsystem, dll_chars = self._unpack_from("<HH", self.data, opt_offset + 68)
                if opt_hdr_size >= 112 and opt_offset + 112 <= self.length:
                    num_rva_and_sizes = self._unpack_from("<I", self.data, opt_offset + 108)[0]
                    dd_offset = opt_offset + 112
                result["entry_point"] = hex(entry_rva)
                result["image_base"] = hex(image_base)

            subsystems = {
                1: "NATIVE",
                2: "WINDOWS_GUI",
                3: "WINDOWS_CUI",
                7: "POSIX_CUI",
                9: "WINDOWS_CE_GUI",
                10: "EFI_APPLICATION",
            }
            result["subsystem"] = subsystems.get(subsystem, f"Unknown ({subsystem})")

            dll_char_flags = [
                (0x0020, "HIGH_ENTROPY_VA"),
                (0x0040, "DYNAMIC_BASE_ASLR"),
                (0x0080, "FORCE_INTEGRITY"),
                (0x0100, "NX_COMPAT_DEP"),
                (0x0400, "NO_SEH"),
                (0x1000, "APPCONTAINER"),
                (0x4000, "GUARD_CF"),
            ]
            result["dll_characteristics"] = [name for bit, name in dll_char_flags if dll_chars & bit]
            result["mitigations"] = {
                "ASLR": bool(dll_chars & 0x0040),
                "HighEntropyVA": bool(dll_chars & 0x0020),
                "DEP_NX": bool(dll_chars & 0x0100),
                "ControlFlowGuard_CFG": bool(dll_chars & 0x4000),
                "ForceIntegrity": bool(dll_chars & 0x0080),
                "NoSEH": bool(dll_chars & 0x0400),
            }

            if dd_offset > 0 and num_rva_and_sizes > 0:
                max_dirs = min(int(num_rva_and_sizes), 16)
                for d_idx in range(max_dirs):
                    self._checkpoint()
                    cur_dd = dd_offset + (d_idx * 8)
                    if cur_dd + 8 > opt_offset + opt_hdr_size or cur_dd + 8 > self.length:
                        break
                    dd_rva, dd_size = self._unpack_from("<II", self.data, cur_dd)
                    if dd_rva != 0 or dd_size != 0:
                        result["data_directories"][self.DATA_DIRECTORY_NAMES[d_idx]] = {
                            "rva": hex(dd_rva),
                            "size": dd_size,
                        }

        sec_offset = opt_offset + opt_hdr_size
        for i in range(min(num_sections, 96)):
            self._checkpoint()
            cur = sec_offset + (i * 40)
            if cur + 40 > self.length:
                break
            raw_name = self._read_range(cur, 8)
            name = raw_name.split(b"\x00")[0].decode("ascii", errors="replace").strip()
            vsize, vaddr, raw_size, raw_offset = self._unpack_from("<IIII", self.data, cur + 8)
            sec_chars = self._unpack_from("<I", self.data, cur + 36)[0]

            sec_entropy = (
                self._calculate_entropy_range(raw_offset, raw_size)
                if raw_size > 0 and raw_offset <= self.length and raw_size <= self.length - raw_offset
                else 0.0
            )

            span = max(vsize, raw_size)
            if entry_rva > 0 and vaddr <= entry_rva < vaddr + span:
                mapped_off = raw_offset + (entry_rva - vaddr)
                if mapped_off < self.length:
                    result["entry_file_offset"] = hex(mapped_off)

            result["sections"].append({
                "name": name,
                "virtual_size": vsize,
                "virtual_address": hex(vaddr),
                "raw_size": raw_size,
                "raw_offset": hex(raw_offset),
                "offset": hex(raw_offset),
                "entropy": round(sec_entropy, 2),
                "executable": bool(sec_chars & 0x20000000),
                "readable": bool(sec_chars & 0x40000000),
                "writable": bool(sec_chars & 0x80000000),
            })

        # Parse pure-Python Imports, Exports, TLS Callbacks, and Authenticode presence
        dd = result["data_directories"]
        if "IMPORT" in dd:
            self._checkpoint()
            imp_rva = int(dd["IMPORT"]["rva"], 16)
            imp_sz = int(dd["IMPORT"]["size"])
            dlls, syms = self._parse_imports(imp_rva, imp_sz, result["sections"], is_pe64)
            result["imported_dlls"] = dlls
            result["imported_symbols"] = syms

        if "EXPORT" in dd:
            self._checkpoint()
            exp_rva = int(dd["EXPORT"]["rva"], 16)
            exp_sz = int(dd["EXPORT"]["size"])
            result["exported_symbols"] = self._parse_exports(exp_rva, exp_sz, result["sections"])

        if "BASERELOC" in dd:
            self._checkpoint()
            reloc_rva = int(dd["BASERELOC"]["rva"], 16)
            reloc_size = int(dd["BASERELOC"]["size"])
            result["base_relocations"] = self._parse_base_relocations(
                reloc_rva, reloc_size, image_base, result["sections"], machine
            )
            if result["base_relocations"]["status"] in {"malformed", "bounded_incomplete"}:
                result["warnings"].append(
                    "Base relocation directory: " + str(result["base_relocations"].get("reason"))
                )

        if "TLS" in dd:
            self._checkpoint()
            tls_rva = int(dd["TLS"]["rva"], 16)
            tls_sz = int(dd["TLS"]["size"])
            result["tls_callbacks"] = self._parse_tls_callbacks(
                tls_rva, tls_sz, image_base, result["sections"], is_pe64
            )

        if "SECURITY" in dd and dd["SECURITY"]["size"] > 0:
            result["has_authenticode_signature"] = True

        return result

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        sample = data[:16 * 1024 * 1024]
        entropy = 0.0
        counts = [0] * 256
        for b in sample:
            counts[b] += 1
        total = len(sample)
        for c in counts:
            if c > 0:
                p = c / total
                entropy -= p * math.log2(p)
        return round(entropy, 4)
