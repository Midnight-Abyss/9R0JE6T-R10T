import math
import struct
from typing import Callable, Dict, Any, List, Optional

DANGEROUS_MACHO_APIS = {
    "Banned / Unsafe C Functions": [
        "strcpy", "_strcpy", "strcat", "_strcat", "sprintf", "_sprintf", "vsprintf", "_vsprintf", "gets", "_gets"
    ],
    "Process & Command Execution": [
        "system", "_system", "popen", "_popen", "execve", "_execve", "posix_spawn", "_posix_spawn", "NSTask"
    ],
    "Dynamic Loading & Injection": [
        "dlopen", "_dlopen", "dlsym", "_dlsym", "NSCreateObjectFileImageFromMemory", "task_for_pid", "_task_for_pid"
    ]
}


class MachOAnalyzer:
    """Pure-Python Mach-O (32-bit, 64-bit, and Universal/Fat) structural, symbol, signing, and mitigation analyzer."""

    MAX_SYMBOL_STRING_TABLE_BYTES = 16 * 1024 * 1024
    MAX_ENTITLEMENTS_BYTES = 4 * 1024 * 1024

    MH_MAGIC = 0xFEEDFACE
    MH_CIGAM = 0xCEFAEDFE
    MH_MAGIC_64 = 0xFEEDFACF
    MH_CIGAM_64 = 0xCFFAEDFE
    FAT_MAGIC = 0xCAFEBABE
    FAT_CIGAM = 0xBEBAFECA

    VALID_CPU_TYPES = {
        7,                  # CPU_TYPE_X86
        7 | 0x01000000,     # CPU_TYPE_X86_64
        12,                 # CPU_TYPE_ARM
        12 | 0x01000000,    # CPU_TYPE_ARM64
        12 | 0x02000000,    # CPU_TYPE_ARM64_32
        18,                 # CPU_TYPE_POWERPC
        18 | 0x01000000,    # CPU_TYPE_POWERPC64
    }

    def __init__(
        self,
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
        read_range: Optional[Callable[[int, int], bytes]] = None,
        file_size: Optional[int] = None,
    ):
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
    def _read_cstring(blob: bytes, offset: int, max_len: int = 256) -> str:
        if offset < 0 or offset >= len(blob):
            return ""
        end = blob.find(b"\x00", offset, min(len(blob), offset + max_len))
        if end == -1:
            end = min(len(blob), offset + max_len)
        return blob[offset:end].decode("utf-8", errors="replace")

    @classmethod
    def is_fat_macho(
        cls,
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
        read_range: Optional[Callable[[int, int], bytes]] = None,
        file_size: Optional[int] = None,
    ) -> bool:
        """Distinguish Universal/Fat Mach-O binaries from JVM .class files sharing 0xCAFEBABE."""
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        logical_size = len(data) if file_size is None else file_size
        if isinstance(logical_size, bool) or not isinstance(logical_size, int) or logical_size < len(data):
            raise ValueError("file_size_must_be_integer_at_least_prefix_length")
        if logical_size < 8:
            return False
        def read(offset: int, length: int) -> bytes:
            if read_range is None:
                return bytes(data[offset:offset + length])
            raw = read_range(offset, length)
            if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != length:
                raise ValueError("range_reader_returned_incorrect_length")
            return bytes(raw)

        magic = struct.unpack(">I", read(0, 4))[0]
        if magic not in (cls.FAT_MAGIC, cls.FAT_CIGAM):
            return False
        endian = ">" if magic == cls.FAT_MAGIC else "<"
        nfat_arch = struct.unpack(endian + "I", read(4, 4))[0]
        if not (1 <= nfat_arch <= 20):
            return False
        header_end = 8 + nfat_arch * 20
        if logical_size < header_end:
            return False
        for index in range(nfat_arch):
            if cancel_check is not None:
                cancel_check()
            cputype, _, slice_offset, slice_size, _ = struct.unpack(
                endian + "IIIII", read(8 + index * 20, 20)
            )
            if cputype not in cls.VALID_CPU_TYPES:
                return False
            if slice_offset < header_end or slice_size == 0:
                return False
            if slice_offset > logical_size or slice_size > logical_size - slice_offset:
                return False
        return True

    def _parse_code_signature(self, dataoff: int, datasize: int) -> Dict[str, Any]:
        """Parse LC_CODE_SIGNATURE CS_SuperBlob (0xFADE0CC0) and extract embedded XML entitlements (0xFADE7171)."""
        sig_info: Dict[str, Any] = {
            "present": True,
            "offset": hex(dataoff),
            "size": datasize,
            "entitlements_xml": None,
        }
        if dataoff + 12 > self.length or dataoff + datasize > self.length:
            return sig_info

        sb_magic, sb_len, sb_count = self._unpack_from(">III", self.data, dataoff)
        if sb_magic != 0xFADE0CC0:
            return sig_info

        for idx in range(min(sb_count, 32)):
            self._checkpoint()
            idx_off = dataoff + 12 + idx * 8
            if idx_off + 8 > self.length:
                break
            _, blob_rel_off = self._unpack_from(">II", self.data, idx_off)
            blob_abs = dataoff + blob_rel_off
            if blob_abs + 8 > self.length:
                continue
            b_magic, b_len = self._unpack_from(">II", self.data, blob_abs)
            if b_magic == 0xFADE7171 and b_len >= 8 and blob_abs + b_len <= self.length:
                xml_size = b_len - 8
                if xml_size <= self.MAX_ENTITLEMENTS_BYTES:
                    xml_bytes = self._read_range(blob_abs + 8, xml_size)
                    sig_info["entitlements_xml"] = xml_bytes.decode("utf-8", errors="replace").strip()
                else:
                    sig_info["entitlements_xml_status"] = "exceeds_4MiB_limit"
        return sig_info


    @staticmethod
    def _read_uleb(stream: bytes, cursor: int):
        value = 0
        shift = 0
        start = cursor
        while cursor < len(stream) and shift <= 63:
            byte = stream[cursor]
            cursor += 1
            payload = byte & 0x7f
            if shift == 63 and payload > 1:
                raise ValueError(f"uleb128_overflow_at_{start}")
            value |= payload << shift
            if not byte & 0x80:
                return value, cursor
            shift += 7
        raise ValueError(f"invalid_uleb128_at_{start}")

    @staticmethod
    def _read_sleb(stream: bytes, cursor: int):
        value = 0
        shift = 0
        start = cursor
        while cursor < len(stream) and shift <= 63:
            byte = stream[cursor]
            cursor += 1
            payload = byte & 0x7f
            if shift == 63 and payload not in (0, 0x7f):
                raise ValueError(f"sleb128_overflow_at_{start}")
            value |= payload << shift
            shift += 7
            if not byte & 0x80:
                if shift < 64 and byte & 0x40:
                    value |= -(1 << shift)
                return value, cursor
        raise ValueError(f"invalid_sleb128_at_{start}")

    def _bounded_dyld_stream(self, dataoff: int, datasize: int, label: str):
        if dataoff < 0 or datasize < 0 or dataoff > self.length or datasize > self.length - dataoff:
            raise ValueError(f"{label}_range_out_of_bounds")
        if datasize > 4 * 1024 * 1024:
            raise ValueError(f"{label}_exceeds_4MiB_limit")
        return self._read_range(dataoff, datasize)

    def _parse_dyld_rebase_stream(self, stream: bytes, segments: List[Dict[str, Any]], pointer_size: int):
        records = []
        warnings = []
        cursor = 0
        rebase_type = 1
        segment_index = None
        segment_offset = 0
        max_records = 100000

        def emit(count=1, skip=0):
            nonlocal segment_offset
            if segment_index is None or segment_index >= len(segments):
                raise ValueError("rebase_segment_index_unset_or_invalid")
            segment = segments[segment_index]
            file_size = int(segment.get("file_size", 0))
            vm_size = int(segment.get("virtual_size", file_size))
            for _ in range(count):
                if len(records) >= max_records:
                    raise ValueError("rebase_record_limit_exceeded")
                slot_size = pointer_size if rebase_type == 1 else 4
                if segment_offset < 0 or slot_size > vm_size - segment_offset:
                    raise ValueError("rebase_location_outside_segment_vm_range")
                fileoff = int(str(segment.get("file_offset", "0")), 0)
                records.append({
                    "segment_index": segment_index,
                    "segment": segment.get("name"),
                    "segment_offset": hex(segment_offset),
                    "virtual_address": hex(int(str(segment.get("virtual_address", "0")), 0) + segment_offset),
                    "file_offset": (hex(fileoff + segment_offset) if segment_offset + slot_size <= file_size and fileoff + segment_offset <= self.length and slot_size <= self.length - (fileoff + segment_offset) else None),
                    "type": rebase_type,
                    "pointer_size": slot_size,
                    "evidence": "dyld rebase opcode stream",
                })
                segment_offset += slot_size + skip

        try:
            while cursor < len(stream):
                self._checkpoint()
                byte = stream[cursor]
                cursor += 1
                opcode, imm = byte & 0xf0, byte & 0x0f
                if opcode == 0x00:  # DONE
                    break
                if opcode == 0x10:  # SET_TYPE_IMM
                    rebase_type = imm
                elif opcode == 0x20:  # SET_SEGMENT_AND_OFFSET_ULEB
                    segment_index = imm
                    segment_offset, cursor = self._read_uleb(stream, cursor)
                    if segment_index >= len(segments):
                        raise ValueError("rebase_segment_index_out_of_range")
                elif opcode == 0x30:  # ADD_ADDR_ULEB
                    value, cursor = self._read_uleb(stream, cursor)
                    segment_offset += value
                elif opcode == 0x40:  # ADD_ADDR_IMM_SCALED
                    segment_offset += imm * pointer_size
                elif opcode == 0x50:  # DO_REBASE_IMM_TIMES
                    emit(imm)
                elif opcode == 0x60:  # DO_REBASE_ULEB_TIMES
                    count, cursor = self._read_uleb(stream, cursor)
                    if count > max_records - len(records):
                        raise ValueError("rebase_record_limit_exceeded")
                    emit(count)
                elif opcode == 0x70:  # DO_REBASE_ADD_ADDR_ULEB
                    skip, cursor = self._read_uleb(stream, cursor)
                    emit(1, skip)
                elif opcode == 0x80:  # DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
                    count, cursor = self._read_uleb(stream, cursor)
                    skip, cursor = self._read_uleb(stream, cursor)
                    if count > max_records - len(records):
                        raise ValueError("rebase_record_limit_exceeded")
                    emit(count, skip)
                else:
                    raise ValueError(f"unsupported_rebase_opcode_0x{opcode:02x}")
        except (ValueError, IndexError) as exc:
            warnings.append(str(exc))
        return records, warnings

    def _parse_dyld_bind_stream(self, stream: bytes, segments: List[Dict[str, Any]], label: str, pointer_size: int):
        records = []
        warnings = []
        cursor = 0
        ordinal = 0
        symbol = None
        symbol_flags = 0
        bind_type = 1
        addend = 0
        segment_index = None
        segment_offset = 0
        max_records = 100000

        def emit(skip=0):
            nonlocal segment_offset
            if segment_index is None or segment_index >= len(segments):
                raise ValueError("bind_segment_index_unset_or_invalid")
            if not symbol:
                raise ValueError("bind_symbol_unset")
            if len(records) >= max_records:
                raise ValueError("bind_record_limit_exceeded")
            segment = segments[segment_index]
            vm_size = int(segment.get("virtual_size", segment.get("file_size", 0)))
            file_size = int(segment.get("file_size", 0))
            slot_size = pointer_size if bind_type == 1 else 4
            if segment_offset < 0 or slot_size > vm_size - segment_offset:
                raise ValueError("bind_location_outside_segment_vm_range")
            fileoff = int(str(segment.get("file_offset", "0")), 0)
            records.append({
                "segment_index": segment_index,
                "segment": segment.get("name"),
                "segment_offset": hex(segment_offset),
                "virtual_address": hex(int(str(segment.get("virtual_address", "0")), 0) + segment_offset),
                "file_offset": (hex(fileoff + segment_offset) if segment_offset + slot_size <= file_size and fileoff + segment_offset <= self.length and slot_size <= self.length - (fileoff + segment_offset) else None),
                "symbol": symbol,
                "symbol_flags": symbol_flags,
                "library_ordinal": ordinal,
                "type": bind_type,
                "addend": addend,
                "pointer_size": slot_size,
                "evidence": f"{label} dyld bind opcode stream",
            })
            segment_offset += slot_size + skip

        try:
            while cursor < len(stream):
                self._checkpoint()
                byte = stream[cursor]
                cursor += 1
                opcode, imm = byte & 0xf0, byte & 0x0f
                if opcode == 0x00:  # DONE
                    break
                if opcode == 0x10:  # SET_DYLIB_ORDINAL_IMM
                    ordinal = imm
                elif opcode == 0x20:  # SET_DYLIB_ORDINAL_ULEB
                    ordinal, cursor = self._read_uleb(stream, cursor)
                elif opcode == 0x30:  # SET_DYLIB_SPECIAL_IMM
                    ordinal = imm if imm == 0 else imm - 16
                elif opcode == 0x40:  # SET_SYMBOL_TRAILING_FLAGS_IMM
                    symbol_flags = imm
                    end = stream.find(b"\x00", cursor, min(len(stream), cursor + 4096))
                    if end < 0:
                        raise ValueError("unterminated_bind_symbol")
                    symbol = stream[cursor:end].decode("utf-8", errors="replace")
                    cursor = end + 1
                elif opcode == 0x50:  # SET_TYPE_IMM
                    bind_type = imm
                elif opcode == 0x60:  # SET_ADDEND_SLEB
                    addend, cursor = self._read_sleb(stream, cursor)
                elif opcode == 0x70:  # SET_SEGMENT_AND_OFFSET_ULEB
                    segment_index = imm
                    segment_offset, cursor = self._read_uleb(stream, cursor)
                    if segment_index >= len(segments):
                        raise ValueError("bind_segment_index_out_of_range")
                elif opcode == 0x80:  # ADD_ADDR_ULEB
                    value, cursor = self._read_uleb(stream, cursor)
                    segment_offset += value
                elif opcode == 0x90:  # DO_BIND
                    emit()
                elif opcode == 0xa0:  # DO_BIND_ADD_ADDR_ULEB
                    skip, cursor = self._read_uleb(stream, cursor)
                    emit(skip)
                elif opcode == 0xb0:  # DO_BIND_ADD_ADDR_IMM_SCALED
                    emit(imm * pointer_size)
                elif opcode == 0xc0:  # DO_BIND_ULEB_TIMES_SKIPPING_ULEB
                    count, cursor = self._read_uleb(stream, cursor)
                    skip, cursor = self._read_uleb(stream, cursor)
                    if count > max_records - len(records):
                        raise ValueError("bind_record_limit_exceeded")
                    for _ in range(count):
                        emit(skip)
                elif opcode == 0xd0:
                    raise ValueError("threaded_bind_opcode_not_supported")
                else:
                    raise ValueError(f"unsupported_bind_opcode_0x{opcode:02x}")
        except (ValueError, IndexError) as exc:
            warnings.append(str(exc))
        return records, warnings

    def analyze(self) -> Dict[str, Any]:
        self._checkpoint()
        result: Dict[str, Any] = {
            "is_macho": False,
            "is_fat": False,
            "slices": [],
            "architecture": "Unknown",
            "file_type": "Unknown",
            "entry_point": 0,
            "entry_file_offset": None,
            "segments": [],
            "sections": [],
            "dylibs": [],
            "rpaths": [],
            "imported_symbols": [],
            "exported_symbols": [],
            "dyld_rebases": [],
            "dyld_bindings": [],
            "dyld_fixup_summary": {"rebase_count": 0, "bind_count": 0, "status": "not_present"},
            "suspicious_capabilities": {},
            "code_signature": {"present": False, "entitlements_xml": None},
            "mitigations": {},
            "entropy": self._calculate_entropy_range(0, self.length),
            "warnings": []
        }

        if self.length < 4:
            result["warnings"].append("Artifact too small for Mach-O header")
            return result

        magic = self._unpack_from(">I", self.data, 0)[0]

        if magic in (self.FAT_MAGIC, self.FAT_CIGAM):
            if self.length < 8:
                result["warnings"].append("Truncated Universal/Fat header (< 8 bytes)")
                return result
            if not self.is_fat_macho(self.data, cancel_check=self.cancel_check, read_range=self._read_range, file_size=self.length):
                result["warnings"].append(
                    "0xCAFEBABE header is a JVM .class file or malformed Fat header, not a Universal Mach-O binary"
                )
                return result
            endian = ">" if magic == self.FAT_MAGIC else "<"
            nfat_arch = self._unpack_from(endian + "I", self.data, 4)[0]
            result["is_macho"] = True
            result["is_fat"] = True

            cpu_map = {
                7: "x86 (Intel)",
                7 | 0x01000000: "x86_64",
                12: "ARM",
                12 | 0x01000000: "ARM64",
                12 | 0x02000000: "ARM64_32",
                18: "PowerPC",
                18 | 0x01000000: "PowerPC64",
            }
            header_end = 8 + nfat_arch * 20
            for index in range(nfat_arch):
                self._checkpoint()
                cputype, cpusubtype, slice_offset, slice_size, alignment = self._unpack_from(
                    endian + "IIIII", self.data, 8 + index * 20
                )
                slice_data = memoryview(self.data)[slice_offset:slice_offset + slice_size]
                parsed = MachOAnalyzer(
                    slice_data,
                    cancel_check=self.cancel_check,
                    read_range=lambda local_offset, size, base=slice_offset: self._read_range(base + local_offset, size),
                ).analyze()
                slice_arch = cpu_map.get(cputype, f"Unknown CPU (0x{cputype:08X})")
                if not parsed.get("is_macho") or parsed.get("is_fat"):
                    result["warnings"].append(
                        f"Fat Mach-O slice {index} is not a valid thin Mach-O image"
                    )
                    continue

                slice_record = {
                    "slice_index": index,
                    "cputype": cputype,
                    "cpusubtype": cpusubtype,
                    "architecture": parsed.get("architecture", slice_arch),
                    "offset": slice_offset,
                    "size": slice_size,
                    "alignment": alignment,
                    "is_macho": True,
                    "file_type": parsed.get("file_type"),
                    "entry_point": parsed.get("entry_point"),
                    "entry_file_offset": parsed.get("entry_file_offset"),
                    "segments": parsed.get("segments", []),
                    "sections": parsed.get("sections", []),
                    "dylibs": parsed.get("dylibs", []),
                    "rpaths": parsed.get("rpaths", []),
                    "imported_symbols": parsed.get("imported_symbols", []),
                    "exported_symbols": parsed.get("exported_symbols", []),
                    "warnings": parsed.get("warnings", []),
                    "dyld_rebases": parsed.get("dyld_rebases", []),
                    "dyld_bindings": parsed.get("dyld_bindings", []),
                    "dyld_fixup_summary": parsed.get("dyld_fixup_summary", {}),
                }
                result["slices"].append(slice_record)

                # Expose slice structures at the container level while preserving
                # the slice identity and converting raw offsets to container offsets.
                for section in slice_record["sections"]:
                    self._checkpoint()
                    item = dict(section)
                    item["slice_index"] = index
                    item["slice_architecture"] = slice_record["architecture"]
                    for offset_key in ("raw_offset", "offset"):
                        value = item.get(offset_key)
                        if value is not None:
                            try:
                                item[offset_key] = hex(slice_offset + int(str(value), 0))
                            except (TypeError, ValueError):
                                pass
                    result["sections"].append(item)

                for segment in slice_record["segments"]:
                    self._checkpoint()
                    item = dict(segment)
                    item["slice_index"] = index
                    item["slice_architecture"] = slice_record["architecture"]
                    try:
                        item["file_offset"] = hex(
                            slice_offset + int(str(item.get("file_offset", "0")), 0)
                        )
                    except (TypeError, ValueError):
                        pass
                    result["segments"].append(item)

                result["dylibs"].extend(
                    name for name in slice_record["dylibs"] if name not in result["dylibs"]
                )
                result["rpaths"].extend(
                    name for name in slice_record["rpaths"] if name not in result["rpaths"]
                )
                result["imported_symbols"].extend(
                    name for name in slice_record["imported_symbols"]
                    if name not in result["imported_symbols"]
                )
                result["exported_symbols"].extend(
                    name for name in slice_record["exported_symbols"]
                    if name not in result["exported_symbols"]
                )
                for fixup in slice_record["dyld_rebases"]:
                    item = dict(fixup)
                    item["slice_index"] = index
                    item["slice_architecture"] = slice_record["architecture"]
                    result["dyld_rebases"].append(item)
                for fixup in slice_record["dyld_bindings"]:
                    item = dict(fixup)
                    item["slice_index"] = index
                    item["slice_architecture"] = slice_record["architecture"]
                    result["dyld_bindings"].append(item)
                if result["entry_file_offset"] is None and slice_record["entry_file_offset"] is not None:
                    result["entry_file_offset"] = hex(
                        slice_offset + int(str(slice_record["entry_file_offset"]), 0)
                    )
                    result["entry_point"] = slice_record["entry_point"]

            architectures = sorted({
                str(item["architecture"]) for item in result["slices"]
            })
            result["architecture"] = (
                f"Universal/Fat ({len(result['slices'])} architectures: "
                f"{', '.join(architectures)})"
            )
            if len(result["slices"]) != nfat_arch:
                result["warnings"].append(
                    f"Parsed {len(result['slices'])} of {nfat_arch} declared Fat Mach-O slices"
                )
            result["dyld_fixup_summary"]["rebase_count"] = len(result["dyld_rebases"])
            result["dyld_fixup_summary"]["bind_count"] = len(result["dyld_bindings"])
            slice_fixup_states = [
                item.get("dyld_fixup_summary", {}).get("status", "not_present")
                for item in result["slices"]
            ]
            if any(state == "partial" for state in slice_fixup_states):
                result["dyld_fixup_summary"]["status"] = "partial"
            elif any(state in {"decoded", "present"} for state in slice_fixup_states):
                result["dyld_fixup_summary"]["status"] = "decoded"
            return result

        is_64 = magic in (self.MH_MAGIC_64, self.MH_CIGAM_64)
        is_32 = magic in (self.MH_MAGIC, self.MH_CIGAM)

        if not (is_64 or is_32):
            result["warnings"].append("Not a recognized Mach-O binary")
            return result

        hdr_size = 32 if is_64 else 28
        if self.length < hdr_size:
            result["warnings"].append(f"Truncated Mach-O header (length {self.length} < {hdr_size} bytes)")
            return result

        result["is_macho"] = True
        endian = "<" if magic in (self.MH_CIGAM, self.MH_CIGAM_64) else ">"

        cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = self._unpack_from(
            endian + "IIIIII", self.data, 4
        )

        cpu_map = {
            7: "x86 (Intel)",
            7 | 0x01000000: "x86_64",
            12: "ARM",
            12 | 0x01000000: "ARM64",
        }
        file_types = {
            1: "MH_OBJECT",
            2: "MH_EXECUTE",
            6: "MH_DYLIB",
            7: "MH_DYLINKER",
            8: "MH_BUNDLE"
        }

        result["architecture"] = cpu_map.get(cputype, f"Unknown CPU (0x{cputype:08X})")
        result["file_type"] = file_types.get(filetype, f"Unknown ({filetype})")

        pie_enabled = bool(flags & 0x200000)                  # MH_PIE
        allow_stack_exec = bool(flags & 0x20000)              # MH_ALLOW_STACK_EXECUTION
        no_heap_exec = bool(flags & 0x1000000)                # MH_NO_HEAP_EXECUTION
        has_restrict_segment = False
        dyld_info = None

        offset = hdr_size
        for _ in range(min(ncmds, 4096)):
            self._checkpoint()
            if offset + 8 > self.length:
                result["warnings"].append("Truncated Mach-O load command header")
                break
            cmd, cmdsize = self._unpack_from(endian + "II", self.data, offset)
            if cmdsize < 8 or offset + cmdsize > self.length:
                result["warnings"].append(f"Invalid Mach-O load command size ({cmdsize}) at offset {offset}")
                break

            if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
                segname = self._read_range(offset + 8, 16).split(b"\x00")[0].decode("ascii", errors="replace")
                if segname == "__RESTRICT":
                    has_restrict_segment = True
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = self._unpack_from(
                    endian + "QQQQIIII", self.data, offset + 24
                )
                is_exec = bool(initprot & 4)
                result["segments"].append({
                    "name": segname,
                    "command_size": cmdsize,
                    "virtual_address": hex(vmaddr),
                    "file_offset": hex(fileoff),
                    "file_size": filesize,
                    "virtual_size": vmsize,
                    "executable": is_exec
                })
                if is_exec and filesize > 0:
                    result["sections"].append({
                        "name": segname,
                        "virtual_address": hex(vmaddr),
                        "raw_offset": hex(fileoff),
                        "offset": hex(fileoff),
                        "raw_size": filesize,
                        "executable": True
                    })
            elif cmd == 0x1 and cmdsize >= 56:  # LC_SEGMENT (32-bit)
                segname = self._read_range(offset + 8, 16).split(b"\x00")[0].decode("ascii", errors="replace")
                if segname == "__RESTRICT":
                    has_restrict_segment = True
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = self._unpack_from(
                    endian + "IIIIIIII", self.data, offset + 24
                )
                is_exec = bool(initprot & 4)
                result["segments"].append({
                    "name": segname,
                    "command_size": cmdsize,
                    "virtual_address": hex(vmaddr),
                    "file_offset": hex(fileoff),
                    "file_size": filesize,
                    "virtual_size": vmsize,
                    "executable": is_exec
                })
                if is_exec and filesize > 0:
                    result["sections"].append({
                        "name": segname,
                        "virtual_address": hex(vmaddr),
                        "raw_offset": hex(fileoff),
                        "offset": hex(fileoff),
                        "raw_size": filesize,
                        "executable": True
                    })
            elif cmd == 0x80000028 and cmdsize >= 24:  # LC_MAIN
                entryoff, _ = self._unpack_from(endian + "QQ", self.data, offset + 8)
                result["entry_point"] = hex(entryoff)
                if entryoff < self.length:
                    result["entry_file_offset"] = hex(entryoff)
            elif cmd in (0xC, 0x80000018, 0x8000001F) and cmdsize >= 24:  # LC_LOAD_DYLIB / WEAK / REEXPORT
                str_off = self._unpack_from(endian + "I", self.data, offset + 8)[0]
                if 8 <= str_off < cmdsize:
                    dylib_name = self._read_cstring(self._read_range(offset, cmdsize), str_off)
                    if dylib_name:
                        result["dylibs"].append(dylib_name)
            elif cmd == 0x8000001C and cmdsize >= 12:  # LC_RPATH
                str_off = self._unpack_from(endian + "I", self.data, offset + 8)[0]
                if 8 <= str_off < cmdsize:
                    rpath_str = self._read_cstring(self._read_range(offset, cmdsize), str_off)
                    if rpath_str:
                        result["rpaths"].append(rpath_str)
            elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
                symoff, nsyms, stroff, strsize = self._unpack_from(endian + "IIII", self.data, offset + 8)
                if stroff + strsize <= self.length and symoff < self.length:
                    if strsize > self.MAX_SYMBOL_STRING_TABLE_BYTES:
                        result["warnings"].append("symbol_string_table_exceeds_16MiB_limit")
                        str_blob = b""
                    else:
                        str_blob = self._read_range(stroff, strsize)
                    nlist_sz = 16 if is_64 else 12
                    nlist_fmt = endian + ("IBBHQ" if is_64 else "IBBHI")
                    for s_idx in range(min(nsyms, 8192)):
                        self._checkpoint()
                        cur_s = symoff + s_idx * nlist_sz
                        if cur_s + nlist_sz > self.length:
                            break
                        n_strx, n_type, n_sect, n_desc, n_value = self._unpack_from(nlist_fmt, self.data, cur_s)
                        if n_strx == 0:
                            continue
                        sname = self._read_cstring(str_blob, n_strx)
                        if not sname:
                            continue
                        if (n_type & 0x0E) == 0x0:  # N_UNDF -> imported
                            result["imported_symbols"].append(sname)
                        elif (n_type & 0x01) != 0:  # N_EXT defined -> exported
                            result["exported_symbols"].append(sname)
            elif cmd == 0x1D and cmdsize >= 16:  # LC_CODE_SIGNATURE
                dataoff, datasize = self._unpack_from(endian + "II", self.data, offset + 8)
                result["code_signature"] = self._parse_code_signature(dataoff, datasize)
            elif cmd in (0x22, 0x80000022) and cmdsize >= 48:  # LC_DYLD_INFO(_ONLY)
                dyld_info = self._unpack_from(endian + "IIIIIIIIII", self.data, offset + 8)

            offset += cmdsize

        if dyld_info is not None:
            rebase_off, rebase_size, bind_off, bind_size, weak_off, weak_size, lazy_off, lazy_size, export_off, export_size = dyld_info
            result["dyld_fixup_summary"]["status"] = "present"
            for label, dataoff, datasize in (
                ("rebase", rebase_off, rebase_size),
                ("bind", bind_off, bind_size),
                ("weak_bind", weak_off, weak_size),
            ):
                if not datasize:
                    continue
                try:
                    stream = self._bounded_dyld_stream(dataoff, datasize, label)
                    pointer_size = 8 if is_64 else 4
                    if label == "rebase":
                        records, warnings = self._parse_dyld_rebase_stream(
                            stream, result["segments"], pointer_size
                        )
                        result["dyld_rebases"].extend(records)
                    else:
                        records, warnings = self._parse_dyld_bind_stream(
                            stream, result["segments"], label, pointer_size
                        )
                        result["dyld_bindings"].extend(records)
                    result["warnings"].extend(f"{label}: {warning}" for warning in warnings)
                except ValueError as exc:
                    result["warnings"].append(f"{label}: {exc}")
            if lazy_size:
                result["warnings"].append("lazy_bind: stream present but multi-sequence lazy-bind decoding is not yet implemented")
            if export_size:
                result["warnings"].append("dyld_export: export trie present but not decoded by this fixup pass")
            result["dyld_fixup_summary"]["rebase_count"] = len(result["dyld_rebases"])
            result["dyld_fixup_summary"]["bind_count"] = len(result["dyld_bindings"])
            fixup_warning_prefixes = ("rebase:", "bind:", "weak_bind:", "lazy_bind:", "dyld_export:")
            result["dyld_fixup_summary"]["status"] = (
                "partial" if any(
                    warning.startswith(fixup_warning_prefixes)
                    for warning in result["warnings"]
                ) else "decoded"
            )


        imports_dedup = list(dict.fromkeys(result["imported_symbols"]))
        exports_dedup = list(dict.fromkeys(result["exported_symbols"]))
        result["imported_symbols"] = imports_dedup[:250]
        result["exported_symbols"] = exports_dedup[:250]

        capabilities: Dict[str, List[str]] = {}
        for sym in imports_dedup:
            self._checkpoint()
            clean_sym = sym.lstrip("_")
            for cat, patterns in DANGEROUS_MACHO_APIS.items():
                if sym in patterns or clean_sym in patterns:
                    capabilities.setdefault(cat, []).append(sym)
        result["suspicious_capabilities"] = capabilities

        has_canary = any(s in ("___stack_chk_fail", "__stack_chk_fail", "___stack_chk_guard") for s in imports_dedup)
        has_arc = any(s in ("_objc_release", "_objc_retain", "_objc_autoreleaseReturnValue") for s in imports_dedup)

        result["mitigations"] = {
            "pie": pie_enabled,
            "nx_stack": not allow_stack_exec,
            "no_heap_execution": no_heap_exec,
            "stack_canary": has_canary,
            "objc_arc": has_arc,
            "restrict_segment": has_restrict_segment,
            "code_signed": bool(result["code_signature"].get("present")),
        }

        return result

    def full_audit(self) -> Dict[str, Any]:
        """Generate comprehensive Mach-O security mitigation and capability audit report."""
        analysis = self.analyze()
        mitigations = analysis.get("mitigations", {})
        caps = analysis.get("suspicious_capabilities", {})
        sig = analysis.get("code_signature", {})
        vulnerabilities = []

        if analysis.get("is_macho") and not analysis.get("is_fat"):
            if not mitigations.get("pie") and analysis.get("file_type") == "MH_EXECUTE":
                vulnerabilities.append({
                    "id": "MACHO-VULN-01",
                    "title": "Missing Position Independent Executable (MH_PIE)",
                    "severity": "MEDIUM",
                    "cwe": "CWE-119",
                    "description": "Executable lacks MH_PIE header flag, disabling full ASLR on macOS/iOS.",
                })
            if not mitigations.get("nx_stack"):
                vulnerabilities.append({
                    "id": "MACHO-VULN-02",
                    "title": "Executable Stack Enabled (MH_ALLOW_STACK_EXECUTION)",
                    "severity": "HIGH",
                    "cwe": "CWE-119",
                    "description": "MH_ALLOW_STACK_EXECUTION flag is set, permitting execution of stack memory.",
                })
            ent_xml = sig.get("entitlements_xml") or ""
            if any(
                k in ent_xml
                for k in (
                    "com.apple.security.cs.disable-library-validation",
                    "com.apple.security.cs.allow-dyld-environment-variables",
                    "get-task-allow",
                )
            ):
                vulnerabilities.append({
                    "id": "MACHO-VULN-03",
                    "title": "Permissive Hardened Runtime / Dylib Injection Entitlements",
                    "severity": "HIGH",
                    "cwe": "CWE-276",
                    "description": "Embedded entitlements disable library validation or permit DYLD_INSERT_LIBRARIES injection.",
                })
            if "Banned / Unsafe C Functions" in caps:
                vulnerabilities.append({
                    "id": "MACHO-VULN-04",
                    "title": "Use of Banned Unbounded Memory/String APIs",
                    "severity": "HIGH",
                    "cwe": "CWE-120",
                    "description": f"Binary imports unbounded C functions: {caps['Banned / Unsafe C Functions']}",
                })

        return {
            "is_macho": analysis.get("is_macho"),
            "is_fat": analysis.get("is_fat"),
            "architecture": analysis.get("architecture"),
            "file_type": analysis.get("file_type"),
            "entry_point": analysis.get("entry_point"),
            "entry_file_offset": analysis.get("entry_file_offset"),
            "mitigations": mitigations,
            "dylibs": analysis.get("dylibs", []),
            "rpaths": analysis.get("rpaths", []),
            "dyld_rebases": analysis.get("dyld_rebases", []),
            "dyld_bindings": analysis.get("dyld_bindings", []),
            "dyld_fixup_summary": analysis.get("dyld_fixup_summary", {}),
            "code_signature": sig,
            "imported_symbols_count": len(analysis.get("imported_symbols", [])),
            "exported_symbols_count": len(analysis.get("exported_symbols", [])),
            "flagged_capabilities": caps,
            "identified_vulnerabilities": vulnerabilities,
        }

    @staticmethod
    def calculate_entropy(
        data: bytes,
        cancel_check: Optional[Callable[[], None]] = None,
    ) -> float:
        if cancel_check is not None and not callable(cancel_check):
            raise ValueError("cancel_check must be callable")
        if not data:
            if cancel_check is not None:
                cancel_check()
            return 0.0
        sample = data[:16 * 1024 * 1024]
        entropy = 0.0
        counts = [0] * 256
        chunk_size = 64 * 1024
        for start in range(0, len(sample), chunk_size):
            if cancel_check is not None:
                cancel_check()
            for b in sample[start:start + chunk_size]:
                counts[b] += 1
        total = len(sample)
        for c in counts:
            if c > 0:
                p = c / total
                entropy -= p * math.log2(p)
        return round(entropy, 4)
