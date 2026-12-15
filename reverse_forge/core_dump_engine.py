"""Bounded static parser for ELF core-dump notes and memory-map metadata."""
from __future__ import annotations

import hashlib
import struct
from typing import Any, Dict, List

from reverse_forge.elf_analyzer import ELFAnalyzer


class CoreDumpFormatError(ValueError):
    """Malformed or unsupported ELF core-dump container."""


class CoreDumpAnalyzer:
    MAX_NOTE_SEGMENT_BYTES = 64 * 1024 * 1024
    MAX_NOTES = 100_000
    MAX_NOTE_FIELD_BYTES = 16 * 1024 * 1024

    CORE_TYPES = {
        1: "NT_PRSTATUS",
        2: "NT_FPREGSET",
        3: "NT_PRPSINFO",
        6: "NT_AUXV",
        0x46494C45: "NT_FILE",
        0x53494749: "NT_SIGINFO",
        0x202: "NT_X86_XSTATE",
    }
    GNU_TYPES = {3: "NT_GNU_BUILD_ID", 4: "NT_GNU_GOLD_VERSION"}

    @staticmethod
    def _align4(value: int) -> int:
        return (value + 3) & ~3

    @classmethod
    def _parse_note_segment(cls, blob: bytes, offset: int, size: int, endian: str) -> List[Dict[str, Any]]:
        if offset < 0 or size < 0 or offset > len(blob) or size > len(blob) - offset:
            raise CoreDumpFormatError("note_segment_out_of_bounds")
        if size > cls.MAX_NOTE_SEGMENT_BYTES:
            raise CoreDumpFormatError("note_segment_size_limit_exceeded")
        unpack = "<III" if endian == "Little-Endian" else ">III"
        cursor = offset
        end = offset + size
        notes: List[Dict[str, Any]] = []
        while cursor < end:
            remaining = end - cursor
            if remaining < 12:
                if any(blob[cursor:end]):
                    raise CoreDumpFormatError("truncated_note_header")
                break
            namesz, descsz, note_type = struct.unpack_from(unpack, blob, cursor)
            cursor += 12
            if namesz > cls.MAX_NOTE_FIELD_BYTES or descsz > cls.MAX_NOTE_FIELD_BYTES:
                raise CoreDumpFormatError("note_field_size_limit_exceeded")
            name_padded = cls._align4(namesz)
            desc_padded = cls._align4(descsz)
            if name_padded > end - cursor:
                raise CoreDumpFormatError("note_name_out_of_bounds")
            name = blob[cursor:cursor + namesz].rstrip(b"\x00").decode("ascii", errors="replace")
            cursor += name_padded
            if desc_padded > end - cursor:
                raise CoreDumpFormatError("note_description_out_of_bounds")
            desc = blob[cursor:cursor + descsz]
            cursor += desc_padded
            if len(notes) >= cls.MAX_NOTES:
                raise CoreDumpFormatError("note_count_limit_exceeded")
            if name == "CORE":
                type_name = cls.CORE_TYPES.get(note_type, f"CORE_UNKNOWN_{note_type:#x}")
            elif name == "GNU":
                type_name = cls.GNU_TYPES.get(note_type, f"GNU_UNKNOWN_{note_type:#x}")
            else:
                type_name = f"UNKNOWN_{note_type:#x}"
            notes.append({
                "owner": name,
                "type": note_type,
                "type_name": type_name,
                "description_size": descsz,
                "description_sha256": hashlib.sha256(desc).hexdigest(),
            })
        return notes

    @classmethod
    def analyze(cls, data: bytes) -> Dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("input_must_be_bytes_like")
        blob = bytes(data)
        elf = ELFAnalyzer(blob).analyze()
        if not elf.get("is_elf"):
            raise CoreDumpFormatError("core_dump_requires_elf")
        if elf.get("type") != "Core Dump (ET_CORE)":
            raise CoreDumpFormatError("elf_is_not_core_dump")

        note_records: List[Dict[str, Any]] = []
        memory_segments: List[Dict[str, Any]] = []
        for segment in elf.get("segments", []):
            kind = segment.get("type")
            try:
                offset = int(segment.get("offset", "0"), 16)
                file_size = int(segment.get("file_size", 0))
                mem_size = int(segment.get("mem_size", 0))
                vaddr = int(segment.get("virtual_address", "0"), 16)
            except (TypeError, ValueError) as exc:
                raise CoreDumpFormatError("invalid_program_header_extent") from exc
            if offset < 0 or file_size < 0 or offset > len(blob) or file_size > len(blob) - offset:
                raise CoreDumpFormatError("program_segment_out_of_bounds")
            if kind == "PT_NOTE":
                note_records.extend(cls._parse_note_segment(blob, offset, file_size, elf.get("endianness", "Little-Endian")))
            elif kind == "PT_LOAD":
                memory_segments.append({
                    "file_offset": offset,
                    "virtual_address": vaddr,
                    "file_size": file_size,
                    "memory_size": mem_size,
                    "file_backed": file_size > 0,
                })

        warnings = list(elf.get("warnings", []))
        if not note_records:
            warnings.append("no_core_notes_found")
        if not memory_segments:
            warnings.append("no_PT_LOAD_memory_segments_found")
        summary: Dict[str, int] = {}
        for note in note_records:
            key = f'{note["owner"]}:{note["type_name"]}'
            summary[key] = summary.get(key, 0) + 1

        return {
            "format": "ELF core dump",
            "architecture": elf.get("architecture", "Unknown"),
            "elf_class": elf.get("class", "Unknown"),
            "endianness": elf.get("endianness", "Unknown"),
            "entry_point": elf.get("entry_point"),
            "note_count": len(note_records),
            "notes": note_records,
            "note_summary": summary,
            "memory_segment_count": len(memory_segments),
            "memory_segments": memory_segments,
            "file_backed_memory_bytes": sum(x["file_size"] for x in memory_segments),
            "virtual_memory_bytes": sum(x["memory_size"] for x in memory_segments),
            "warnings": warnings,
            "analysis_mode": "bounded_static_core_metadata",
            "execution_performed": False,
            "dump_loaded": False,
            "limitations": [
                "Register-state note payloads are inventoried but not decoded.",
                "NT_FILE mappings and auxiliary-vector payloads are not semantically decoded.",
                "Memory pages are not mapped into a process or executed."
            ]
        }
