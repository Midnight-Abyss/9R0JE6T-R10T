"""Bounds-checked COFF object and System V/GNU ar archive readers."""
from __future__ import annotations
from dataclasses import dataclass
import struct
from typing import List, Optional


class ContainerFormatError(ValueError):
    """Malformed or unsupported object/container input."""


@dataclass(frozen=True)
class COFFSection:
    name: str
    raw_size: int
    raw_offset: int
    relocation_count: int
    characteristics: int


@dataclass(frozen=True)
class COFFReport:
    machine: int
    architecture: str
    section_count: int
    symbol_count: int
    sections: List[COFFSection]
    timestamp: int
    characteristics: int


@dataclass(frozen=True)
class ArchiveMember:
    name: str
    size: int
    offset: int
    kind: str


@dataclass(frozen=True)
class ArchiveReport:
    format: str
    member_count: int
    members: List[ArchiveMember]
    coff_member_count: int


class COFFArchiveEngine:
    MACHINES = {
        0x014C: "x86", 0x8664: "x86_64", 0x01C0: "ARM",
        0x01C4: "ARMv7", 0xAA64: "AArch64", 0x5032: "RISC-V32",
        0x5064: "RISC-V64", 0x5128: "RISC-V128",
    }

    @classmethod
    def parse_coff(cls, data: bytes, max_sections: int = 4096) -> COFFReport:
        if len(data) < 20:
            raise ContainerFormatError("truncated COFF file header")
        machine, nsections, timestamp, symptr, nsyms, optsize, characteristics = struct.unpack_from("<HHIIIHH", data, 0)
        if machine not in cls.MACHINES:
            raise ContainerFormatError(f"unsupported COFF machine 0x{machine:04x}")
        if nsections > max_sections:
            raise ContainerFormatError("COFF section count exceeds configured limit")
        if optsize != 0:
            raise ContainerFormatError("COFF object has an unexpected optional-header size")
        section_offset = 20
        section_end = section_offset + nsections * 40
        if section_end > len(data):
            raise ContainerFormatError("COFF section table exceeds file bounds")
        if nsyms:
            if symptr < section_end or symptr + nsyms * 18 + 4 > len(data):
                raise ContainerFormatError("COFF symbol table exceeds file bounds")
            string_offset = symptr + nsyms * 18
            string_size = struct.unpack_from("<I", data, string_offset)[0]
            if string_size < 4 or string_offset + string_size > len(data):
                raise ContainerFormatError("COFF string table exceeds file bounds")
        elif symptr:
            raise ContainerFormatError("COFF symbol-table pointer is non-zero with zero symbols")
        sections = []
        for index in range(nsections):
            off = section_offset + index * 40
            name_raw = data[off:off+8]
            raw_size, raw_ptr, reloc_ptr, line_ptr = struct.unpack_from("<IIII", data, off+16)
            nreloc, nline = struct.unpack_from("<HH", data, off+32)
            flags = struct.unpack_from("<I", data, off+36)[0]
            name = name_raw.rstrip(b"\x00").decode("ascii", "replace")
            if name.startswith("/") and name[1:].isdigit() and nsyms:
                name_offset = int(name[1:])
                if name_offset < 4 or name_offset >= string_size:
                    raise ContainerFormatError("COFF long section name offset is invalid")
                start = string_offset + name_offset
                stop = data.find(b"\x00", start, string_offset + string_size)
                if stop < 0:
                    raise ContainerFormatError("COFF long section name is unterminated")
                name = data[start:stop].decode("utf-8", "replace")
            if raw_size and (raw_ptr < section_end or raw_ptr + raw_size > len(data)):
                raise ContainerFormatError(f"COFF section {index} raw data exceeds file bounds")
            if nreloc and (reloc_ptr < section_end or reloc_ptr + nreloc * 10 > len(data)):
                raise ContainerFormatError(f"COFF section {index} relocations exceed file bounds")
            if nline and (line_ptr < section_end or line_ptr + nline * 6 > len(data)):
                raise ContainerFormatError(f"COFF section {index} line table exceeds file bounds")
            sections.append(COFFSection(name, raw_size, raw_ptr, nreloc, flags))
        return COFFReport(machine, cls.MACHINES[machine], nsections, nsyms, sections, timestamp, characteristics)

    @staticmethod
    def parse_archive(data: bytes, max_members: int = 100000) -> ArchiveReport:
        if data.startswith(b"!<thin>\n"):
            raise ContainerFormatError("thin archives require external member resolution and are not expanded")
        if not data.startswith(b"!<arch>\n"):
            raise ContainerFormatError("invalid ar archive magic")
        pos = 8
        long_names = b""
        raw_members = []
        while pos < len(data):
            if len(raw_members) >= max_members:
                raise ContainerFormatError("archive member budget exceeded")
            if pos + 60 > len(data):
                raise ContainerFormatError("truncated ar member header")
            header = data[pos:pos+60]
            if header[58:60] != b"\x60\n":
                raise ContainerFormatError("invalid ar member trailer")
            try:
                member_size = int(header[48:58].decode("ascii").strip() or "0")
            except ValueError as exc:
                raise ContainerFormatError("invalid ar member size") from exc
            data_start = pos + 60
            data_end = data_start + member_size
            if member_size < 0 or data_end > len(data):
                raise ContainerFormatError("ar member data exceeds archive bounds")
            name = header[:16].decode("ascii", "replace").strip()
            payload = data[data_start:data_end]
            if name == "//":
                long_names = payload
            elif name not in {"/", "/SYM64/"}:
                payload_offset = data_start
                payload_size = member_size
                if name.startswith("#1/"):
                    try:
                        name_len = int(name[3:])
                    except ValueError as exc:
                        raise ContainerFormatError("invalid BSD extended ar name") from exc
                    if name_len > len(payload):
                        raise ContainerFormatError("BSD extended ar name exceeds member")
                    name = payload[:name_len].decode("utf-8", "replace")
                    payload = payload[name_len:]
                    payload_offset += name_len
                    payload_size -= name_len
                elif name.startswith("/") and name[1:].isdigit():
                    name_offset = int(name[1:])
                    if name_offset >= len(long_names):
                        raise ContainerFormatError("GNU long-name offset exceeds name table")
                    name_end = long_names.find(b"/\n", name_offset)
                    if name_end < 0:
                        raise ContainerFormatError("GNU long-name entry is unterminated")
                    name = long_names[name_offset:name_end].decode("utf-8", "replace")
                else:
                    name = name.rstrip("/")
                kind = "coff" if len(payload) >= 2 and struct.unpack_from("<H", payload, 0)[0] in COFFArchiveEngine.MACHINES else "other"
                raw_members.append(ArchiveMember(name, payload_size, payload_offset, kind))
            pos = data_end + (member_size & 1)
        if pos != len(data) and any(data[pos:]):
            raise ContainerFormatError("non-padding bytes follow archive members")
        return ArchiveReport("ar", len(raw_members), raw_members,
                             sum(1 for member in raw_members if member.kind == "coff"))
