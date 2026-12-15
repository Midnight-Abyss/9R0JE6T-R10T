"""Bounds-checked Original Xbox XBE header, certificate, and section parser."""
from __future__ import annotations
import struct


class XBEFormatError(ValueError):
    pass


class XBEAnalyzer:
    HEADER_SIZE = 0x178
    CERTIFICATE_MIN_SIZE = 0x1D0
    SECTION_HEADER_SIZE = 0x38
    XOR_EP_DEBUG = 0x94859D4B
    XOR_EP_RETAIL = 0xA8FC57AB
    XOR_KT_DEBUG = 0xEFB1F152
    XOR_KT_RETAIL = 0x5B6D40B6

    @staticmethod
    def _u32(data: bytes, offset: int) -> int:
        if offset < 0 or offset + 4 > len(data):
            raise XBEFormatError("XBE field read exceeds file bounds")
        return struct.unpack_from("<I", data, offset)[0]

    @classmethod
    def _virtual_to_file(cls, address: int, base: int, length: int) -> int:
        if address < base:
            raise XBEFormatError("XBE virtual address precedes image base")
        offset = address - base
        if offset < 0 or offset >= length:
            raise XBEFormatError("XBE virtual address maps outside file")
        return offset

    @classmethod
    def analyze(cls, data: bytes, max_sections: int = 4096):
        if len(data) < cls.HEADER_SIZE or data[:4] != b"XBEH":
            raise XBEFormatError("missing XBEH magic or truncated XBE header")
        base = cls._u32(data,0x104)
        headers_size = cls._u32(data,0x108)
        image_size = cls._u32(data,0x10C)
        image_header_size = cls._u32(data,0x110)
        timestamp = cls._u32(data,0x114)
        certificate_address = cls._u32(data,0x118)
        section_count = cls._u32(data,0x11C)
        section_headers_address = cls._u32(data,0x120)
        init_flags = cls._u32(data,0x124)
        encoded_entry = cls._u32(data,0x128)
        encoded_kernel_thunk = cls._u32(data,0x158)
        if base == 0 or image_size == 0 or base + image_size > 0x100000000:
            raise XBEFormatError("invalid XBE image base or image size")
        if headers_size < cls.HEADER_SIZE or headers_size > len(data):
            raise XBEFormatError("XBE header region exceeds file bounds")
        if image_header_size < cls.HEADER_SIZE or image_header_size > headers_size:
            raise XBEFormatError("XBE image-header size is invalid")
        if section_count > max_sections:
            raise XBEFormatError("XBE section count exceeds configured limit")
        cert_offset = cls._virtual_to_file(certificate_address,base,len(data))
        cert_size = cls._u32(data,cert_offset)
        if cert_size < cls.CERTIFICATE_MIN_SIZE or cert_size > 1024*1024 or cert_offset + cert_size > len(data):
            raise XBEFormatError("XBE certificate size exceeds file bounds")
        section_table_offset = cls._virtual_to_file(section_headers_address,base,len(data))
        table_size = section_count * cls.SECTION_HEADER_SIZE
        if section_table_offset < cls.HEADER_SIZE or section_table_offset + table_size > headers_size:
            raise XBEFormatError("XBE section-header table exceeds declared header region")
        if section_table_offset + table_size > len(data):
            raise XBEFormatError("XBE section-header table exceeds file bounds")
        sections, raw_ranges, warnings = [], [], []
        for index in range(section_count):
            off = section_table_offset + index * cls.SECTION_HEADER_SIZE
            flags, virtual_address, virtual_size, raw_address, raw_size, name_address, ref_count, head_ref, tail_ref = struct.unpack_from("<9I",data,off)
            digest = data[off+36:off+56]
            if virtual_address < base or virtual_address + virtual_size > base + image_size:
                raise XBEFormatError(f"XBE section {index} virtual range exceeds image bounds")
            if raw_size and (raw_address + raw_size > len(data) or raw_address < headers_size):
                raise XBEFormatError(f"XBE section {index} raw range exceeds file bounds")
            if raw_size:
                raw_ranges.append((raw_address,raw_address+raw_size,index))
            name = ""
            if name_address:
                name_offset = cls._virtual_to_file(name_address,base,len(data))
                if name_offset >= headers_size:
                    raise XBEFormatError(f"XBE section {index} name is outside header region")
                end = data.find(b"\x00",name_offset,min(name_offset+9,headers_size))
                if end < 0:
                    end = min(name_offset+8,headers_size)
                name = data[name_offset:end].decode("ascii","replace")
            sections.append({
                "index":index,"name":name,"flags":flags,"writable":bool(flags&1),
                "preload":bool(flags&2),"executable":bool(flags&4),
                "virtual_address":virtual_address,"virtual_size":virtual_size,
                "raw_offset":raw_address,"raw_size":raw_size,
                "section_reference_count":ref_count,"digest_sha1":digest.hex(),
            })
        raw_ranges.sort()
        for previous,current in zip(raw_ranges,raw_ranges[1:]):
            if current[0] < previous[1]:
                warnings.append(f"raw section overlap: section {previous[2]} and {current[2]}")
        title_raw = data[cert_offset+0x0C:cert_offset+0x0C+80]
        title = title_raw.decode("utf-16le","replace").split("\x00",1)[0]
        title_id = cls._u32(data,cert_offset+8)
        entry_candidates = {
            "debug":encoded_entry ^ cls.XOR_EP_DEBUG,
            "retail":encoded_entry ^ cls.XOR_EP_RETAIL,
        }
        kernel_candidates = {
            "debug":encoded_kernel_thunk ^ cls.XOR_KT_DEBUG,
            "retail":encoded_kernel_thunk ^ cls.XOR_KT_RETAIL,
        }
        valid_entry = {k:v for k,v in entry_candidates.items() if base <= v < base+image_size}
        valid_kernel = {k:v for k,v in kernel_candidates.items() if base <= v < base+image_size}
        return {
            "format":"Xbox XBE","base_address":base,"headers_size":headers_size,
            "image_size":image_size,"image_header_size":image_header_size,
            "timestamp":timestamp,"section_count":section_count,"sections":sections,
            "certificate":{"file_offset":cert_offset,"size":cert_size,
                           "title_id":title_id,"title_name":title},
            "init_flags":init_flags,"encoded_entry_point":encoded_entry,
            "entry_point_candidates":valid_entry,
            "encoded_kernel_thunk":encoded_kernel_thunk,
            "kernel_thunk_candidates":valid_kernel,
            "signature_present":any(data[4:0x104]),
            "warnings":warnings,"signature_verified":False,"execution_performed":False,
        }
