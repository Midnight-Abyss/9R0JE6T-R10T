"""Bounds-checked Xbox 360 XEX2 metadata parser; no decryption or extraction."""
from __future__ import annotations
from dataclasses import dataclass
import struct


class XEXFormatError(ValueError):
    pass


@dataclass(frozen=True)
class XEXOptionalHeader:
    key: int
    key_name: str
    size_class: int
    value: int
    storage: str
    data_size: int


class XEXAnalyzer:
    KEYS = {
        0x000002FF:"ResourceInfo",0x000003FF:"FileFormatInfo",
        0x00000405:"BaseReference",0x000005FF:"DeltaPatchDescriptor",
        0x000080FF:"BoundingPath",0x00008105:"DeviceId",
        0x00010001:"OriginalBaseAddress",0x00010100:"EntryPoint",
        0x00010201:"ImageBaseAddress",0x000103FF:"ImportLibraries",
        0x00018002:"ChecksumTimestamp",0x000200FF:"StaticLibraries",
        0x00020104:"TlsInfo",0x00020200:"DefaultStackSize",
        0x00030000:"SystemFlags",0x00030100:"Privileges",
        0x00040006:"ExecutionInfo",0x00040310:"GameRatings",
    }

    @classmethod
    def analyze(cls, data: bytes, max_optional_headers: int = 4096,
                max_optional_data: int = 16 * 1024 * 1024):
        if len(data) < 24 or data[:4] != b"XEX2":
            raise XEXFormatError("missing XEX2 magic or truncated fixed header")
        module_flags, data_offset, reserved, security_offset, count = struct.unpack_from(">5I",data,4)
        if count > max_optional_headers:
            raise XEXFormatError("XEX optional-header count exceeds configured limit")
        table_end = 24 + count * 8
        if table_end > len(data):
            raise XEXFormatError("XEX optional-header table exceeds file bounds")
        if data_offset < table_end or data_offset > len(data):
            raise XEXFormatError("XEX payload offset is outside the file or overlaps header table")
        if security_offset < table_end or security_offset + 8 > len(data):
            raise XEXFormatError("XEX security-info offset is outside the file")
        security_header_size, image_size = struct.unpack_from(">II",data,security_offset)
        if security_header_size < 8 or security_offset + security_header_size > len(data):
            raise XEXFormatError("XEX security-info size exceeds file bounds")
        optional = []
        for index in range(count):
            key, value = struct.unpack_from(">II",data,24+index*8)
            size_class = key & 0xFF
            key_name = cls.KEYS.get(key,"Unknown")
            if size_class in (0x00,0x01):
                storage, data_size = "inline", 0
            elif size_class == 0xFF:
                offset = value
                if offset < table_end or offset + 4 > len(data):
                    raise XEXFormatError(f"XEX variable optional header {key:#x} has invalid offset")
                data_size = struct.unpack_from(">I",data,offset)[0]
                if data_size < 4 or data_size > max_optional_data or offset + data_size > len(data):
                    raise XEXFormatError(f"XEX variable optional header {key:#x} has invalid size")
                storage = "variable_data"
            else:
                data_size = size_class * 4
                offset = value
                if data_size > max_optional_data or offset < table_end or offset + data_size > len(data):
                    raise XEXFormatError(f"XEX fixed optional header {key:#x} exceeds file bounds")
                storage = "fixed_data"
            optional.append(XEXOptionalHeader(key,key_name,size_class,value,storage,data_size))
        return {
            "format":"Xbox 360 XEX2","module_flags":module_flags,
            "data_offset":data_offset,"security_offset":security_offset,
            "security_header_size":security_header_size,"image_size":image_size,
            "optional_header_count":count,
            "optional_headers":[item.__dict__ for item in optional],
            "entry_point":next((x.value for x in optional if x.key==0x00010100),None),
            "image_base":next((x.value for x in optional if x.key==0x00010201),None),
            "payload_size":len(data)-data_offset,
            "decryption_performed":False,"decompression_performed":False,
            "execution_performed":False,
        }
