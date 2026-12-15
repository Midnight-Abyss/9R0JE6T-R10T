"""PDP-11 16-bit a.out header and segment extent parser (static only)."""
from __future__ import annotations
import struct
from typing import Any, Dict

class AOutFormatError(ValueError):
    pass

class PDP11AOutAnalyzer:
    HEADER_SIZE = 16
    MAGIC = {0o405:"OVERLAY",0o407:"OMAGIC",0o410:"NMAGIC",0o411:"IMAGIC",0o430:"AUTO_OVERLAY",0o431:"AUTO_OVERLAY_SEPARATE"}

    @classmethod
    def analyze(cls, data: bytes) -> Dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("input_must_be_bytes_like")
        data = bytes(data)
        if len(data) < cls.HEADER_SIZE:
            raise AOutFormatError("truncated_pdp11_aout_header")
        magic, text_size, data_size, bss_size, symbol_size, entry, unused, flags = struct.unpack_from("<8H", data, 0)
        if magic not in cls.MAGIC:
            raise AOutFormatError(f"unsupported_pdp11_aout_magic:{magic:#06x}")
        text_offset = cls.HEADER_SIZE
        data_offset = text_offset + text_size
        symbol_offset = data_offset + data_size
        payload_end = symbol_offset + symbol_size
        if payload_end > len(data):
            raise AOutFormatError("declared_pdp11_aout_segments_exceed_file")
        if any(size & 1 for size in (text_size, data_size, symbol_size)):
            raise AOutFormatError("pdp11_aout_segment_size_not_even")
        relocation_stripped = bool(flags & 0x0001)
        trailing = len(data) - payload_end
        return {
            "format":"PDP-11 a.out","magic":magic,"magic_name":cls.MAGIC[magic],
            "header_size":cls.HEADER_SIZE,"endianness":"little",
            "text":{"file_offset":text_offset,"size":text_size},
            "data":{"file_offset":data_offset,"size":data_size},
            "bss":{"memory_size":bss_size},
            "symbols":{"file_offset":symbol_offset,"size":symbol_size},
            "entry_point":entry,"relocation_stripped":relocation_stripped,
            "trailing_bytes_after_symbols":trailing,
            "analysis_mode":"bounded_static_structure","execution_performed":False,
            "limitations":[
                "Only the 16-bit PDP-11 a.out header family is implemented.",
                "Relocation records and symbol entries are not decoded.",
                "When relocation is not stripped, relocation extent is not inferred from the header."
            ],
        }
