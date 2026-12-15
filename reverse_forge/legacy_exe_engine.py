"""Bounded structural readers for legacy MZ/NE/LE/LX executable containers.

These readers extract metadata and validate table extents only. They never map,
load, emulate, or execute the target.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
import struct
from typing import Any, Dict, List, Optional, Tuple

class LegacyExecutableError(ValueError):
    pass

@dataclass(frozen=True)
class LegacySegment:
    index:int
    file_offset:Optional[int]
    file_size:int
    flags:int
    minimum_allocation:int
    in_file:bool

@dataclass(frozen=True)
class LegacyObject:
    index:int
    virtual_size:int
    relocation_base:int
    flags:int
    page_map_index:int
    page_count:int

class LegacyExecutableAnalyzer:
    MAX_TABLE_ENTRIES=65535
    MAX_SCAN_BYTES=1024*1024

    @staticmethod
    def _u32(data:bytes,offset:int)->int:
        if offset<0 or offset+4>len(data):
            raise LegacyExecutableError(f"u32_out_of_bounds:{offset:#x}")
        return struct.unpack_from("<I",data,offset)[0]

    @classmethod
    def _locate_extended_header(cls,data:bytes)->Tuple[int,bytes]:
        if len(data)>=64 and data[:2]==b"MZ":
            offset=cls._u32(data,0x3C)
            if offset+2<=len(data) and data[offset:offset+2] in (b"NE",b"LE",b"LX"):
                return offset,data[offset:offset+2]
            if data[4:6]==b"NE":
                return 4,b"NE"
        if data[:2] in (b"NE",b"LE",b"LX"):
            return 0,data[:2]
        limit=min(max(0,len(data)-2),cls.MAX_SCAN_BYTES)
        for offset in range(2,limit):
            signature=data[offset:offset+2]
            if signature in (b"NE",b"LE",b"LX") and offset+196<=len(data):
                if signature==b"NE" or (data[offset+2]==0 and data[offset+3]==0):
                    return offset,signature
        raise LegacyExecutableError("extended_header_not_found")

    @classmethod
    def analyze(cls,data:bytes)->Dict[str,Any]:
        if not isinstance(data,(bytes,bytearray,memoryview)):
            raise TypeError("input_must_be_bytes_like")
        data=bytes(data)
        offset,signature=cls._locate_extended_header(data)
        if signature==b"NE":
            return cls._parse_ne(data,offset)
        return cls._parse_linear(data,offset,signature.decode("ascii"))

    @classmethod
    def _parse_ne(cls,data:bytes,offset:int)->Dict[str,Any]:
        if offset+64>len(data):
            raise LegacyExecutableError("truncated_ne_header")
        header=data[offset:offset+64]
        if header[:2]!=b"NE":
            raise LegacyExecutableError("invalid_ne_signature")
        entry_offset,entry_size=struct.unpack_from("<HH",header,4)
        segment_count,module_count,nonresident_size=struct.unpack_from("<HHH",header,28)
        segment_table,resource_table,resident_names,module_refs,imported_names=struct.unpack_from("<HHHHH",header,34)
        nonresident_offset=struct.unpack_from("<I",header,44)[0]
        movable_count,alignment_shift,resource_count=struct.unpack_from("<HHH",header,48)
        target_os=header[54]
        if segment_count>cls.MAX_TABLE_ENTRIES or module_count>cls.MAX_TABLE_ENTRIES:
            raise LegacyExecutableError("ne_table_count_exceeds_limit")
        shift=alignment_shift or 9
        if shift>15:
            raise LegacyExecutableError("ne_alignment_shift_out_of_range")
        def rel_range(name:str,relative:int,size:int):
            if relative==0 and size==0:
                return None
            start=offset+relative
            end=start+size
            if relative<0 or size<0 or start<offset or end>len(data):
                raise LegacyExecutableError(f"ne_{name}_table_out_of_bounds")
            return start,end
        rel_range("entry",entry_offset,entry_size)
        seg_range=rel_range("segment",segment_table,segment_count*8)
        rel_range("module_ref",module_refs,module_count*2)
        for name,value in (("resource",resource_table),("resident_names",resident_names),
                           ("module_refs",module_refs),("imported_names",imported_names)):
            if value and offset+value>=len(data):
                raise LegacyExecutableError(f"ne_{name}_table_offset_out_of_bounds")
        if nonresident_size and nonresident_offset+nonresident_size>len(data):
            raise LegacyExecutableError("ne_nonresident_name_table_out_of_bounds")
        segments=[]
        if seg_range:
            for index in range(segment_count):
                pos=seg_range[0]+index*8
                sector,length,flags,minimum=struct.unpack_from("<HHHH",data,pos)
                actual_size=length or 65536
                file_offset=(sector<<shift) if sector else None
                in_file=file_offset is not None and file_offset+actual_size<=len(data)
                if file_offset is not None and not in_file:
                    raise LegacyExecutableError(f"ne_segment_{index+1}_extent_out_of_bounds")
                segments.append(LegacySegment(index+1,file_offset,actual_size,flags,minimum,in_file))
        return {
            "format":"NE","header_offset":offset,"header_size":64,
            "linker_version":[header[2],header[3]],
            "entry_table":{"offset":entry_offset,"size":entry_size},
            "segment_count":segment_count,"module_reference_count":module_count,
            "resource_count":resource_count,"movable_entry_count":movable_count,
            "alignment_shift":shift,"target_os":target_os,
            "segments":[asdict(x) for x in segments],
            "tables":{"segment":segment_table,"resource":resource_table,
                      "resident_names":resident_names,"module_references":module_refs,
                      "imported_names":imported_names,
                      "nonresident_names_file_offset":nonresident_offset,
                      "nonresident_names_size":nonresident_size},
            "analysis_mode":"bounded_static_structure","execution_performed":False,
            "limitations":["Entry bundles, resource records and relocation records are not decoded yet."]
        }

    @classmethod
    def _parse_linear(cls,data:bytes,offset:int,fmt:str)->Dict[str,Any]:
        if offset+196>len(data):
            raise LegacyExecutableError(f"truncated_{fmt.lower()}_header")
        h=data[offset:offset+196]
        if h[:2]!=fmt.encode("ascii"):
            raise LegacyExecutableError("invalid_linear_signature")
        byte_order,word_order=h[2],h[3]
        if byte_order!=0 or word_order!=0:
            raise LegacyExecutableError("unsupported_linear_endianness")
        level=struct.unpack_from("<I",h,4)[0]
        cpu,os_type=struct.unpack_from("<HH",h,8)
        version,flags,page_count=struct.unpack_from("<III",h,12)
        entry_object,entry_offset=struct.unpack_from("<II",h,24)
        stack_object,stack_offset=struct.unpack_from("<II",h,32)
        page_size,page_shift=struct.unpack_from("<II",h,40)
        objtab,object_count,objmap=struct.unpack_from("<III",h,64)
        page_file_offset=struct.unpack_from("<I",h,128)[0]
        nonresident_offset,nonresident_size=struct.unpack_from("<II",h,136)
        if object_count>cls.MAX_TABLE_ENTRIES or page_count>0x1000000:
            raise LegacyExecutableError("linear_table_count_exceeds_limit")
        if page_size==0 or page_size>1024*1024:
            raise LegacyExecutableError("linear_page_size_out_of_range")
        object_start=offset+objtab
        object_end=object_start+object_count*24
        if objtab and (object_start<offset or object_end>len(data)):
            raise LegacyExecutableError("linear_object_table_out_of_bounds")
        page_map_entry_size=8 if fmt=="LX" else 4
        page_map_start=offset+objmap
        page_map_end=page_map_start+page_count*page_map_entry_size
        if objmap and (page_map_start<offset or page_map_end>len(data)):
            raise LegacyExecutableError("linear_page_map_out_of_bounds")
        if nonresident_size and nonresident_offset+nonresident_size>len(data):
            raise LegacyExecutableError("linear_nonresident_table_out_of_bounds")
        objects=[]
        if objtab:
            for index in range(object_count):
                pos=object_start+index*24
                size,base,obj_flags,map_index,pages,_reserved=struct.unpack_from("<IIIIII",data,pos)
                if pages and (map_index==0 or map_index-1+pages>page_count):
                    raise LegacyExecutableError(f"linear_object_{index+1}_page_map_range_invalid")
                objects.append(LegacyObject(index+1,size,base,obj_flags,map_index,pages))
        return {
            "format":fmt,"header_offset":offset,"header_size":196,
            "byte_order":byte_order,"word_order":word_order,"format_level":level,
            "cpu_type":cpu,"os_type":os_type,"module_version":version,
            "module_flags":flags,"page_count":page_count,"page_size":page_size,
            "page_shift":page_shift if fmt=="LX" else None,
            "entry":{"object":entry_object,"offset":entry_offset},
            "stack":{"object":stack_object,"offset":stack_offset},
            "object_count":object_count,"objects":[asdict(x) for x in objects],
            "object_page_map_entry_size":page_map_entry_size,
            "object_page_map_offset":objmap,"page_data_file_offset":page_file_offset,
            "analysis_mode":"bounded_static_structure","execution_performed":False,
            "limitations":["Page payloads, iterated pages, resources, imports and fixups are not decoded yet."]
        }
