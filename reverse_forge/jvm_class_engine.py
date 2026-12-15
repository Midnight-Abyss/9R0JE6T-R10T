"""Bounds-checked JVM classfile metadata and Code-attribute parser."""
from __future__ import annotations
import struct


class JVMClassFormatError(ValueError):
    pass


class JVMClassAnalyzer:
    CP_TAGS = {
        1:"Utf8",3:"Integer",4:"Float",5:"Long",6:"Double",7:"Class",
        8:"String",9:"Fieldref",10:"Methodref",11:"InterfaceMethodref",
        12:"NameAndType",15:"MethodHandle",16:"MethodType",
        17:"Dynamic",18:"InvokeDynamic",19:"Module",20:"Package",
    }

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.cp = []

    def read(self, size: int) -> bytes:
        if size < 0 or self.pos > len(self.data) or size > len(self.data)-self.pos:
            raise JVMClassFormatError("classfile read exceeds input bounds")
        result = self.data[self.pos:self.pos+size]
        self.pos += size
        return result

    def u1(self): return self.read(1)[0]
    def u2(self): return struct.unpack(">H",self.read(2))[0]
    def u4(self): return struct.unpack(">I",self.read(4))[0]

    def cp_entry(self, index: int, expected: str | None = None):
        if index <= 0 or index >= len(self.cp) or self.cp[index] is None:
            raise JVMClassFormatError(f"invalid constant-pool index {index}")
        entry = self.cp[index]
        if expected and entry["tag"] != expected:
            raise JVMClassFormatError(f"constant-pool entry {index} is not {expected}")
        return entry

    def utf8(self, index: int) -> str:
        return self.cp_entry(index,"Utf8")["value"]

    def class_name(self, index: int) -> str:
        entry = self.cp_entry(index,"Class")
        return self.utf8(entry["name_index"])

    def parse_constant_pool(self, count: int):
        self.cp = [None] * count
        index = 1
        while index < count:
            tag = self.u1()
            if tag not in self.CP_TAGS:
                raise JVMClassFormatError(f"unknown constant-pool tag {tag}")
            name = self.CP_TAGS[tag]
            if tag == 1:
                length = self.u2()
                value = self.read(length).decode("utf-8","replace")
                self.cp[index] = {"tag":name,"value":value}
            elif tag in (3,4):
                raw = self.read(4)
                value = struct.unpack(">i" if tag==3 else ">f",raw)[0]
                self.cp[index] = {"tag":name,"value":value}
            elif tag in (5,6):
                raw = self.read(8)
                value = struct.unpack(">q" if tag==5 else ">d",raw)[0]
                self.cp[index] = {"tag":name,"value":value}
                index += 1
                if index < count:
                    self.cp[index] = None
            elif tag in (7,8,16,19,20):
                self.cp[index] = {"tag":name,"index":self.u2()}
                if tag == 7:
                    self.cp[index]["name_index"] = self.cp[index]["index"]
            elif tag in (9,10,11,12,17,18):
                self.cp[index] = {"tag":name,"a":self.u2(),"b":self.u2()}
            elif tag == 15:
                self.cp[index] = {"tag":name,"reference_kind":self.u1(),"reference_index":self.u2()}
            index += 1

    def parse_attributes(self, count: int, method: bool = False):
        attributes = []
        code_bytes = 0
        for _ in range(count):
            name = self.utf8(self.u2())
            length = self.u4()
            raw = self.read(length)
            item = {"name":name,"length":length}
            if method and name == "Code":
                sub = JVMClassAnalyzer(raw)
                sub.cp = self.cp
                max_stack, max_locals = sub.u2(), sub.u2()
                code_length = sub.u4()
                sub.read(code_length)
                exception_count = sub.u2()
                sub.read(exception_count * 8)
                nested_count = sub.u2()
                nested, _ = sub.parse_attributes(nested_count)
                if sub.pos != len(raw):
                    raise JVMClassFormatError("Code attribute contains trailing or malformed bytes")
                item.update({"max_stack":max_stack,"max_locals":max_locals,
                             "code_length":code_length,"exception_handlers":exception_count,
                             "nested_attributes":nested})
                code_bytes += code_length
            elif name == "SourceFile" and length == 2:
                source_index = struct.unpack(">H",raw)[0]
                item["source_file"] = self.utf8(source_index)
            attributes.append(item)
        return attributes, code_bytes

    def analyze(self):
        if len(self.data) < 10 or self.read(4) != b"\xCA\xFE\xBA\xBE":
            raise JVMClassFormatError("missing JVM classfile magic")
        minor, major, cp_count = self.u2(), self.u2(), self.u2()
        if cp_count == 0 or cp_count > 65535:
            raise JVMClassFormatError("invalid constant-pool count")
        self.parse_constant_pool(cp_count)
        access_flags, this_class, super_class = self.u2(), self.u2(), self.u2()
        class_name = self.class_name(this_class)
        super_name = self.class_name(super_class) if super_class else None
        interface_count = self.u2()
        interfaces = [self.class_name(self.u2()) for _ in range(interface_count)]
        fields = []
        field_count = self.u2()
        for _ in range(field_count):
            access, name_index, descriptor_index, attr_count = self.u2(), self.u2(), self.u2(), self.u2()
            attrs, _ = self.parse_attributes(attr_count)
            fields.append({"access_flags":access,"name":self.utf8(name_index),
                           "descriptor":self.utf8(descriptor_index),"attributes":attrs})
        methods = []
        method_count = self.u2()
        total_code_bytes = 0
        for _ in range(method_count):
            access, name_index, descriptor_index, attr_count = self.u2(), self.u2(), self.u2(), self.u2()
            attrs, code_size = self.parse_attributes(attr_count, method=True)
            total_code_bytes += code_size
            methods.append({"access_flags":access,"name":self.utf8(name_index),
                            "descriptor":self.utf8(descriptor_index),"attributes":attrs,
                            "code_bytes":code_size})
        class_attr_count = self.u2()
        class_attributes, _ = self.parse_attributes(class_attr_count)
        if self.pos != len(self.data):
            raise JVMClassFormatError("trailing bytes after classfile attributes")
        references = sorted({self.utf8(e["name_index"]) for e in self.cp
                             if e and e["tag"]=="Class"})
        strings = [self.utf8(e["index"]) for e in self.cp if e and e["tag"]=="String"]
        source_files = [a["source_file"] for a in class_attributes if "source_file" in a]
        return {
            "format":"JVM Class","class_name":class_name,"super_class":super_name,
            "interfaces":interfaces,"class_version":{"major":major,"minor":minor},
            "access_flags":access_flags,"constant_pool_count":cp_count-1,
            "field_count":len(fields),"fields":fields,"method_count":len(methods),
            "methods":methods,"bytecode_bytes":total_code_bytes,
            "referenced_classes":references,"string_constants":strings,
            "source_files":source_files,"class_attributes":class_attributes,
            "execution_performed":False,
        }

    @classmethod
    def analyze_bytes(cls, data: bytes):
        return cls(data).analyze()
