"""Static Linux kernel-module metadata inspection layered over bounded ELF parsing."""
from __future__ import annotations

from typing import Any, Dict, List

from reverse_forge.elf_analyzer import ELFAnalyzer


class KernelModuleFormatError(ValueError):
    """Malformed or unsupported kernel-module ELF container."""


class KernelModuleAnalyzer:
    MAX_MODINFO_BYTES = 1024 * 1024
    MAX_MODINFO_ENTRIES = 10000
    MODULE_SECTION_NAMES = {"__this_module", ".gnu.linkonce.this_module"}

    @classmethod
    def analyze(cls, data: bytes) -> Dict[str, Any]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("input_must_be_bytes_like")
        blob = bytes(data)
        elf = ELFAnalyzer(blob).analyze()
        if not elf.get("is_elf"):
            raise KernelModuleFormatError("kernel_module_requires_elf")
        if elf.get("type") != "Relocatable (ET_REL)":
            raise KernelModuleFormatError("kernel_module_must_be_elf_relocatable")
        sections = elf.get("sections", [])
        if len(sections) > 4096:
            raise KernelModuleFormatError("kernel_module_section_limit_exceeded")

        by_name: Dict[str, List[Dict[str, Any]]] = {}
        for section in sections:
            name = section.get("name", "")
            if not isinstance(name, str):
                continue
            try:
                offset = int(section.get("offset", "0"), 16)
                size = int(section.get("size", 0))
            except (TypeError, ValueError) as exc:
                raise KernelModuleFormatError("invalid_elf_section_extent") from exc
            if offset < 0 or size < 0 or offset > len(blob) or size > len(blob) - offset:
                raise KernelModuleFormatError(f"section_extent_out_of_bounds:{name}")
            by_name.setdefault(name, []).append(section)

        modinfo_sections = by_name.get(".modinfo", [])
        module_sections = [name for name in cls.MODULE_SECTION_NAMES if name in by_name]
        if not modinfo_sections:
            raise KernelModuleFormatError("kernel_module_modinfo_missing")
        if not module_sections:
            raise KernelModuleFormatError("kernel_module_struct_section_missing")

        fields: Dict[str, List[str]] = {}
        warnings: List[str] = []
        for section in modinfo_sections:
            offset = int(section["offset"], 16)
            size = int(section["size"])
            if size > cls.MAX_MODINFO_BYTES:
                raise KernelModuleFormatError("modinfo_size_limit_exceeded")
            raw = blob[offset:offset + size]
            if raw and not raw.endswith(b"\x00"):
                warnings.append("modinfo_section_missing_final_nul")
            for item in raw.split(b"\x00"):
                if not item:
                    continue
                if b"=" not in item:
                    warnings.append("modinfo_entry_without_equals")
                    continue
                key_raw, value_raw = item.split(b"=", 1)
                try:
                    key = key_raw.decode("ascii")
                    value = value_raw.decode("utf-8", errors="replace")
                except UnicodeDecodeError:
                    warnings.append("modinfo_key_not_ascii")
                    continue
                if not key or len(key) > 128:
                    warnings.append("modinfo_key_invalid")
                    continue
                values = fields.setdefault(key, [])
                values.append(value)
                if sum(len(v) for entries in fields.values() for v in entries) > cls.MAX_MODINFO_BYTES:
                    raise KernelModuleFormatError("modinfo_decoded_budget_exceeded")
                if sum(len(entries) for entries in fields.values()) > cls.MAX_MODINFO_ENTRIES:
                    raise KernelModuleFormatError("modinfo_entry_limit_exceeded")

        relocations = sorted(name for name in by_name if name.startswith((".rel.", ".rela.")))
        code_sections = sorted(name for name, items in by_name.items()
                               if any(item.get("executable") for item in items))
        module_struct = sorted(module_sections)
        module_name = (fields.get("name") or [None])[0]
        license_value = (fields.get("license") or [None])[0]
        vermagic = (fields.get("vermagic") or [None])[0]
        if not module_name:
            warnings.append("modinfo_name_missing")
        if not license_value:
            warnings.append("modinfo_license_missing")
        if not vermagic:
            warnings.append("modinfo_vermagic_missing")

        marker = b"~Module signature appended~\n"
        return {
            "format": "Linux kernel module (ELF relocatable)",
            "is_kernel_module_candidate": True,
            "architecture": elf.get("architecture", "Unknown"),
            "elf_class": elf.get("class", "Unknown"),
            "endianness": elf.get("endianness", "Unknown"),
            "module_name": module_name,
            "license": license_value,
            "vermagic": vermagic,
            "depends": [x for value in fields.get("depends", []) for x in value.split(",") if x],
            "modinfo": fields,
            "section_names": sorted(by_name),
            "module_struct_sections": module_struct,
            "executable_sections": code_sections,
            "relocation_sections": relocations,
            "has_symbol_table": ".symtab" in by_name,
            "has_btf": ".BTF" in by_name,
            "has_btf_ext": ".BTF.ext" in by_name,
            "has_symbol_versions": "__versions" in by_name,
            "module_signature_marker_present": blob.endswith(marker),
            "warnings": warnings + list(elf.get("warnings", [])),
            "analysis_mode": "bounded_static_metadata",
            "module_loaded": False,
            "execution_performed": False,
            "signature_verified": False,
            "limitations": [
                "ELF relocations are inventoried but not applied.",
                "BTF, symbol-version and module-structure payloads are detected but not semantically decoded.",
                "A signature marker is detected only; cryptographic module-signature verification is not implemented.",
                "Kernel compatibility is not established by vermagic string inspection alone."
            ]
        }
