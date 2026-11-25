"""Differential instruction-boundary validation against Capstone.

This module is an audit oracle for x86/x86-64 linear instruction streams. It does
not replace the recursive disassembler and never upgrades an unsupported local
decode into a successful result.
"""
from __future__ import annotations

from typing import Any, Dict, List

from reverse_forge.recursive_disassembler import RecursiveDescentDisassembler


_UNSUPPORTED_MNEMONICS = {
    "db", "vex2_simd", "vex3_simd", "evex_avx512",
    "arm64_insn", "rv64_insn", "udf", "unimp",
}


def validate_x86_stream(
    code: bytes,
    base_va: int = 0x401000,
    mode: str = "x64",
) -> List[Dict[str, Any]]:
    """Compare local decode boundaries and mnemonics with Capstone.

    Each result is one local-decoder step. Status is one of:
    match, mismatch, unsupported, reference_undecodable, invalid_local_decode.
    """
    try:
        import capstone
    except ImportError as exc:
        raise RuntimeError("Capstone is required for differential validation") from exc

    if mode not in ("x86", "x64"):
        raise ValueError("mode must be 'x86' or 'x64'")
    if not isinstance(code, bytes):
        raise TypeError("code must be bytes")
    if base_va < 0:
        raise ValueError("base_va must be non-negative")

    cs_mode = capstone.CS_MODE_32 if mode == "x86" else capstone.CS_MODE_64
    reference = capstone.Cs(capstone.CS_ARCH_X86, cs_mode)
    reference_by_va = {ins.address: ins for ins in reference.disasm(code, base_va)}
    decoder = RecursiveDescentDisassembler(arch=mode)
    results: List[Dict[str, Any]] = []
    offset = 0

    while offset < len(code):
        address = base_va + offset
        local = decoder.decode_one(code, offset, address)
        if local is None or local.size <= 0 or offset + local.size > len(code):
            results.append({
                "address": hex(address),
                "raw_hex": code[offset:].hex(),
                "local_mnemonic": getattr(local, "mnemonic", None),
                "reference_mnemonic": None,
                "local_size": getattr(local, "size", None),
                "reference_size": None,
                "status": "invalid_local_decode",
            })
            break

        ref = reference_by_va.get(address)
        if local.mnemonic in _UNSUPPORTED_MNEMONICS:
            status = "unsupported"
        elif ref is None:
            status = "reference_undecodable"
        elif local.size != ref.size or local.mnemonic.lower() != ref.mnemonic.lower():
            status = "mismatch"
        else:
            status = "match"

        results.append({
            "address": hex(address),
            "raw_hex": local.raw_hex,
            "local_mnemonic": local.mnemonic,
            "reference_mnemonic": ref.mnemonic if ref else None,
            "local_size": local.size,
            "reference_size": ref.size if ref else None,
            "status": status,
        })
        offset += local.size

    return results
