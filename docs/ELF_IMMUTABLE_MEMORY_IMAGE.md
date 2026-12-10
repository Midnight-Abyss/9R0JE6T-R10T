# ELF Immutable Pointer-Table Image

## Scope

Morrow builds a bounded, static image of pointer-sized slots that can be proven to reside in allocated, non-executable read-only ELF sections or sections covered by a GNU_RELRO program header after relocation. The initial implementation supports ELF64, little-endian, x86-64 only.

The image is a sidecar to value-set analysis. It is not a loader emulator and it does not read process memory.

## Accepted sources

- Allocated, non-executable, non-writable SHT_PROGBITS sections: raw 8-byte values are considered only when they point into a recovered executable range.
- Allocated SHT_PROGBITS sections named .data.rel.ro or .data.rel.ro.*: accepted only when the complete section range is covered by PT_GNU_RELRO.
- Slots are 8-byte aligned and are read from file-backed section bytes.

## Supported relocation resolution

| Relocation | Static rule | Conditions |
|---|---|---|
| R_X86_64_RELATIVE | B + A, represented as link-time image VA A | Explicit RELA addend or implicit in-place REL addend. |
| R_X86_64_64 | S + A | Referenced symbol must be defined in the parsed image. |
| R_X86_64_GLOB_DAT | S | Referenced symbol must be defined in the parsed image. |
| R_X86_64_JUMP_SLOT | S | Referenced symbol must be defined in the parsed image. |

The output coordinate system is link-time image virtual addresses. For ET_DYN, the load bias is not guessed or applied; relative relocation addends are interpreted in the same image-relative VA coordinate system used by the static CFG.

Unknown relocation types, undefined external symbols, out-of-image targets, and unsupported relocation expressions are not converted into target pointers.

## Bounds and fail-closed behavior

- Default scan budget: 1 MiB of eligible section bytes.
- Default slot budget: 65,536 aligned entries.
- Output metadata retains at most 256 slot records.
- If either scan budget is exceeded, the partial table is discarded in full.
- VSA emits an indirect transfer target set only if every slot in the bounded enumerated index set resolves. A single missing slot leaves the transfer unresolved; known partial targets are not promoted.

## Explicit limitations

- PE and Mach-O relocation/table extraction are not implemented by this path.
- 32-bit relative-offset jump tables are not decoded.
- Branch predicates are not evaluated; CFG joins remain conservative.
- RELRO section names alone are insufficient; PT_GNU_RELRO coverage is required.
- Pointer values are heuristic candidates. Structural validation is still separate, and candidates never rewrite authoritative CFG edges or call-graph facts.
- Analysed target binaries are never executed.

## Validation

The test fixture tests/fixtures/vsa_relocated_jump_table.S is compiled as an ELF PIE with GNU RELRO. Tests verify two R_X86_64_RELATIVE slots resolve to the target_a and target_b function addresses, unsupported relocations are ignored, missing GNU_RELRO coverage prevents writable-section admission, and budget exhaustion discards partial tables. The runtime integration test feeds the extracted table to VSA and verifies both indirect-jump candidates remain non-authoritative.
