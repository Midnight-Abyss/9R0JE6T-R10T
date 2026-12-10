# ELF64 GOT/PLT Slot Semantics

## Scope

Morrow now builds a bounded symbol identity map for ELF64 little-endian x86-64 GOT slots backed by GLOB_DAT and JUMP_SLOT relocations. Memory-dataflow reads through a recovered absolute/RIP-relative GOT slot are annotated with the relocation-backed symbol and loader-binding metadata.

This is static identity recovery, not a dynamic linker emulator.

## Accepted slot evidence

A slot is admitted only when:

- ELF metadata is supported ELF64 little-endian x86-64.
- A real PT_LOAD segment maps the complete 8-byte slot to the target section's file offset.
- The slot lies in an allocated .got or .got.plt section.
- The relocation is R_X86_64_GLOB_DAT or R_X86_64_JUMP_SLOT.
- The relocation symbol identity is present.

The slot record includes symbol name, relocation type/format/section, target section, symbol-defined status, GNU_RELRO segment coverage, and binding/mutation caveats. PT_DYNAMIC parsing recognizes DT_BIND_NOW, DF_BIND_NOW in DT_FLAGS, and DF_1_NOW in DT_FLAGS_1.

## Memory-dataflow integration

Indirect CALL/JMP memory operands are modelled as pointer-width reads. This includes PLT stubs whose disassembly annotates the slot as a symbol followed by an absolute memory operand. When the effective address exactly matches an admitted GOT slot, the access retains its global address and receives a GOT object annotation.

This allows existing byte-level reaching-definition and interprocedural global-effect logic to see the slot without confusing the slot address with the final function pointer.

## Loader policy and uncertainty

The parser classifies dynamic policy as eager when any supported BIND_NOW flag is present, lazy_possible when PLT relocations exist without BIND_NOW evidence, not_applicable when no PLT relocation table is present, and unknown when PT_DYNAMIC metadata is unavailable or incomplete. Per-slot GNU_RELRO coverage is reported separately. For JUMP_SLOT entries, Morrow reports whether lazy binding is possible or whether eager relocation plus GNU_RELRO coverage is evidenced.

These are link-time policy indicators, not observations of the live loader.

- Undefined dynamic symbols remain external dynamic symbols.
- Even defined symbols are marked as potentially interposable.
- The final slot value is never asserted or resolved to a runtime address.
- GNU_RELRO coverage is reported as segment evidence only; it is not treated as proof of eager binding or immutable runtime contents.
- Runtime loader overrides, symbol version resolution, audit/interposition, actual page protections, and final loader writes remain unobserved.
- GOTPCREL/GOTPCRELX relocations in instruction displacement fields are not yet mapped back to their target slots by this implementation.

## Bounds

- At most 65,536 candidate slots.
- If the slot budget is exceeded, the partial metadata map is discarded.
- Only 8-byte ELF64 x86-64 GLOB_DAT/JUMP_SLOT slots are annotated.
- PE/Mach-O import tables and 32-bit formats are not covered.

## Validation

A compiled C fixture references puts and environ. It is linked in both lazy-binding and full-RELRO modes. Tests verify the puts JUMP_SLOT identity, GNU_RELRO coverage differences, PLT stub indirect-read annotation, unified deep-analysis integration, unknown runtime pointer value, and fail-closed slot budgets. Binaries are compiled and statically analysed; they are never executed.
